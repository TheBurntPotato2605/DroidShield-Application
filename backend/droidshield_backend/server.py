"""DroidShield backend HTTP server: the ``/api/v2`` contract of the frontend handoff V2, standard library only, loopback only.

``build_app`` binds the configured model + extractor profile + worker and returns an ``App`` whose ``.httpd`` is a ThreadingHTTPServer.
"""
from __future__ import annotations

import hashlib
import json
import logging
import mimetypes
import re
import shutil
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import config as cfgmod
from .isolation import IsolationMonitor
from .modelsvc import ModelService, StartupError
from .multipart import UploadError, read_upload, sanitize_name
from .ledger import LedgerError
from .ownership import Ownership, OwnershipError
from .pipeline import API, TERMINAL, BANNER, BENIGN_NOTICE, DOMAIN_SHIFT, DEV_MODEL, Busy, Conflict, WorkerBlocked, Manager, NotFound, iso
from .profile import GROUPS, Catalog, profile_info, supported_ids
from .research_results import ResearchStore
from .worker_client import FakeWorker, LocalSpoolWorker, SshSpoolWorker, WorkerUnavailable, host_key_policy_problems

log = logging.getLogger("droidshield.server")
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; "
       "form-action 'self'")
ID_RX = r"an_[0-9a-f]{32}"


class Closing(Exception):
    """The backend has begun shutting down: no new upload operation may start."""


class App:
    def __init__(self, cfg, model: ModelService, manager: Manager, worker, trusted, isolation: IsolationMonitor):
        self.cfg, self.model, self.manager, self.worker, self.trusted = cfg, model, manager, worker, trusted
        self.isolation = isolation
        self._wh, self._wh_t, self._wh_lock = {"status": "unknown", "last_heartbeat_at": None}, 0.0, threading.Lock()
        self.httpd = None
        self.research = ResearchStore(None)       # replaced by build_app with the configured static resources; never raises
        self._cv = threading.Condition()
        self._uploads = 0                     # in-flight upload handlers (they touch upload files, the worker and the ledger via submit)
        self._closing = False

    class _UploadOp:
        def __init__(self, app):
            self.a = app

        def __enter__(self):
            with self.a._cv:
                if self.a._closing:
                    raise Closing()
                self.a._uploads += 1
            return self

        def __exit__(self, *exc):
            with self.a._cv:
                self.a._uploads -= 1
                self.a._cv.notify_all()
            return False

    def upload_op(self):
        return App._UploadOp(self)

    def admission_ready(self):
        """Informational readiness; upload still performs its own fresh security checks."""
        with self._cv:
            if self._closing:
                return False
        with self.manager.lock:
            return (not self.manager._stop.is_set() and self.manager.active() is None
                    and not self.manager.blocked())

    def worker_health(self):
        with self._wh_lock:
            if time.monotonic() - self._wh_t > 5:
                try:
                    self._wh = self.worker.health()
                except Exception:  # noqa: BLE001
                    self._wh = {"status": "unreachable", "last_heartbeat_at": None}
                self._wh_t = time.monotonic()
            return dict(self._wh)

    def close(self, timeout=None) -> bool:
        """Orderly stop. (1) Refuse new uploads and new manager work; (2) stop accepting connections; (3) wait for in-flight upload handlers;
        (4) only then shut the manager down, which releases the ownership iff every worker/ledger thread has stopped. True = fully quiescent and the
        ownership released. False = something is still running: the ownership is KEPT (the kernel frees it at process exit); callable again."""
        deadline = time.monotonic() + (self.manager.shutdown_join_s if timeout is None else timeout)
        with self._cv:
            self._closing = True
        self.manager.begin_shutdown()
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
        with self._cv:
            while self._uploads and deadline - time.monotonic() > 0:
                self._cv.wait(deadline - time.monotonic())
            busy = self._uploads
        if busy:
            log.error("shutdown incomplete: %s upload handler(s) still running; ownership NOT released", busy)
            return False
        return self.manager.shutdown(max(0.0, deadline - time.monotonic()))


def make_worker(cfg):
    w = cfg["worker"]
    if w["kind"] == "ssh_spool":
        return SshSpoolWorker(w["alias"], w["remote_script"], w["spool"])
    if w["kind"] == "local_spool":
        return LocalSpoolWorker(cfgmod.resolve(w["spool"]))
    raise cfgmod.ConfigError("unknown worker kind")


def record_ssh_policy(worker, evidence_dir) -> dict:
    """The EFFECTIVE host-key / authentication settings of the SSH client (``ssh -G`` with the options of every real call), written beside the
    runtime data. Only host-key and auth *policy* values are recorded: never key files, agent sockets, passwords or key material."""
    if not hasattr(worker, "ssh_effective_settings"):
        return {"applicable": False}
    try:
        settings = worker.ssh_effective_settings()
        doc = {"applicable": True, "settings": settings, "problems": host_key_policy_problems(settings), "recorded_at": iso(time.time())}
    except WorkerUnavailable as exc:
        doc = {"applicable": True, "settings": None, "problems": [f"effective SSH settings could not be determined ({exc})"],
               "recorded_at": iso(time.time())}
    doc["strict"] = not doc["problems"]
    try:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        (evidence_dir / "ssh_host_key_policy.json").write_text(json.dumps(doc, indent=1, sort_keys=True), encoding="utf-8")
    except OSError:
        log.warning("could not write the SSH host-key policy record")
    return doc


def load_trusted(cfg):
    if cfg["security"]["upload_policy"] == "any_apk":
        return None
    p = cfgmod.resolve(cfg["security"]["trusted_sha256_file"])
    if not p.is_file():
        raise cfgmod.ConfigError("trusted allowlist file missing")
    return {e["sha256"] for e in json.loads(p.read_text(encoding="utf-8"))["entries"]}


def build_app(cfg: dict, *, worker=None, model: ModelService | None = None, explain_fn=None) -> App:
    prof = profile_info(cfg["extractor_profile"]["id"])
    pkg_dir = cfgmod.resolve(cfg["model"]["package_dir"])
    cat = Catalog(pkg_dir / "feature_mapping.csv")
    if model is None:
        model = ModelService(pkg_dir, cfg["model"]["expected"], supported_ids(cat, prof["id"]), nthread=1)
    worker = worker or make_worker(cfg)
    trusted = load_trusted(cfg)
    cfg["_profile"] = prof
    upload_dir = cfgmod.resolve(cfg["storage"]["upload_dir"])
    # BR-01: exclusive ownership BEFORE anything is touched (no ledger read, no purge of uploads, no worker call). A second backend stops here.
    try:
        state_dir = cfgmod.resolve(cfg["storage"]["evidence_dir"])
        lock_dir = cfg["storage"].get("lock_dir")
        ownership = Ownership(state_dir, worker, cfgmod.resolve(lock_dir) if lock_dir else None)
    except OwnershipError as exc:
        raise StartupError(f"another backend process already owns this worker/state ({exc}); refusing to start a second one") from exc
    try:
        ssh_policy = record_ssh_policy(worker, cfgmod.resolve(cfg["storage"]["evidence_dir"]))
        if ssh_policy.get("applicable") and not ssh_policy["strict"]:
            if cfg["security"]["upload_policy"] == "any_apk":                # fail closed: unrestricted uploads need strict host-key verification
                raise StartupError("upload_policy any_apk requires strict SSH host-key verification: " + "; ".join(ssh_policy["problems"]))
            log.warning("SSH host-key policy is not strict: %s", "; ".join(ssh_policy["problems"]))
        iso_cfg = cfg["security"]["isolation"]
        isolation = IsolationMonitor(worker, spool=cfg["worker"]["spool"], identity_pin=cfg["extractor_profile"]["identity_sha256"],
                                     max_age_hours=iso_cfg["max_age_hours"], ttl=iso_cfg["cache_seconds"])
        # second enforcement point: right before a file is handed to the worker (an upload accepted earlier must not be started after a degradation)
        gate = (lambda: isolation.verified_now()["status"] == "verified") if cfg["security"]["upload_policy"] == "any_apk" else None
        try:
            mgr = Manager(cfg, model, worker, cat, identity_pin=cfg["extractor_profile"]["identity_sha256"], upload_dir=upload_dir,
                          trusted_sha256=trusted, explain_fn=explain_fn, submit_gate=gate, state_dir=state_dir, ownership=ownership)
        except LedgerError as exc:
            # fail closed: an unreadable record of worker-side jobs is never ignored
            raise StartupError(f"the pending worker-job ledger cannot be used ({exc}); inspect it, then fix or move it deliberately") from exc
        if not mgr.startup_reconcile():                                      # resolve what a previous run left at the worker BEFORE any upload is accepted
            log.error("startup reconciliation incomplete: uploads are refused (503) until the worker confirms; see pending_worker_jobs.json")
        if cfg["security"]["upload_policy"] == "any_apk":                    # fail closed: no verified isolation, no unrestricted uploads
            st = isolation.verified_now()
            if st["status"] != "verified":
                mgr.shutdown()
                raise StartupError(f"upload_policy any_apk requires a verified isolated worker; isolation is {st['status']} ({st['reason']})")
        app = App(cfg, model, mgr, worker, trusted, isolation)
        app.research = ResearchStore(cfgmod.resolve(cfg["research"]["results_dir"]) if cfg["research"].get("results_dir") else None)
        app.ssh_policy = ssh_policy
        srv = ThreadingHTTPServer((cfg["server"]["host"], cfg["server"]["port"]), make_handler(app))
        srv.daemon_threads = True
        app.httpd = srv
        app.port = srv.server_address[1]
        return app
    except BaseException:
        if "mgr" in locals():
            if not mgr.shutdown():                                    # threads may still be running: the ownership stays held (process exit frees it)
                log.error("startup failed and the manager could not be stopped: ownership NOT released")
                raise
        ownership.release()                                           # no manager (or it is quiescent and already released it): idempotent
        raise


# ------------------------------------------------------------------------------------------------ documents
def model_doc(app: App) -> dict:
    m, cfg, d = app.model, app.cfg, app.model.describe()
    cat, prof = app.manager.catalog, cfg["_profile"]
    req_by = {g: 0 for g in GROUPS}
    for i in m.required_ids:
        req_by[cat.group[i]] += 1
    in_by = {g: 0 for g in GROUPS}
    for i in m.all_ids:
        in_by[cat.group[i]] += 1
    manifest = m.manifest
    return {
        "source": "production", "api_version": "2",
        "model": {"candidate_id": d["candidate_id"], "display_name": "XGBoost gradient-boosted trees (single model)", "family": d["family"],
                  "base_models": [], "representation": d["representation"], "man_b_candidate_sha256": None,
                  "man_b_freeze_sha256": None, "package_id": d["package_id"], "package_sha256": d["package_sha256"],
                  "model_sha256": d["model_sha256"], "projection_sha256": None, "artifact_count": 1, "feature_universe": 4561,
                  "model_input_width": d["model_width"], "required_feature_count": d["required_feature_count"],
                  "required_feature_groups": [{"group": g, "count": c} for g, c in req_by.items() if c],
                  "excluded_feature_groups": [{"group": g, "count": cat.universe[g], "reason": "not used by any scoring tree of the model"
                                               if not in_by[g] else "model input present but no scoring split uses it"}
                                              for g in GROUPS if not req_by[g]]},
        "decision": {"available": d["t_raw"] is not None, "policy": d["threshold_policy"],
                     "rule": "MALWARE if raw_score >= t_raw else BENIGN", "t_raw": d["t_raw"], "t_raw_hex": d["t_raw_hex"],
                     "design_targets": {"recall_at_least": 0.8, "fpr_at_most": 0.02,
                                        "basis": "targets applied on LAMDA 2023 development vectors; not an evaluation result"}},
        "display": {"calibrated": True, "alpha": d["alpha"], "beta": d["beta"], "formula": "1 / (1 + exp(-(alpha + beta * raw_score)))",
                    "label": d["calibration_label"],
                    "note": "alpha, beta and the formula are shown for documentation only; the backend computes the value."},
        "scope": {"basis": prof["basis"], "analyzed_groups": prof["analyzed_groups"], "not_analyzed": prof["not_analyzed"],
                  "apk_executed": False},
        "extractor": {"identity_sha256": cfg["extractor_profile"]["identity_sha256"], "profile": prof["id"],
                      "record_schema": "droidshield-extract-record/1"},
        "system_status": {"man_b": "NOT_APPLICABLE_V2_DEVELOPMENT_MODEL", "score_b": "NOT_AUTHORIZED", "g6b_evaluation": "NOT_RUN",
                          "vector_software": "SERVING_PARITY_VERIFIED" if m.parity else "NOT_CHECKED",
                          "apk_integration": "SYNTHETIC_FIXTURES_ONLY", "deliverable": "ENGINEERING_DEMO",
                          "apk_detection_efficacy": "UNVALIDATED"},
        "labels": {"banner": BANNER, "domain_shift": DOMAIN_SHIFT, "benign_notice": BENIGN_NOTICE, "development_model": DEV_MODEL},
        "deployment": {"config_id": cfg["config_id"], "selected": cfg["selected"], "serving_parity": m.parity},
    }


# ------------------------------------------------------------------------------------------------ HTTP handler
def make_handler(app: App):
    cfg = app.cfg
    hdr = cfg["server"]["client_header"]
    max_upload = cfg["server"]["max_upload_bytes"]

    class Handler(BaseHTTPRequestHandler):
        server_version = "DroidShieldBackend/2"
        protocol_version = "HTTP/1.1"
        timeout = 120

        def log_message(self, *a):
            pass

        # -- plumbing
        _started = False

        def handle_one_request(self):
            """Structured 500 for any unexpected exception (no traceback, path or internals to the client)."""
            self._started = False
            try:
                super().handle_one_request()
            except (ConnectionError, TimeoutError):          # client went away: nothing to answer
                self.close_connection = True
            except Exception:  # noqa: BLE001
                log.exception("unhandled error serving %s", (self.requestline or "")[:80])
                self.close_connection = True
                if not self._started:
                    try:
                        self.err(500, "INTERNAL_ERROR", "An internal error occurred. No result is available.", close=True)
                    except Exception:  # noqa: BLE001
                        pass

        def send_response(self, code, message=None):
            self._started = True
            super().send_response(code, message)

        def send_error(self, code, message=None, explain=None):
            """Protocol-level errors raised by the http.server library (bad request line, oversized header, unknown method)."""
            key = {400: ("BAD_REQUEST", "The request could not be understood."), 404: ("NOT_FOUND", "No such resource."),
                   405: ("METHOD_NOT_ALLOWED", "Method not allowed."), 501: ("METHOD_NOT_ALLOWED", "Method not allowed."),
                   414: ("BAD_REQUEST", "The request is too large."), 431: ("BAD_REQUEST", "The request is too large.")}
            c, m = key.get(code, ("BAD_REQUEST", "The request could not be processed."))
            status = 405 if code == 501 else code if code in key else 400
            self.close_connection = True
            if not self._started:
                self.err(status, c, m, close=True)

        def send(self, status, body, ctype="application/json; charset=utf-8"):
            data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(data)

        def err(self, status, code, message, analysis_id=None, details=None, close=False):
            if close:
                self.close_connection = True
            rid = "rq_" + hashlib.sha256(f"{time.time_ns()}{code}".encode()).hexdigest()[:16]
            self.send(status, {"source": "production", "api_version": "2",
                               "error": {"code": code, "message": message, "http_status": status, "request_id": rid,
                                         "analysis_id": analysis_id, "details": details}})

        def origins(self):
            p = app.httpd.server_address[1]
            return {f"http://127.0.0.1:{p}", f"http://localhost:{p}", *cfg["server"]["extra_allowed_origins"]}

        def guard(self, mutating):
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]") if ":" in (self.headers.get("Host") or "") \
                else (self.headers.get("Host") or "")
            if host not in ("127.0.0.1", "localhost", "::1"):
                self.err(421, "HOST_INVALID", "The Host header is not accepted.", close=True)
                return False
            if mutating:
                origin = self.headers.get("Origin")
                if origin and origin not in self.origins():
                    self.err(403, "ORIGIN_INVALID", "The request origin is not accepted.", close=True)
                    return False
                if self.headers.get(hdr["name"]) != hdr["value"]:
                    self.err(403, "CLIENT_HEADER_REQUIRED", f"The {hdr['name']} header is required on this request.", close=True)
                    return False
            return True

        def lookup(self, aid):
            try:
                return app.manager.get(aid)
            except NotFound:
                self.err(404, "ANALYSIS_NOT_FOUND", "No such analysis.")
                return None

        # -- verbs
        def do_OPTIONS(self):
            self.err(405, "METHOD_NOT_ALLOWED", "Cross-origin preflight requests are not accepted.", close=True)

        def do_PUT(self):
            self.err(405, "METHOD_NOT_ALLOWED", "Method not allowed.", close=True)

        do_PATCH = do_PUT

        def do_GET(self):
            url = urlparse(self.path)
            path, qs = url.path, {k: v[0] for k, v in parse_qs(url.query).items()}
            if not path.startswith(API):
                return self.static(path)
            if not self.guard(False):
                return
            sub = path[len(API):].rstrip("/") or "/"
            mgr = app.manager
            if sub == "/health":
                wh = app.worker_health()
                ok = wh["status"] == "reachable"
                d = app.model.describe()
                isol = app.isolation.status()
                ok = ok and app.admission_ready() and (app.trusted is not None or isol["status"] == "verified")
                return self.send(200, {"source": "production", "api_version": "2", "status": "ok" if ok else "degraded",
                                       "time": iso(time.time()), "accepting_analyses": ok,
                                       "components": {"api": {"status": "up"},
                                                      "model": {"status": "loaded", "man_b_candidate_sha256": None,
                                                                "candidate_id": d["candidate_id"], "package_id": d["package_id"],
                                                                "model_sha256": d["model_sha256"]},
                                                      "worker": {"status": wh["status"], "last_heartbeat_at": wh["last_heartbeat_at"],
                                                                 "mode": "sandboxed_verified" if isol["status"] == "verified" else "development",
                                                                 "isolation_status": isol["status"]}}})
            if sub == "/config":
                return self.send(200, {"source": "production", "api_version": "2",
                                       "limits": {"max_upload_bytes": max_upload, "accepted_extensions": [".apk"],
                                                  "poll_interval_ms": cfg["server"]["poll_interval_ms"],
                                                  "max_page_size": cfg["server"]["max_page_size"]},
                                       "required_header": dict(hdr),
                                       "capabilities": {"apk_analysis": True, "zip_analysis": False, "features": True,
                                                        "explanation": bool(cfg["explanation"]["enabled"]), "history": True,
                                                        "research_results": app.research.has_data(), "result_reuse": False},
                                       "contract_revision": "3.1",
                                       "security": {"upload_policy": cfg["security"]["upload_policy"],
                                                    "worker_sandbox_attested": app.isolation.status()["status"] == "verified",
                                                    "worker_mode": app.isolation.worker_mode(), "isolation": app.isolation.status(),
                                                    "note": "Only pre-registered synthetic fixtures are accepted until the production "
                                                            "worker unit is installed and attested."
                                                    if cfg["security"]["upload_policy"] == "trusted_fixtures_only" else None}})
            if sub == "/model":
                return self.send(200, model_doc(app))
            if sub == "/research/results":
                if qs.get("track") not in ("A", "B"):
                    return self.err(400, "BAD_REQUEST", "Query parameter track must be A or B.")
                return self.send(200, app.research.body(qs["track"]))
            if sub == "/analyses":
                try:
                    page, size = int(qs.get("page", 1)), int(qs.get("page_size", 20))
                    assert page >= 1 and 1 <= size <= 100
                except (ValueError, AssertionError):
                    return self.err(400, "BAD_REQUEST", "Invalid paging parameters.")
                st = qs.get("state")
                if st not in (None, "active", "terminal"):
                    return self.err(400, "BAD_REQUEST", "Invalid state filter.")
                with mgr.lock:
                    jobs = sorted(mgr.jobs.values(), key=lambda j: -j.submitted)
                if st == "active":
                    jobs = [j for j in jobs if j.state not in TERMINAL]
                elif st == "terminal":
                    jobs = [j for j in jobs if j.state in TERMINAL]
                act = next((j.id for j in jobs if j.state not in TERMINAL), None)
                return self.send(200, {"source": "production", "api_version": "2",
                                       "items": [mgr.summary(j) for j in jobs[(page - 1) * size: page * size]], "page": page,
                                       "page_size": size, "total": len(jobs), "active_analysis_id": act,
                                       "retention": {"analysis_retention_hours": mgr.retention_s / 3600, "policy_status": "PROVISIONAL"}})
            m = re.fullmatch(rf"/analyses/({ID_RX})(/features|/explanation)?", sub)
            if not m:
                return self.err(404, "NOT_FOUND", "No such resource.")
            job = self.lookup(m.group(1))
            if job is None:
                return
            if not m.group(2):
                return self.send(200, mgr.view(job))
            if job.state == "EXPIRED":
                return self.err(410, "ANALYSIS_EXPIRED", "The analysis result has expired and was deleted.", job.id)
            if m.group(2) == "/explanation":
                return self.send(200, mgr.explanation_view(job))
            try:
                page, size = int(qs.get("page", 1)), int(qs.get("page_size", 100))
                assert page >= 1 and 1 <= size <= cfg["server"]["max_page_size"]
                grp, stt, inm, q = qs.get("group"), qs.get("state"), qs.get("in_model"), qs.get("q")
                assert grp is None or grp in GROUPS
                assert stt is None or stt in ("present", "confirmed_absent", "unknown")
                assert inm in (None, "true", "false")
                reviewed = qs.get("reviewed")
                assert reviewed in (None, "true", "false")
                assert q is None or len(q) <= 100
            except (ValueError, AssertionError):
                return self.err(400, "BAD_REQUEST", "Invalid filter or paging parameters.", job.id)
            try:
                body = mgr.features_page(job, q, grp, stt, None if inm is None else inm == "true", page, size,
                                         reviewed=None if reviewed is None else reviewed == "true")
            except Conflict as c:
                return self.err(410 if c.code == "ANALYSIS_EXPIRED" else 409, c.code, c.message, job.id, c.details)
            return self.send(200, body)

        def do_POST(self):
            url = urlparse(self.path)
            if not url.path.startswith(API):
                return self.err(404, "NOT_FOUND", "No such resource.", close=True)
            if not self.guard(True):
                return
            sub = url.path[len(API):].rstrip("/")
            mgr = app.manager
            m = re.fullmatch(rf"/analyses/({ID_RX})/cancel", sub)
            if m:
                self.drain()
                job = self.lookup(m.group(1))
                if job is None:
                    return
                try:
                    mgr.cancel(job.id)
                except Conflict as c:
                    return self.err(409, c.code, c.message, job.id)
                return self.send(202, mgr.view(job))
            if sub != "/analyses":
                return self.err(404, "NOT_FOUND", "No such resource.", close=True)
            try:
                with app.upload_op():                     # tracked: shutdown waits for it, and refuses new ones once it begins
                    return self.upload()
            except Closing:
                return self.err(503, "WORKER_UNAVAILABLE", "The backend is shutting down.", None, close=True)

        def drain(self, cap=16 << 20):
            """Consume (and discard) a request body so an early rejection is not turned into a connection reset."""
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = 0
            if n <= 0:
                return
            if n > cap:
                self.close_connection = True
                return
            while n > 0:
                chunk = self.rfile.read(min(1 << 16, n))
                if not chunk:
                    self.close_connection = True
                    return
                n -= len(chunk)

        def upload(self):
            mgr = app.manager
            try:
                length = int(self.headers.get("Content-Length") or -1)
            except ValueError:
                length = -1
            if length < 0:
                return self.err(400, "BAD_REQUEST", "A Content-Length header is required.", close=True)
            if length > max_upload + (1 << 20):
                return self.err(413, "FILE_TOO_LARGE", "The file exceeds the upload limit.", None,
                                {"max_upload_bytes": max_upload}, close=True)
            with mgr.lock:
                act = mgr.active()
            if act is not None:
                self.drain()
                return self.err(429, "BUSY", "An analysis is already running. Try again when it finishes.", None,
                                {"active_analysis_id": act.id}, close=self.close_connection)
            if app.worker_health()["status"] != "reachable":
                self.drain()
                return self.err(503, "WORKER_UNAVAILABLE", "The isolated analysis worker is not available. Try again later.", None,
                                {"retryable": True}, close=self.close_connection)
            up = None

            def reject(status, code, message, details=None):
                if up is not None and up.path is not None:        # remove the temp file BEFORE the client can observe the response
                    try:
                        up.path.unlink()
                    except OSError:
                        pass
                    up.path = None
                return self.err(status, code, message, None, details)
            try:
                up = read_upload(self.rfile, self.headers.get("Content-Type", ""), length, mgr.upload_dir, max_upload)
                name = sanitize_name(up.filename)
                if up.filename is None or not (up.filename.lower().endswith(".apk")):
                    return reject(415, "UNSUPPORTED_INPUT_TYPE", "Only .apk files are accepted.")
                if up.size == 0:
                    return reject(400, "FILE_EMPTY", "The uploaded file is empty.")
                if name is None or not name.lower().endswith(".apk"):
                    return reject(400, "FILE_NAME_INVALID", "The file name is not usable.")
                if up.container and up.container.lower() == "zip":
                    return reject(400, "ZIP_UPLOAD_DISABLED", "ZIP upload is not available yet. Upload an .apk file.")
                if up.container and up.container.lower() not in ("apk",):
                    return reject(400, "BAD_REQUEST", "Unknown container.")
                if app.trusted is None:                  # unrestricted policy: only while the isolation is MEASURED as verified right now
                    iso = app.isolation.verified_now()      # never the cache: a degradation is effective for the very next upload
                    if iso["status"] != "verified":
                        return reject(403, "UPLOAD_NOT_ALLOWED",
                                      "Unrestricted uploads are disabled because the isolated worker is not verified.",
                                      {"upload_policy": cfg["security"]["upload_policy"], "isolation_status": iso["status"],
                                       "reason": iso["reason"]})
                if app.trusted is not None and up.sha256 not in app.trusted:
                    return reject(403, "UPLOAD_NOT_ALLOWED",
                                  "This backend only accepts pre-registered synthetic test fixtures until the isolated worker is "
                                  "installed and attested by the operator.", {"upload_policy": cfg["security"]["upload_policy"]})
                try:
                    job = mgr.submit(name, up.path, up.size, up.sha256)
                except Busy as b:
                    return reject(429, "BUSY", "An analysis is already running. Try again when it finishes.",
                                  {"active_analysis_id": b.active_id})
                except WorkerBlocked:
                    return reject(503, "WORKER_UNAVAILABLE", "The worker has not confirmed that the previous analysis stopped. "
                                  "New analyses are paused until it does.")
                up.path = None                       # now owned by the job (deleted after transfer to the worker)
                return self.send(202, mgr.view(job))
            except UploadError as ue:
                return self.err(ue.status, ue.code, ue.message, None, ue.details, close=True)
            finally:
                if up is not None and up.path is not None:
                    try:
                        up.path.unlink()
                    except OSError:
                        pass

        def do_DELETE(self):
            url = urlparse(self.path)
            if not url.path.startswith(API):
                return self.err(404, "NOT_FOUND", "No such resource.", close=True)
            if not self.guard(True):
                return
            m = re.fullmatch(rf"/analyses/({ID_RX})", url.path[len(API):].rstrip("/"))
            if not m:
                return self.err(404, "NOT_FOUND", "No such resource.")
            job = self.lookup(m.group(1))
            if job is None:
                return
            try:
                app.manager.delete(job.id)
            except WorkerBlocked:
                return self.err(503, "WORKER_UNAVAILABLE", "The backend is shutting down.")
            except Conflict as c:
                return self.err(409, c.code, c.message, job.id)
            return self.send(200, {"source": "production", "api_version": "2", "analysis_id": job.id, "deleted": True})

        def static(self, path):
            root = cfg["server"]["static_dir"]
            if not root:
                return self.err(404, "NOT_FOUND", "No static UI is configured.")
            root = cfgmod.resolve(root)
            target = (root / (path.lstrip("/") or "index.html")).resolve()
            if root not in target.parents and target != root or not target.is_file():
                target = root / "index.html"
            if not target.is_file():
                return self.err(404, "NOT_FOUND", "No such file.")
            self.send(200, target.read_bytes(), mimetypes.guess_type(str(target))[0] or "application/octet-stream")

    return Handler
