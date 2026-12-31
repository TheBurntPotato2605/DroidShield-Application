"""Analysis lifecycle: upload -> worker -> strict record validation -> inference -> result (+ separate explanation).

One active analysis at a time (contract: 429 BUSY). Every analysis is driven by one daemon thread. The verdict is final as soon as
inference ends; the TreeSHAP explanation runs afterwards in its own thread and can only change ``explanation``, never ``result``.
"""
from __future__ import annotations

import logging
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from .modelsvc import ModelService
from .profile import GROUPS, WIDTH, Catalog, profile_info
from .ledger import Ledger, LedgerError
from .ownership import Ownership
from .worker_client import SubmitAmbiguous, SubmitNotStarted, WorkerUnavailable

log = logging.getLogger("droidshield.pipeline")
API = "/api/v2"
TERMINAL = ("COMPLETED", "FAILED", "CANCELLED", "EXPIRED")
STAGES = [("upload", "Upload"), ("queue", "Queue"), ("extraction", "Extraction"), ("feature_validation", "Feature validation"),
          ("inference", "Inference")]
RECORD_MAX_BYTES = 140_677

BANNER = "Research prototype with unvalidated representation compatibility. APK detection efficacy: UNVALIDATED."
DOMAIN_SHIFT = ("Domain-shift warning: the model and its threshold were fitted on LAMDA dataset feature vectors (2023 development "
                "cohorts); other years and real APK behaviour may differ.")
DEV_MODEL = ("Development model: selected post hoc (V2) and not independently validated; the numbers behind it are vector-level "
             "development results, not APK-level evaluation.")
BENIGN_NOTICE = "A BENIGN result does not guarantee that the APK is safe."
XAI_LABEL = ("Attribution of the model's score (TreeSHAP). It is not evidence of malicious behaviour; absent features can also "
             "contribute because the model treats an absent entry as a missing value.")

FAILURES = {
    "worker": dict(category="WORKER_UNAVAILABLE", code="WORKER_UNAVAILABLE", extraction_status=None,
                   message="The isolated analysis worker is not available. Try again later.", retryable=True),
    "timeout": dict(category="TIMEOUT", code="ANALYSIS_TIMEOUT", extraction_status=None,
                    message="The analysis did not finish within the time limit.", retryable=True),
    "unconfirmed": dict(category="WORKER_UNAVAILABLE", code="WORKER_UNAVAILABLE", extraction_status=None,
                        message="The worker did not confirm that processing stopped. New analyses are paused until it does.", retryable=True),
    "internal": dict(category="INTERNAL_ERROR", code="INTERNAL_ERROR", extraction_status=None,
                     message="An internal error occurred. No result is available.", retryable=True),
}


class WorkerBlocked(Exception):
    """A previous job's termination is not confirmed yet: nothing new is handed to the worker."""


class Busy(Exception):
    def __init__(self, active_id):
        self.active_id = active_id


class NotFound(Exception):
    pass


class Conflict(Exception):
    def __init__(self, code, message="", details=None):
        self.code, self.message, self.details = code, message, details


def iso(epoch):
    return None if epoch is None else datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Job:
    def __init__(self, name, size, sha):
        self.id = "an_" + secrets.token_hex(16)
        self.name, self.size, self.sha = name, size, sha
        self.state = "QUEUED"
        self.submitted, self.started, self.finished, self.deadline, self.expired_at = time.time(), None, None, None, None
        self.stages = {sid: {"id": sid, "label": lbl, "status": "pending", "started_at": None, "finished_at": None,
                             "duration_ms": None, "detail": None} for sid, lbl in STAGES}
        self._t0 = {}
        self.failure = None
        self.result = None
        self.raw_evidence = None
        self.evidence_status = "missing"
        self.code_evidence = None
        self.states = None            # {feature_id: state} of a valid record
        self.record_valid = False
        self.explanation = {"status": "NOT_APPLICABLE", "reason": None}
        self.explanation_body = None
        self.cancel_requested = False
        self.abandoned = False          # the backend shut down while the worker held the job: its ledger entry stays, nothing is cleaned
        self.worker_done = False        # the worker produced a record: from here on a cancel can no longer succeed (never reported as cancelled)
        self.sent = False              # the file was handed to the worker (so the worker may still hold it until it CONFIRMS termination)
        self.local_path = None
        self.lock = threading.RLock()

    # -- stage helpers
    def begin(self, sid):
        s = self.stages[sid]
        s["status"], s["started_at"] = "running", iso(time.time())
        self._t0[sid] = time.monotonic()

    def end(self, sid, status="done", detail=None):
        s = self.stages[sid]
        if s["status"] == "pending":
            s["started_at"] = iso(time.time())
            self._t0[sid] = time.monotonic()
        s["status"], s["finished_at"], s["detail"] = status, iso(time.time()), detail
        if status == "done":
            s["duration_ms"] = int((time.monotonic() - self._t0.get(sid, time.monotonic())) * 1000)

    def skip_pending(self, detail):
        for s in self.stages.values():
            if s["status"] in ("pending", "running"):
                s["status"], s["detail"] = "skipped", detail

    def stage_ms(self, sid):
        return self.stages[sid]["duration_ms"]


class Manager:
    def __init__(self, cfg: dict, model: ModelService, worker, catalog: Catalog, *, identity_pin: str, upload_dir,
                 trusted_sha256: set | None = None, explain_fn=None, submit_gate=None, state_dir=None, ownership=None):
        self.cfg, self.model, self.worker, self.catalog = cfg, model, worker, catalog
        self.ownership = ownership            # held for the Manager's lifetime: nobody else may reconcile/purge/submit meanwhile (BR-01)
        self.submit_gate = submit_gate        # callable -> bool; False means the isolation is not verified NOW: nothing is handed to the worker
        self.identity_pin = identity_pin
        self.upload_dir = Path(upload_dir)
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        self.trusted = trusted_sha256            # None = unrestricted (attested sandbox); set = allowlist of trusted fixtures
        self.jobs: dict[str, Job] = {}
        self.lock = threading.RLock()
        lc = cfg["lifecycle"]
        self.poll_s = lc["worker_poll_seconds"]
        self.deadline_s = lc["job_deadline_seconds"]
        self.retention_s = lc["retention_seconds"]
        self.tombstone_s = lc["tombstone_seconds"]
        self.cancel_confirm_s = lc["cancel_confirm_seconds"]
        self.handover_resolve_s = lc["handover_resolve_seconds"]
        self.startup_reconcile_s = lc["startup_reconcile_seconds"]
        self.shutdown_join_s = lc["shutdown_join_seconds"]
        self.explain_fn = explain_fn or (lambda rec: model.explain(rec, top_k=cfg["explanation"]["top_k"]))
        self.low_cov = cfg["warnings"]["low_coverage_ratio"]      # None disables the warning (see docs: ratio is vocabulary-dominated)
        self.profile = profile_info(cfg["extractor_profile"]["id"])
        self._stop = threading.Event()
        # Durable record of worker-side jobs that must not be forgotten (see ledger.py). Unreadable => LedgerError => the backend does not start.
        self.ledger = Ledger(Path(state_dir) / "pending_worker_jobs.json" if state_dir is not None else None)
        self._volatile: dict[str, dict] = {}          # entries that could not be persisted (disk error): still block and are still reconciled
        self._live: set[str] = set()                  # job ids owned by a running pipeline thread of THIS process
        self._pt_lock = threading.RLock()
        self._rec_lock = threading.Lock()
        self._threads: list[threading.Thread] = []    # every pipeline thread (registered under self.lock, joined by shutdown)
        self._ops = 0                                 # in-flight handler operations that may touch the worker/ledger
        self._ops_cv = threading.Condition()
        self.purge_stale_uploads(0)
        self._cleaner = threading.Thread(target=self._cleanup_loop, name="droidshield-cleanup", daemon=True)
        self._cleaner.start()
        self._reconciler = threading.Thread(target=self._reconcile_loop, name="droidshield-reconcile", daemon=True)
        self._reconciler.start()
        self._ids_in_model = set(model.all_ids)
        self._catalog_ids = sorted(catalog.token)

    # ------------------------------------------------------------------ housekeeping
    def begin_shutdown(self):
        """Refuse all new work (flag set under the submit lock) WITHOUT waiting and WITHOUT releasing anything."""
        with self.lock:
            self._stop.set()

    def shutdown(self, timeout=None) -> bool:
        """Stop, wait for EVERY thread that can touch the worker, the ledger or the uploads, and only then release the ownership.
        True = quiescent and ownership released. False = something is still running (e.g. a blocked SSH call): the ownership is deliberately
        KEPT (the kernel releases it when this process exits) and the call may be repeated. Never releases while such an operation can occur."""
        with self.lock:                                   # after this no pipeline thread can be registered (submit checks the flag under the same lock)
            self._stop.set()
        deadline = time.monotonic() + (self.shutdown_join_s if timeout is None else timeout)
        with self._ops_cv:                                # in-flight handler operations (delete -> worker clean)
            while self._ops and deadline - time.monotonic() > 0:
                self._ops_cv.wait(deadline - time.monotonic())
            busy_ops = self._ops
        with self.lock:
            threads = [t for t in self._threads if t.is_alive()]
        threads += [t for t in (getattr(self, "_reconciler", None), getattr(self, "_cleaner", None)) if t is not None and t.is_alive()]
        me = threading.current_thread()
        for t in threads:
            if t is not me:
                t.join(max(0.0, deadline - time.monotonic()))
        alive = [t.name for t in threads if t.is_alive() and t is not me]
        if busy_ops or alive:
            log.error("shutdown incomplete (operations=%s, threads=%s): ownership is NOT released", busy_ops, alive)
            return False
        own, self.ownership = self.ownership, None
        if own is not None:
            own.release()
        return True

    class _Op:
        """A handler-thread operation that may touch the worker/ledger: refused once shutdown began, and shutdown waits for it."""
        def __init__(self, mgr):
            self.m = mgr

        def __enter__(self):
            with self.m._ops_cv:
                if self.m._stop.is_set():
                    raise WorkerBlocked()
                self.m._ops += 1
            return self

        def __exit__(self, *exc):
            with self.m._ops_cv:
                self.m._ops -= 1
                self.m._ops_cv.notify_all()
            return False

    def purge_stale_uploads(self, max_age_s):
        now = time.time()
        for p in self.upload_dir.glob("up_*"):
            try:
                if now - p.stat().st_mtime >= max_age_s and not any(j.local_path == str(p) for j in self.jobs.values()):
                    p.unlink()
            except OSError:
                pass

    def _cleanup_loop(self):
        while not self._stop.wait(self.cfg["lifecycle"]["cleanup_interval_seconds"]):
            try:
                self.cleanup_once()
            except Exception:  # noqa: BLE001
                log.exception("cleanup error")

    def cleanup_once(self, now=None):
        now = now or time.time()
        self.purge_stale_uploads(3600)
        with self.lock:
            for jid, j in list(self.jobs.items()):
                if j.state in ("COMPLETED", "FAILED", "CANCELLED") and j.finished and now - j.finished > self.retention_s:
                    self._expire(j, now)
                elif j.state == "EXPIRED" and j.expired_at and now - j.expired_at > self.tombstone_s:
                    del self.jobs[jid]

    def _expire(self, j, now):
        with j.lock:
            j.state, j.expired_at = "EXPIRED", now
            self._clear_payload(j)

    @staticmethod
    def _clear_payload(j):
        """Called under job.lock on terminal failure, cancellation, deletion/expiry."""
        j.result = j.states = j.explanation_body = j.code_evidence = j.raw_evidence = None
        j.evidence_status = "missing"
        j.explanation = {"status": "NOT_APPLICABLE", "reason": None}
        j.record_valid = False

    # ------------------------------------------------------------------ submit / cancel / delete
    def active(self):
        for j in self.jobs.values():
            if j.state not in TERMINAL:
                return j
        return None

    def submit(self, name, tmp_path, size, sha) -> Job:
        with self.lock:
            if self._stop.is_set():                       # shutting down: no new work, whatever else is true
                raise WorkerBlocked()
            act = self.active()
            if act is not None:
                raise Busy(act.id)
            if self.blocked():
                raise WorkerBlocked()
            job = Job(name, size, sha)
            with self._pt_lock:
                self._live.add(job.id)
            job.local_path = str(tmp_path)
            job.deadline = job.submitted + self.deadline_s
            job.end("upload", "done")
            job.stages["upload"]["duration_ms"] = 0
            self.jobs[job.id] = job
            t = threading.Thread(target=self._run_guarded, args=(job,), name=f"droidshield-{job.id[:8]}", daemon=True)
            self._threads = [x for x in self._threads if x.is_alive()] + [t]     # registered under self.lock, BEFORE it can run
            t.start()
        return job

    def get(self, aid) -> Job:
        j = self.jobs.get(aid)
        if j is None:
            raise NotFound()
        return j

    def cancel(self, aid) -> Job:
        j = self.get(aid)
        with j.lock:
            if j.state in TERMINAL:
                raise Conflict("ANALYSIS_ALREADY_FINISHED", "The analysis has already finished.")
            j.cancel_requested = True
            if j.state != "CANCELLING":
                j.state = "CANCELLING"
        return j

    def delete(self, aid):
        with self._Op(self):                          # refused during shutdown BEFORE anything changes; shutdown waits for it
            j = self.get(aid)
            with self.lock, j.lock:
                if j.state not in TERMINAL:
                    raise Conflict("ANALYSIS_ACTIVE", "The analysis is still running. Cancel it first.")
                self._expire(j, time.time())
                self.jobs.pop(aid, None)
            self._worker_clean(aid)                   # refuses (keeps the markers) while the job's termination is unconfirmed

    # ------------------------------------------------------------------ durable ledger of worker-side jobs
    def _entries(self):
        with self._pt_lock:
            merged = dict(self.ledger.items())
            merged.update(self._volatile)                 # an unpersisted (newer) mark overrides the older persisted entry
            return list(merged.items())

    def _entry(self, jid):
        with self._pt_lock:
            return self._volatile.get(jid) or self.ledger.get(jid)

    def _mark(self, jid, kind):
        """Persist (durably) before returning. If the disk refuses, the entry still exists in memory (blocking, reconciled) and is retried."""
        with self._pt_lock:
            try:
                self.ledger.set(jid, kind)
                self._volatile.pop(jid, None)
            except LedgerError as exc:
                log.error("ledger write failed (%s): keeping %s as %s in memory only", exc, jid, kind)
                old = self._volatile.get(jid) or {"since": time.time()}
                self._volatile[jid] = {"kind": kind, "since": old["since"]}

    def _forget(self, jid):
        with self._pt_lock:
            self._volatile.pop(jid, None)
            try:
                self.ledger.drop(jid)
            except LedgerError as exc:
                log.error("ledger drop failed for %s (%s); it stays recorded and will be reconciled again", jid, exc)
                self._volatile[jid] = {"kind": "cleanup", "since": time.time()}

    def blocked(self) -> bool:
        """No new hand-over while any worker-side job is unresolved. A live job's own in-flight entry does not count (the Busy rule covers it)."""
        with self._pt_lock:
            for jid, e in self._entries():
                if jid in self._live and e["kind"] == "inflight":
                    continue
                return True
            return False

    def _is_unresolved(self, jid) -> bool:
        e = self._entry(jid)
        return bool(e and e["kind"] == "terminating")

    # ------------------------------------------------------------------ the pipeline thread
    def _worker_clean(self, jid) -> bool:
        """Remove the job's markers/outputs. Never while its termination is unconfirmed. Success clears the ledger entry; failure keeps the job
        recorded as 'cleanup' (so it is retried and blocks new hand-overs)."""
        e = self._entry(jid)
        if e and e["kind"] == "terminating":
            return False
        try:
            self.worker.clean(jid)
        except Exception:  # noqa: BLE001
            log.warning("worker clean failed for %s", jid)
            if e:
                self._mark(jid, "cleanup")
            return False
        if e:
            self._forget(jid)
        return True

    def _drop_local(self, job):
        if job.local_path:
            try:
                os.unlink(job.local_path)
            except OSError:
                pass
            job.local_path = None

    def _fail(self, job, key, *, failure=None, stage="extraction", detail="see failure"):
        with job.lock:
            if job.state in ("EXPIRED", "CANCELLED", "COMPLETED"):
                return
            job.failure = failure or dict(FAILURES[key])
            for sid, _ in STAGES:
                s = job.stages[sid]
                if s["status"] == "running" or (sid == stage and s["status"] == "pending"):
                    job.end(sid, "failed", detail)
                    break
            job.skip_pending("not run")
            job.state, job.finished = "FAILED", time.time()
            self._clear_payload(job)

    def _fail_disk(self, job):
        return self._fail(job, None, failure=dict(category="INPUT_REJECTED", code="REJECT-DISK", extraction_status="REJECT_UNSAFE",
                                                  retryable=False, message="The file was rejected by a safety limit."))

    def _cancelled(self, job):
        with job.lock:
            if job.state in TERMINAL:
                return
            for s in job.stages.values():
                if s["status"] == "running":
                    s["status"], s["finished_at"], s["detail"] = "skipped", iso(time.time()), "cancelled by the user"
            job.skip_pending("cancelled by the user")
            job.state, job.finished = "CANCELLED", time.time()
            self._clear_payload(job)

    def _run_guarded(self, job):
        with self._pt_lock:
            self._live.add(job.id)
        try:
            self._run(job)
        except Exception:  # noqa: BLE001
            log.exception("pipeline crashed for %s", job.id)
            outcome, _ = self._terminate(job) if job.sent else ("NOT_SENT", None)       # an internal fault after hand-over: the worker must still confirm
            self._fail(job, "unconfirmed" if outcome is None else "internal", stage="inference")
        finally:
            self._drop_local(job)
            try:
                if job.state in ("FAILED", "CANCELLED", "COMPLETED") and not job.abandoned and not self._is_unresolved(job.id):
                    self._worker_clean(job.id)
            finally:
                with self._pt_lock:
                    self._live.discard(job.id)

    # ------------------------------------------------------------------ requested vs CONFIRMED termination
    CONFIRMING = ("CANCELLED", "TIMEOUT", "DISK_LIMIT")

    def _heartbeat_idle_since(self, t0) -> bool:
        """The worker has written a heartbeat AFTER t0 saying: cleanup_ok and not busy. (WORKER_FAILED is ambiguous -- the worker emits it after a
        confirmed cleanup AND when cleanup could not be confirmed -- and 'missing' is only credible when the worker is demonstrably idle.)"""
        try:
            hb = ((self.worker.attestation() or {}).get("live") or {}).get("heartbeat") or {}
            return (hb.get("cleanup_ok") is True and hb.get("busy") is False and isinstance(hb.get("time"), (int, float))
                    and not isinstance(hb.get("time"), bool) and hb["time"] > t0)
        except Exception:  # noqa: BLE001
            return False

    def _judge(self, r, t0=0.0):
        """The worker's own verdict on the job, or None. 'COMPLETED' (a record exists) is NOT a cancellation and is never reported as one.
        Transport errors, timeouts, running/queued/missing and unreadable answers are not verdicts."""
        if not isinstance(r, dict):
            return None
        if r.get("state") == "done":
            return "COMPLETED"
        if r.get("state") == "status":
            st = r.get("status")
            if st in self.CONFIRMING:
                return st
            if st == "WORKER_FAILED" and self._heartbeat_idle_since(t0):
                return "WORKER_FAILED"
        return None

    def _confirmed(self, r, t0=0.0) -> bool:
        return self._judge(r, t0) is not None

    def _terminate(self, job):
        """Request termination (cancellation marker) and wait, bounded, for the worker's verdict. -> (outcome | None, record bytes | None).
        None = unconfirmed: the job is durably recorded as 'terminating' (markers preserved, uploads paused)."""
        end, n, t0 = time.monotonic() + self.cancel_confirm_s, 0, time.time()
        while True:
            if n % 5 == 0:                                      # (re)issue the marker; it is idempotent
                try:
                    self.worker.cancel(job.id)
                except Exception:  # noqa: BLE001
                    log.warning("worker cancel failed for %s", job.id)
            n += 1
            try:
                r = self.worker.poll(job.id)
                outcome = self._judge(r, t0)
                if outcome is not None:
                    if outcome == 'COMPLETED':
                        with job.lock:
                            if job.state not in TERMINAL:
                                job.raw_evidence, job.evidence_status = r.get('evidence'), r.get('evidence_status', 'missing')
                    return outcome, (r.get("record") if outcome == "COMPLETED" else None)
            except Exception:  # noqa: BLE001
                pass                                            # transport failure: keep trying until the bound
            if time.monotonic() >= end or self._stop.is_set():
                break
            time.sleep(self.poll_s)
        self._mark_unconfirmed(job.id)
        return None, None

    def _conclude(self, job, outcome, rec, *, why, stage="extraction"):
        """Turn the worker's verdict into the job's final state. Returns the record bytes ONLY when the worker COMPLETED the analysis (then the
        pipeline carries on and the job completes: a cancellation that lost the race is NOT reported as cancelled). Otherwise finalises the job and
        returns None. why: 'cancel' (the user asked), 'deadline' (our timeout), 'polls' (the transport kept failing)."""
        if outcome == "COMPLETED":
            job.worker_done = True
            return rec
        if outcome is None:
            self._fail(job, "unconfirmed", stage=stage)
        elif outcome == "DISK_LIMIT":
            self._fail_disk(job)
        elif why == "polls":
            self._fail(job, "worker", stage=stage)
        elif outcome == "TIMEOUT" or (outcome == "CANCELLED" and why == "deadline"):
            self._fail(job, "timeout")
        elif outcome == "CANCELLED":
            self._cancelled(job)
        else:
            self._fail(job, "internal", stage=stage)
        return None

    def _mark_unconfirmed(self, jid):
        self._mark(jid, "terminating")
        log.error("termination of %s NOT confirmed by the worker: markers kept, new analyses paused", jid)

    # ------------------------------------------------------------------ ambiguous hand-over
    def _resolve_handover(self, job) -> bool:
        """The put MAY have landed (connection lost / timeout / unexpected answer). Same job id, never a second put. True = the worker demonstrably
        HAS the job (queued/running/done/status): carry on, nothing was submitted twice. Otherwise the job is finalised here as FAILED and recorded
        'terminating': with the unchanged transport 'missing' -- even with an idle heartbeat -- does NOT prove that an interrupted put has finished
        (a transfer could still complete), so absence is never concluded automatically. The entry and the cancellation marker stay, new hand-overs
        are refused, and only the worker's own later verdict (reconciler) or an operator (tools/reconcile_ledger.py) can resolve it."""
        end = time.monotonic() + self.handover_resolve_s
        while True:
            try:
                r = self.worker.poll(job.id)
            except Exception:  # noqa: BLE001
                r = None
            if isinstance(r, dict) and r.get("state") in ("queued", "running", "done", "status"):
                log.warning("ambiguous hand-over of %s resolved: the worker HAS the job", job.id)
                return True
            if time.monotonic() >= end or self._stop.is_set():
                try:
                    self.worker.cancel(job.id)                  # whatever lands later must not run
                except Exception:  # noqa: BLE001
                    pass
                self._mark_unconfirmed(job.id)
                self._fail(job, "unconfirmed", stage="queue")
                return False
            time.sleep(self.poll_s)

    # ------------------------------------------------------------------ reconciliation (runtime and startup)
    def reconcile_once(self):
        """For every recorded job not owned by a live pipeline thread: (re)issue the cancellation marker, ask the worker, and only on its verdict
        (record or confirming status; or 'missing' for the settle period while the worker is idle) clean the job and forget it."""
        if self._stop.is_set() or not self._rec_lock.acquire(blocking=False):
            return
        try:
            now = time.time()
            for jid, e in self._entries():
                if self._stop.is_set():
                    return
                with self._pt_lock:
                    if jid in self._live:
                        continue
                self._reconcile_entry(jid, e, now)
        finally:
            self._rec_lock.release()

    def _reconcile_entry(self, jid, e, now):
        if e["kind"] != "cleanup":
            try:
                self.worker.cancel(jid)
            except Exception:  # noqa: BLE001
                pass
            try:
                r = self.worker.poll(jid)
            except Exception:  # noqa: BLE001
                return                                          # transport failure: nothing is confirmed
            outcome = self._judge(r, e["since"])
            if outcome is None:
                return                                          # running/queued/missing/unreadable: NOT a verdict (absence is never concluded)
            log.warning("reconciling %s: worker outcome %s", jid, outcome)
        try:
            self.worker.clean(jid)                              # confirmed by the worker's own verdict: now, and only now, markers and outputs go
        except Exception:  # noqa: BLE001
            if e["kind"] != "cleanup":
                self._mark(jid, "cleanup")
            return
        self._forget(jid)
        log.warning("worker-side job %s reconciled and cleaned", jid)

    def _reconcile_loop(self):
        while not self._stop.wait(max(self.poll_s, 0.5) * 2):
            try:
                self.reconcile_once()
            except Exception:  # noqa: BLE001
                log.exception("reconcile error")

    def startup_reconcile(self, timeout_s=None) -> bool:
        """Before the first upload is accepted: resolve every job recorded by a previous run (cancel, confirm, clean). True = nothing is pending.
        False = still unresolved after the bound: the backend serves, but refuses new analyses (503) until the reconciler succeeds."""
        end = time.monotonic() + (self.startup_reconcile_s if timeout_s is None else timeout_s)
        while self.blocked():
            self.reconcile_once()
            if not self.blocked():
                break
            if time.monotonic() >= end:
                log.error("startup reconciliation incomplete: %s", [j for j, _ in self._entries()])
                return False
            time.sleep(self.poll_s)
        return True

    # ------------------------------------------------------------------ the pipeline
    def _run(self, job):
        job.started = time.time()
        job.begin("queue")
        if self.submit_gate is not None:
            try:
                allowed = bool(self.submit_gate())
            except Exception:  # noqa: BLE001
                allowed = False
            if not allowed:
                log.warning("isolation not verified at hand-over; job %s not started", job.id)
                return self._fail(job, "worker", stage="queue")
        if self._stop.is_set():
            return self._fail(job, "worker", stage="queue")         # shutting down / ownership released: nothing is handed over
        try:                                                    # write-ahead: durable BEFORE anything can reach the worker
            self.ledger.set(job.id, "inflight")
        except LedgerError:
            log.exception("cannot record the hand-over durably; nothing is handed to the worker")
            return self._fail(job, "internal", stage="queue")
        job.sent = True
        try:
            self.worker.submit(job.id, job.local_path)
        except SubmitNotStarted as exc:
            log.warning("local upload unavailable before hand-over for %s: %s", job.id, exc)
            job.sent = False
            self._forget(job.id)
            return self._fail(job, None, stage="queue", failure=dict(
                FAILURES["internal"], retryable=False,
                message="The uploaded file could not be read on the backend. Nothing was sent to the worker."))
        except SubmitAmbiguous as exc:
            log.warning("hand-over of %s is ambiguous (%s): reconciling the SAME job id, no second submission", job.id, exc)
            if not self._resolve_handover(job):
                return
        except WorkerUnavailable as exc:                        # the transport answered and refused: definitely not accepted
            log.warning("submit refused: %s", exc)
            job.sent = False
            self._forget(job.id)
            return self._fail(job, "worker", stage="queue")
        self._drop_local(job)                       # the APK now lives only in the worker's inbox
        misses, rec_bytes, polls_failed, since = 0, None, 0, time.monotonic()
        while True:
            if self._stop.is_set():                         # shutting down: stop polling; the ledger keeps the job ('inflight') for the next start
                job.abandoned = True
                return self._fail(job, "worker", stage="extraction" if job.stages["extraction"]["status"] == "running" else "queue")
            if job.cancel_requested:
                rec_bytes = self._conclude(job, *self._terminate(job), why="cancel")
                if rec_bytes is None:
                    return
                break
            if time.time() > job.deadline:
                rec_bytes = self._conclude(job, *self._terminate(job), why="deadline")
                if rec_bytes is None:
                    return
                break
            try:
                r = self.worker.poll(job.id)
                polls_failed = 0
            except WorkerUnavailable:
                polls_failed += 1
                if polls_failed >= 5:
                    stage = "extraction" if job.stages["extraction"]["status"] == "running" else "queue"
                    rec_bytes = self._conclude(job, *self._terminate(job), why="polls", stage=stage)
                    if rec_bytes is None:
                        return
                    break
                time.sleep(self.poll_s)
                continue
            st = r["state"]
            if st in ("running", "done", "status") and job.state == "QUEUED":
                with job.lock:
                    job.end("queue", "done")
                    job.begin("extraction")
                    job.state = "EXTRACTING"
            if st == "done":
                rec_bytes = r["record"]
                with job.lock:
                    if job.state not in TERMINAL:
                        job.raw_evidence, job.evidence_status = r.get('evidence'), r.get('evidence_status', 'missing')
                job.worker_done = True
                break
            if st == "status":
                s = r["status"]
                if s == "CANCELLED":
                    return self._cancelled(job)
                if s == "TIMEOUT":
                    return self._fail(job, "timeout")
                if s == "WORKER_FAILED" and not self._confirmed(r, job.started or 0.0):
                    self._mark_unconfirmed(job.id)               # the worker failed and did NOT say its cleanup is complete
                    return self._fail(job, "unconfirmed")
                if s == "DISK_LIMIT":                      # the worker stopped a decoder that outgrew its disk cap
                    return self._fail_disk(job)
                return self._fail(job, "internal")
            if st == "missing":
                misses += 1
                if misses >= 3 and time.monotonic() - since > 3:
                    # the worker lost track of a job we handed over: that is NOT proof it stopped -> safe termination/reconciliation
                    stage = "extraction" if job.stages["extraction"]["status"] == "running" else "queue"
                    rec_bytes = self._conclude(job, *self._terminate(job), why="polls", stage=stage)
                    if rec_bytes is None:
                        return
                    break
            else:
                misses = 0
            time.sleep(self.poll_s)
        # (A cancellation requested after the worker produced its record cannot cancel anything: the worker's outcome is COMPLETED and the
        #  analysis completes. It is never reported as a confirmed cancellation.)
        with job.lock:
            job.end("extraction", "done")
            job.state = "VALIDATING"
            job.begin("feature_validation")
        self._validate_and_score(job, rec_bytes)

    # ------------------------------------------------------------------ validation + inference
    def _validate_and_score(self, job, rec_bytes):
        from apkx.extract import record as rx  # stdlib-only module of the extractor
        try:
            rec = rx.parse(rec_bytes, max_bytes=RECORD_MAX_BYTES)
        except rx.RecordError:
            job.end("feature_validation", "done")
            return self._complete_rejected(job, "RECORD_NOT_4561_TRISTATE")
        # binding checks: wrong input / wrong extractor => never scored (not a model abstention)
        if rec["input_sha256"] != job.sha or rec["extractor_identity_sha256"] != self.identity_pin:
            log.error("record binding mismatch for %s", job.id)
            return self._fail(job, "internal", stage="feature_validation")
        status = rec["extraction_status"]
        if status != "EXTRACTED":
            job.end("feature_validation", "skipped", "no features extracted")
            failure = dict(category="INPUT_REJECTED" if status == "REJECT_UNSAFE" else "EXTRACTION_FAILED", code=rec["code"],
                           extraction_status=status, retryable=False,
                           message=("The file was rejected by a safety limit." if status == "REJECT_UNSAFE"
                                    else "The file could not be parsed as an APK."))
            return self._fail(job, None, failure=failure, stage="extraction")
        feats = rec["features"]
        states = {i: feats[f"feat_{i}"] for i in range(WIDTH)}
        with job.lock:
            if job.state in TERMINAL:
                return
            raw_evidence, evidence_status = job.raw_evidence, job.evidence_status
            job.raw_evidence = None
        try:
            from .code_evidence import validate_optional
            code_evidence = validate_optional(raw_evidence, evidence_status, job_id=job.id, sha=job.sha,
                core_bytes=rec_bytes, identity=self.identity_pin, states=states)
        except Exception:
            code_evidence = None
        with job.lock:
            if job.state in TERMINAL:
                return
            job.states, job.record_valid, job.code_evidence = states, True, code_evidence
            job.end("feature_validation", "done")
            job.state = "SCORING"
            job.begin("inference")
        t0 = time.monotonic()
        try:
            inf = self.model.decide({"features": feats})
        except Exception:  # noqa: BLE001
            log.exception("inference failure")
            return self._fail(job, "internal", stage="inference")
        inference_ms = int((time.monotonic() - t0) * 1000)
        self._finish(job, inf, rec["coverage"], inference_ms, feats if inf["status"] == "DECISION" else None)

    def _complete_rejected(self, job, reason):
        inf = self.model.model._base("REJECTED_RECORD", [reason])
        with job.lock:
            if job.state in TERMINAL:
                return
            job.begin("inference")
            job.end("inference", "skipped", "no score computed")
        self._finish(job, inf, None, None, None)

    def _finish(self, job, inf, coverage, inference_ms, explain_record):
        inf = self._contract_inference(inf)
        with job.lock:
            if job.state in TERMINAL:
                return
            if job.stages["inference"]["status"] == "running":
                job.end("inference", "done" if inf["raw_score"] is not None else "skipped",
                        None if inf["raw_score"] is not None else "no score computed")
            job.result = self._build_result(job, inf, coverage, inference_ms)
            job.finished = time.time()
            if explain_record is not None and self.cfg["explanation"]["enabled"]:
                job.explanation = {"status": "PENDING", "reason": None}
            elif explain_record is not None:
                job.explanation = {"status": "DISABLED", "reason": None}
            else:
                job.explanation = {"status": "NOT_APPLICABLE", "reason": None}
            job.state = "COMPLETED"                  # the verdict is final from here on
        if job.explanation["status"] == "PENDING":
            threading.Thread(target=self._explain, args=(job, explain_record), name=f"droidshield-x-{job.id[:8]}", daemon=True).start()

    def _contract_inference(self, inf):
        out = dict(inf)
        out.pop("unknown_required_by_group", None)
        mr = out["model_ref"]
        out["model_ref"] = {"candidate_id": mr["candidate_id"], "package_id": mr["package_id"], "model_sha256": mr["model_sha256"],
                            "representation": mr["representation"]}
        return out

    def _explain(self, job, feats):
        with job.lock:
            if job.state != "COMPLETED":
                return
            job.explanation = {"status": "RUNNING", "reason": None}
        try:
            raw = self.explain_fn({"features": feats})
            body = self.model.contract_explanation(raw) if isinstance(raw, dict) else None
            with job.lock:
                if job.state != "COMPLETED":
                    return
                if body and body.get("status") == "OK":
                    job.explanation, job.explanation_body = {"status": "OK", "reason": None}, body
                else:
                    job.explanation = {"status": "UNAVAILABLE", "reason": (body or {}).get("reason", "ERROR")}
                    job.explanation_body = body
        except Exception:  # noqa: BLE001 - explanation failure must never touch the verdict
            log.exception("explanation failed for %s", job.id)
            with job.lock:
                if job.state != "COMPLETED":
                    return
                job.explanation = {"status": "UNAVAILABLE", "reason": "ERROR"}
                job.explanation_body = None

    # ------------------------------------------------------------------ result construction
    def _counts(self, states):
        req, allm = self.model.required_set, self._ids_in_model

        def c(ids):
            v = [states[i] for i in ids]
            return {"total": len(v), "present": v.count("present"), "confirmed_absent": v.count("confirmed_absent"),
                    "unknown": v.count("unknown")}
        return {"universe": c(self._catalog_ids), "required": c(sorted(req)),
                "in_model_not_required": c(sorted(allm - req)),
                "outside_model": c([i for i in self._catalog_ids if i not in allm])}

    def _build_result(self, job, inf, coverage, inference_ms):
        states = job.states
        counts = self._counts(states) if states else None
        mapped = coverage["mapped_count"] if coverage else None
        unmapped = coverage["unmapped_count"] if coverage else None
        ratio = (mapped / (mapped + unmapped)) if coverage and (mapped + unmapped) else None
        in_model_present = sum(1 for i in self._ids_in_model if states and states[i] == "present") if states else None
        warnings = []
        if counts and inf["status"] in ("DECISION", "RAW_SCORE_ONLY"):
            if in_model_present == 0:
                warnings.append({"code": "NO_FEATURE_MATCHED", "severity": "warning",
                                 "text": "None of the features the model knows were found in this APK. The model saw an empty input "
                                         "and the result has little meaning."})
            elif counts["required"]["present"] == 0:
                # exact fact, not a threshold: no feature that any scoring split uses was present, so the score comes only from
                # the model's treatment of absent (missing) entries. Nothing here is a validated minimum-information rule.
                warnings.append({"code": "NO_REQUIRED_FEATURE_PRESENT", "severity": "warning",
                                 "text": "None of the features the model's scoring uses were found in this APK, so the score reflects "
                                         "missing information only and the result has little meaning."})
            elif self.low_cov is not None and ratio is not None and ratio < self.low_cov:
                warnings.append({"code": "LOW_VOCABULARY_COVERAGE", "severity": "warning",
                                 "text": "Few of the APK's manifest entries are known to the model, so the result rests on little "
                                         "information."})
        notices = [{"id": "EFFICACY_UNVALIDATED", "severity": "warning", "text": BANNER},
                   {"id": "DEVELOPMENT_MODEL", "severity": "warning", "text": DEV_MODEL},
                   {"id": "DOMAIN_SHIFT", "severity": "info", "text": DOMAIN_SHIFT}]
        if inf["decision"] == "BENIGN":
            notices.append({"id": "BENIGN_NOT_A_SAFETY_GUARANTEE", "severity": "warning", "text": BENIGN_NOTICE})
        if inf["status"] == "RAW_SCORE_ONLY":
            notices.append({"id": "NO_VERDICT_AVAILABLE", "severity": "warning",
                            "text": "No decision point is available: only the raw score can be shown, without a verdict."})
        if inf["status"] == "ABSTAIN_UNKNOWN_REQUIRED":
            notices.append({"id": "CANNOT_ASSESS", "severity": "warning",
                            "text": "Cannot assess: features the model requires could not be determined. No score was computed."})
        if inf["status"] == "REJECTED_RECORD":
            notices.append({"id": "INVALID_EXTRACTION_RECORD", "severity": "warning",
                            "text": "Invalid extraction record. No score is shown."})
        total_ms = int((time.time() - job.started) * 1000) if job.started else None
        try:
            from .security_findings import safe_evaluate
            security = safe_evaluate(job.states)
        except Exception:
            security = {"schema": "droidshield-security-findings/1", "status": "unavailable",
                        "kb_version": None, "rules_version": None,
                        "explanations": [], "findings": [], "truncated": False}
        try:
            from .code_evidence import attach
            security = attach(security, job.code_evidence)
        except Exception:
            security.pop('code_evidence', None)  # P0 remains useful if optional rendering fails
        return {"security_findings": security, "inference": inf,
                "extraction": {"status": "EXTRACTED" if counts else "RECORD_INVALID",
                               "extractor_identity_sha256": self.identity_pin, "extractor_profile": self.profile["id"],
                               "coverage": {"mapped_count": mapped, "unmapped_count": unmapped, "mapped_ratio": ratio}
                               if coverage else None, "feature_counts": counts},
                "scope": {"basis": self.profile["basis"], "analyzed_groups": self.profile["analyzed_groups"],
                          "not_analyzed": self.profile["not_analyzed"], "apk_executed": False},
                "warnings": warnings, "notices": notices,
                "timing": {"extraction_ms": job.stage_ms("extraction"), "validation_ms": job.stage_ms("feature_validation"),
                           "inference_ms": inference_ms if inf["raw_score"] is not None else None, "total_ms": total_ms},
                "origin": {"kind": "fresh", "analyzed_at": iso(time.time())}}

    # ------------------------------------------------------------------ views
    def view(self, job: Job) -> dict:
        with job.lock:
            aid = job.id
            terminal = job.state in TERMINAL
            feat_ready = self._features_ready(job)
            ex = dict(job.explanation)
            body = {"source": "production", "api_version": "2", "analysis_id": aid, "state": job.state,
                    "submitted_at": iso(job.submitted), "started_at": iso(job.started), "finished_at": iso(job.finished),
                    "deadline_at": iso(job.deadline) if not terminal and job.started else None,
                    "input": {"display_name": job.name, "size_bytes": job.size, "sha256": job.sha},
                    "progress": {"measurable": False, "fraction": None, "stages": [dict(job.stages[s]) for s, _ in STAGES]},
                    "poll_after_ms": None if terminal else int(self.cfg["server"]["poll_interval_ms"]),
                    "failure": job.failure, "result": job.result if job.state == "COMPLETED" else None, "explanation": ex,
                    "links": {"self": f"{API}/analyses/{aid}",
                              "features": f"{API}/analyses/{aid}/features" if feat_ready else None,
                              "explanation": f"{API}/analyses/{aid}/explanation"
                              if job.state == "COMPLETED" and ex["status"] in ("PENDING", "RUNNING", "OK", "UNAVAILABLE") else None}}
        return body

    def summary(self, job: Job) -> dict:
        v = self.view(job)
        inf = (v["result"] or {}).get("inference")
        return {"analysis_id": v["analysis_id"], "state": v["state"], "submitted_at": v["submitted_at"],
                "finished_at": v["finished_at"], "input": v["input"], "inference_status": inf["status"] if inf else None,
                "decision": inf["decision"] if inf else None, "failure_code": v["failure"]["code"] if v["failure"] else None}

    @staticmethod
    def _features_ready(job):
        return job.state == "COMPLETED" and job.record_valid and job.states is not None and job.result is not None

    def features_page(self, job, q=None, group=None, state=None, in_model=None, page=1, page_size=100, reviewed=None):
        with job.lock:
            if job.state == "EXPIRED":
                raise Conflict("ANALYSIS_EXPIRED", "The analysis result has expired and was deleted.", {"state": job.state})
            if not self._features_ready(job):
                late = job.state in TERMINAL
                raise Conflict("FEATURES_UNAVAILABLE" if late else "FEATURES_NOT_READY",
                               "No valid extraction result exists." if late else "Extraction and scoring have not finished.",
                               {"state": job.state})
            return self._features_page(job, q, group, state, in_model, page, page_size, reviewed)

    def _features_page(self, job, q=None, group=None, state=None, in_model=None, page=1, page_size=100, reviewed=None):
        states = job.states
        cat, model = self.catalog, self.model
        counts = self._counts(states)
        cats = []
        for g in GROUPS:
            ids = [i for i in self._catalog_ids if cat.group[i] == g]
            v = [states[i] for i in ids]
            cats.append({"group": g, "universe_count": len(ids), "in_model_count": sum(1 for i in ids if i in self._ids_in_model),
                         "present": v.count("present"), "confirmed_absent": v.count("confirmed_absent"), "unknown": v.count("unknown"),
                         "required_unknown": sum(1 for i in ids if i in model.required_set and states[i] == "unknown")})
        ql = q.lower() if q else None
        rows = [i for i in self._catalog_ids
                if (not ql or ql in cat.token[i].lower()) and (group is None or cat.group[i] == group)
                and (state is None or states[i] == state) and (in_model is None or (i in self._ids_in_model) == in_model)]
        if reviewed is not None:
            from .security_findings import safe_individual
            rows = [i for i in rows if (safe_individual(i, states[i]) is not None) == reviewed]
        if state == 'present':
            from .security_findings import safe_individual
            locations=(getattr(job,'code_evidence',None) or {}).get('locations',[])
            captured={i for row in locations for i in row['feature_ids']}
            rows.sort(key=lambda i:(-(i in captured),-(safe_individual(i,states[i]) is not None),i))
        chunk = rows[(page - 1) * page_size: page * page_size]
        items = [{"feature_id": i, "column": f"feat_{i}", "token": cat.token[i], "group": cat.group[i],
                  "in_model": i in self._ids_in_model, "model_position": model.in_model.get(i), "state": states[i]} for i in chunk]
        try:
            from .security_findings import safe_individual
            for item in items:
                item["security_explanation"] = safe_individual(item["feature_id"], item["state"])
        except Exception:
            for item in items:
                item["security_explanation"] = None
        res = job.result["extraction"]
        return {"source": "production", "api_version": "2", "analysis_id": job.id,
                "summary": {"universe_total": WIDTH, "required_total": len(model.required_ids),
                            "model_input_total": len(model.all_ids), "counts": counts,
                            "coverage": {"mapped_count": (res["coverage"] or {}).get("mapped_count"),
                                         "unmapped_count": (res["coverage"] or {}).get("unmapped_count")},
                            "required_unknown_count": counts["required"]["unknown"],
                            "abstained": job.result["inference"]["status"] == "ABSTAIN_UNKNOWN_REQUIRED",
                            "note": "Observed APK properties only. These are extraction states, not model contributions."},
                "categories": cats,
                "page": {"items": items, "page": page, "page_size": page_size, "total_items": len(rows)}}

    def explanation_view(self, job) -> dict:
        with job.lock:
            ex, body = dict(job.explanation), job.explanation_body
        base = {"source": "production", "api_version": "2", "analysis_id": job.id, "status": ex["status"], "reason": ex["reason"],
                "reason_detail": None, "retry_after_ms": None, "explained": None, "base_value": None, "target_score": None,
                "additivity": None, "base_terms": None, "top_contributions": None, "contributions_complete_count": None,
                "other_features_sum": None, "label": XAI_LABEL, "prediction_unchanged": True, "caveats": []}
        st = ex["status"]
        if st == "DISABLED":
            base["reason_detail"] = "The explanation method is not enabled on this backend."
        elif st == "NOT_APPLICABLE":
            base["reason_detail"] = "No score was computed for this analysis, so there is nothing to explain."
        elif st in ("PENDING", "RUNNING"):
            base["retry_after_ms"] = 500
        elif st == "UNAVAILABLE":
            base["reason_detail"] = "The explanation could not be produced. The prediction and score are valid and unchanged."
            if body and body.get("additivity"):
                base["additivity"] = body["additivity"]
        elif st == "OK" and body:
            for k in ("explained", "base_value", "target_score", "additivity", "base_terms", "top_contributions",
                      "contributions_complete_count", "other_features_sum"):
                base[k] = body.get(k)
            base["caveats"] = ["A positive value raises the model score; it does not describe malicious behaviour.",
                               "Contributions are in the XGBoost margin (log-odds) space, not in probability.",
                               "Absent (missing) features can contribute: the model treats an absent entry as missing."]
        return base
