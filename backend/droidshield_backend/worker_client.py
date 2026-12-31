"""Worker clients: the backend's only view of static extraction.

``SshSpoolWorker``  production transport: ``ssh <alias> python3 worker_transport.py ...`` (key authentication, BatchMode, no forwarding,
                    no shell metacharacters: ids are ``an_``+32 hex, size is an int, paths come from the fixed configuration).
``LocalSpoolWorker`` same spool protocol on the local filesystem (development/tests; the worker process is started separately).
``FakeWorker``      scripted in-process worker used by the failure-mode tests.
All implement: health() / submit(job_id, path) / poll(job_id) / cancel(job_id) / clean(job_id).
poll() returns {"state": queued|running|done|status|missing, "record": bytes (done), "status": str (status)}.
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

JOB_ID = re.compile(r"an_[0-9a-f]{32}")
SAFE_PATH = re.compile(r"[A-Za-z0-9_./-]+")
SAFE_ALIAS = re.compile(r"[A-Za-z0-9_.-]+")


class WorkerUnavailable(Exception):
    pass


DEFINITE_PUT_REFUSALS = frozenset({"BAD_JOB_ID", "SIZE_MISMATCH"})     # the transport removes the partial file and stores nothing


class SubmitNotStarted(WorkerUnavailable):
    """Local input preparation failed before any SSH put could start; definitely no handover."""


class SubmitAmbiguous(WorkerUnavailable):
    """The hand-over MAY have succeeded (connection lost, timeout, malformed answer): the worker may hold the file. Never retried blindly,
    never treated as 'not accepted': the caller must reconcile (poll the same job id) before anything else is handed over."""


# Options given on the COMMAND LINE (they win over any ssh config file): host-key verification cannot be weakened by configuration, and no
# interactive, password, agent or forwarding path exists. ``ssh -G`` is run with the same list, so what is recorded is what is used.
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "VerifyHostKeyDNS=no",
            "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes"]
POLICY_KEYS = ("hostname", "port", "user", "batchmode", "stricthostkeychecking", "verifyhostkeydns", "updatehostkeys", "checkhostip",
               "hashknownhosts", "passwordauthentication", "kbdinteractiveauthentication", "pubkeyauthentication", "forwardagent",
               "clearallforwardings", "identitiesonly", "proxycommand", "proxyjump", "knownhostscommand", "hostkeyalias")


def parse_ssh_g(text: str) -> dict:
    """The host-key-relevant subset of ``ssh -G`` output. Key file paths are NOT copied (only how many known_hosts files exist);
    identity files and agent sockets are never recorded."""
    kv = {}
    for line in text.splitlines():
        k, _, v = line.partition(" ")
        kv.setdefault(k.lower(), v.strip())
    out = {k: kv.get(k) for k in POLICY_KEYS}
    files = (kv.get("userknownhostsfile", "") + " " + kv.get("globalknownhostsfile", "")).split()
    out["known_hosts_files_configured"] = len(files)
    out["known_hosts_files_existing"] = sum(1 for f in files if _exists(f))
    out["known_hosts_disabled"] = any(f.lower() in ("/dev/null", "nul", "none") for f in files) or not files
    return out


def _exists(path: str) -> bool:
    try:
        return os.path.isfile(os.path.expandvars(path.replace("__PROGRAMDATA__", os.environ.get("ProgramData", "")))) if path else False
    except OSError:
        return False


def host_key_policy_problems(settings: dict) -> list:
    """Why the effective SSH client configuration would NOT verify the worker host's key strictly (empty list = strict)."""
    bad = []
    if (settings.get("stricthostkeychecking") or "").lower() not in ("true", "yes"):
        bad.append(f"StrictHostKeyChecking is {settings.get('stricthostkeychecking')!r}")
    if settings.get("known_hosts_disabled") or not settings.get("known_hosts_files_existing"):
        bad.append("no existing known_hosts file is configured")
    if (settings.get("batchmode") or "").lower() not in ("true", "yes"):
        bad.append("BatchMode is not on")
    if (settings.get("forwardagent") or "").lower() not in ("false", "no"):
        bad.append("agent forwarding is on")
    if (settings.get("clearallforwardings") or "").lower() not in ("true", "yes"):
        bad.append("forwardings are not cleared")
    for k in ("passwordauthentication", "kbdinteractiveauthentication"):
        if (settings.get(k) or "").lower() not in ("false", "no"):
            bad.append(f"{k} is {settings.get(k)!r}")
    for k in ("proxycommand", "proxyjump", "knownhostscommand"):
        if (settings.get(k) or "none").lower() not in ("none", ""):
            bad.append(f"{k} is set")
    if (settings.get("verifyhostkeydns") or "").lower() not in ("false", "no"):
        bad.append("VerifyHostKeyDNS is on")
    return bad


def _check_id(job_id):
    if not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id):
        raise ValueError("invalid job id")


def optional_evidence(response):
    value = response.get('evidence_b64')
    if value is None:
        return {'evidence': None, 'evidence_status': 'invalid' if response.get('evidence_status') == 'invalid' else 'missing'}
    try:
        if type(value) is not str or len(value) > 87384:
            raise ValueError('sidecar size')
        raw = base64.b64decode(value, validate=True)
        if len(raw) > 65536:
            raise ValueError('sidecar size')
        return {'evidence': raw, 'evidence_status': 'available'}
    except (ValueError, TypeError):
        return {'evidence': None, 'evidence_status': 'invalid'}


class SshSpoolWorker:
    kind = "ssh_spool"

    def __init__(self, alias: str, remote_script: str, spool: str, *, connect_timeout: int = 6, python: str = "python3",
                 ssh_exe: str | None = None):
        for v, rx in ((alias, SAFE_ALIAS), (remote_script, SAFE_PATH), (spool, SAFE_PATH)):
            if not rx.fullmatch(v):
                raise ValueError("unsafe worker configuration value")
        # Prefer the Windows OpenSSH client (it holds the key configuration for the alias); an MSYS/Git ssh earlier on PATH does not.
        win_ssh = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "OpenSSH", "ssh.exe")
        if ssh_exe is None:
            ssh_exe = win_ssh if os.name == "nt" and os.path.isfile(win_ssh) else "ssh"
        self.alias, self.script, self.spool, self.python, self.ssh = alias, remote_script, spool, python, ssh_exe
        self.connect_timeout = connect_timeout
        self.ownership_key = f"ssh|{alias}|{remote_script}|{spool}"          # identity of the worker this client drives (ownership lock)

    def _run(self, args: list[str], stdin=None, timeout: float = 30, attempts: int = 4):
        """One transport call. Transient SSH failures (exit 255, timeouts) are retried with backoff: the backend opens one short
        connection per call, and sshd rate-limits bursts of new connections."""
        remote = f"{self.python} -B {self.script} --spool {self.spool} " + " ".join(args)
        cmd = [self.ssh, *SSH_OPTS, "-o", f"ConnectTimeout={self.connect_timeout}", self.alias, remote]
        last = "no attempt"
        for attempt in range(attempts):
            if attempt:
                time.sleep(0.6 * attempt)
            try:
                if stdin is not None:
                    stdin.seek(0)
                p = subprocess.run(cmd, stdin=stdin if stdin is not None else subprocess.DEVNULL, capture_output=True, timeout=timeout)
            except (subprocess.TimeoutExpired, OSError) as exc:
                last = type(exc).__name__
                continue
            if p.returncode == 255:                       # ssh itself failed (connection refused/reset/rate-limited)
                last = "ssh connection failure"
                continue
            if p.returncode != 0:
                raise WorkerUnavailable(f"transport exit {p.returncode}")
            try:
                return json.loads(p.stdout.decode("utf-8").strip().splitlines()[-1])
            except (ValueError, IndexError) as exc:
                raise WorkerUnavailable("transport returned malformed output") from exc
        raise WorkerUnavailable(last)

    def ssh_effective_settings(self) -> dict:
        """Effective host-key / authentication settings of THIS client for THIS alias (``ssh -G`` with the options of every real call)."""
        try:
            p = subprocess.run([self.ssh, "-G", *SSH_OPTS, self.alias], capture_output=True, timeout=15, text=True)
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise WorkerUnavailable(type(exc).__name__) from exc
        if p.returncode != 0:
            raise WorkerUnavailable("ssh -G failed")
        return parse_ssh_g(p.stdout)

    def health(self) -> dict:
        try:
            r = self._run(["health"], timeout=15)
        except WorkerUnavailable:
            return {"status": "unreachable", "last_heartbeat_at": None}
        beat = None
        if r.get("time"):
            beat = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(r["time"])))
        return {"status": "reachable" if r.get("state") == "reachable" else "unreachable", "last_heartbeat_at": beat,
                "identity_sha256": r.get("identity_sha256")}

    def attestation(self) -> dict:
        """Facts for the isolation check (transport ``attest``); raises WorkerUnavailable if the transport fails."""
        return self._run(["attest"], timeout=30)

    def submit(self, job_id: str, path) -> None:
        """Exactly one attempt (put is not idempotent). The transport's own JSON refusal is DEFINITE (nothing was accepted); any transport-level
        failure after the command was started is AMBIGUOUS (SubmitAmbiguous): the remote side may have completed the transfer."""
        _check_id(job_id)
        try:
            fh = open(path, "rb")
        except OSError as exc:
            raise SubmitNotStarted("Local upload cannot be opened before SSH handover") from exc
        with fh:
            try:
                size = os.fstat(fh.fileno()).st_size
            except OSError as exc:
                raise SubmitNotStarted("Local upload cannot be inspected before SSH handover") from exc
            try:
                r = self._run(["put", job_id, str(size)], stdin=fh, timeout=600, attempts=1)
            except SubmitAmbiguous:
                raise
            except WorkerUnavailable as exc:
                raise SubmitAmbiguous(str(exc)) from exc
        # Every response is validated explicitly. ONLY the known "nothing was stored" refusals are definite; anything else (unknown state or error
        # code, wrong shape, a byte count that differs, "exists") may mean the file landed and is AMBIGUOUS.
        if not isinstance(r, dict):
            raise SubmitAmbiguous("put returned a non-object answer")
        if r.get("state") == "queued":
            if isinstance(r.get("bytes"), int) and not isinstance(r.get("bytes"), bool) and r["bytes"] == size:
                return
            raise SubmitAmbiguous("put reported queued with an unexpected byte count")
        if r.get("state") == "error" and r.get("error") in DEFINITE_PUT_REFUSALS:
            raise WorkerUnavailable(f"put refused: {r['error']}")                    # definite: the transport stored nothing
        raise SubmitAmbiguous("put returned an unexpected response")

    def poll(self, job_id: str) -> dict:
        _check_id(job_id)
        r = self._run(["poll", job_id])
        st = r.get("state")
        if st == "done":
            return dict(state="done", record=base64.b64decode(r["record_b64"], validate=True), **optional_evidence(r))
        if st == "status":
            return {"state": "status", "status": str((r.get("status") or {}).get("status", "WORKER_FAILED"))}
        if st in ("queued", "running", "missing"):
            return {"state": st}
        raise WorkerUnavailable("unexpected poll state")

    def cancel(self, job_id: str) -> None:
        _check_id(job_id)
        r = self._run(["cancel", job_id])
        if not (isinstance(r, dict) and r.get("state") == "cancel_requested"):
            raise WorkerUnavailable("unexpected cancel response")          # an unconfirmed marker is not a marker

    def clean(self, job_id: str) -> None:
        _check_id(job_id)
        r = self._run(["clean", job_id])
        if not (isinstance(r, dict) and r.get("state") == "cleaned"):
            raise WorkerUnavailable("unexpected clean response")           # a clean that did not report 'cleaned' did not clean


class LocalSpoolWorker:
    """Same protocol, local directories (a separately started static_worker.py consumes the spool)."""
    kind = "local_spool"

    def __init__(self, spool):
        self.spool = Path(spool)
        self.ownership_key = f"local|{self.spool.resolve()}"
        sys.path.insert(0, str(Path(__file__).resolve().parent / "worker"))
        import worker_transport  # noqa: PLC0415
        self._t = worker_transport

    def _call(self, argv, stdin_bytes=None):
        import io
        import contextlib
        buf = io.StringIO()
        old = sys.stdin
        try:
            if stdin_bytes is not None:
                sys.stdin = io.TextIOWrapper(io.BytesIO(stdin_bytes))
            with contextlib.redirect_stdout(buf):
                self._t.main(["--spool", str(self.spool)] + argv)
        finally:
            sys.stdin = old
        return json.loads(buf.getvalue().strip().splitlines()[-1])

    def health(self):
        r = self._call(["health"])
        return {"status": "reachable" if r.get("state") == "reachable" else "unreachable", "last_heartbeat_at": None,
                "identity_sha256": r.get("identity_sha256")}

    def attestation(self):
        return self._call(["attest"])

    def submit(self, job_id, path):
        _check_id(job_id)
        size = Path(path).stat().st_size
        try:
            r = self._call(["put", job_id, str(size)], Path(path).read_bytes())
        except Exception as exc:  # noqa: BLE001
            raise SubmitAmbiguous(type(exc).__name__) from exc
        if not isinstance(r, dict):
            raise SubmitAmbiguous("non-object answer")
        if r.get("state") == "queued" and r.get("bytes") == size:
            return
        if r.get("state") == "error" and r.get("error") in DEFINITE_PUT_REFUSALS:
            raise WorkerUnavailable(f"put refused: {r['error']}")
        raise SubmitAmbiguous("unexpected response")

    def poll(self, job_id):
        _check_id(job_id)
        r = self._call(["poll", job_id])
        if r["state"] == "done":
            return dict(state="done", record=base64.b64decode(r["record_b64"], validate=True), **optional_evidence(r))
        if r["state"] == "status":
            return {"state": "status", "status": r["status"].get("status", "WORKER_FAILED")}
        return {"state": r["state"]}

    def cancel(self, job_id):
        _check_id(job_id)
        r = self._call(["cancel", job_id])
        if r.get("state") != "cancel_requested":
            raise WorkerUnavailable("unexpected cancel response")

    def clean(self, job_id):
        _check_id(job_id)
        r = self._call(["clean", job_id])
        if r.get("state") != "cleaned":
            raise WorkerUnavailable("unexpected clean response")


class FakeWorker:
    """Scripted worker. ``script(job_id, submitted_bytes, t_since_submit, cancelled)`` returns a poll() dict; used to exercise every failure path."""
    kind = "fake"

    def __init__(self, script, *, healthy=True, submit_error=None):
        self.script, self.healthy, self.submit_error = script, healthy, submit_error
        self.submit_ambiguous = None        # "lost_response": the put LANDED but the answer was lost; "never_landed": nothing arrived
        self.markers = set()
        self.submit_calls = []              # every submit() attempt: (job_id, size)
        self.jobs, self.cancelled, self.cleaned, self.lock = {}, set(), set(), threading.Lock()
        self.submitted_bytes = {}
        self.events = []                                  # ordered ("cancel"|"poll"|"clean", job_id, detail) for the lifecycle tests
        self.poll_error = self.cancel_error = self.clean_error = None      # WorkerUnavailable text to raise (transport failure)
        self.attest_doc = {"state": "ok", "attestation": None, "live": {"now": time.time()}}   # tests replace it (value or callable)

    def attestation(self):
        d = self.attest_doc
        return d() if callable(d) else d

    def health(self):
        return {"status": "reachable" if self.healthy else "unreachable", "last_heartbeat_at": None}

    def submit(self, job_id, path):
        _check_id(job_id)
        with self.lock:
            self.submit_calls.append((job_id, Path(path).stat().st_size))
            self.events.append(("submit", job_id, ""))
        if self.submit_error:
            raise WorkerUnavailable(self.submit_error)
        if self.submit_ambiguous == "never_landed":
            raise SubmitAmbiguous("connection lost before the transfer")
        with self.lock:
            if job_id in self.jobs:
                raise WorkerUnavailable("put refused: BAD_SIZE_OR_EXISTS")           # the real transport refuses a second put of the same id
            self.jobs[job_id] = (time.monotonic(), str(path))
            self.submitted_bytes[job_id] = Path(path).read_bytes()
        if self.submit_ambiguous == "lost_response":
            raise SubmitAmbiguous("connection lost after the transfer")

    def poll(self, job_id):
        _check_id(job_id)
        if self.poll_error:
            raise WorkerUnavailable(self.poll_error)
        with self.lock:
            t0, _path = self.jobs.get(job_id, (None, None))
            data = self.submitted_bytes.get(job_id)
            cancelled = job_id in self.cancelled
        if t0 is None:
            return {"state": "missing"}
        r = self.script(job_id, data, time.monotonic() - t0, cancelled)
        with self.lock:
            self.events.append(("poll", job_id, r.get("state") + (":" + str(r.get("status")) if r.get("status") else "")))
        return r

    def cancel(self, job_id):
        if self.cancel_error:
            raise WorkerUnavailable(self.cancel_error)
        with self.lock:
            self.cancelled.add(job_id)                      # history: a cancel was requested
            self.markers.add(job_id)                        # the cancellation MARKER currently in the spool (removed by clean)
            self.events.append(("cancel", job_id, ""))

    def clean(self, job_id):
        if self.clean_error:
            raise WorkerUnavailable(self.clean_error)
        with self.lock:
            self.cleaned.add(job_id)                        # removes the marker and every output of the job
            self.markers.discard(job_id)
            self.jobs.pop(job_id, None)
            self.submitted_bytes.pop(job_id, None)
            self.events.append(("clean", job_id, ""))
