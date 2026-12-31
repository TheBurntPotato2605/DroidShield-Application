"""Durable ledger of worker-side jobs the backend is NOT allowed to forget (ambiguous hand-over, unconfirmed termination, pending cleanup).

The Ubuntu transport has no "list jobs" command, so if the backend lost this knowledge in a restart it could never find the cancellation markers /
outputs again and would start new work next to a job whose termination was never confirmed. Every change is written atomically (temp file in the
same directory, fsync, rename, directory fsync) BEFORE the caller proceeds. An unreadable or malformed ledger is a hard startup error (fail closed):
an operator must look at it; it is never silently treated as empty.

Entry kinds:
  inflight     the file is being / has been handed to the worker (written BEFORE the hand-over, so a crash mid-transfer is covered);
               owned by a live pipeline thread while this process runs, an orphan to reconcile after a restart
  terminating  termination was requested and NOT confirmed by the worker (markers are preserved until it is)
  cleanup      the job is finished/confirmed but removing its markers and outputs failed
"""
from __future__ import annotations

import json
import math
import os
import re
import secrets
import threading
import time
from pathlib import Path

SCHEMA = "droidshield-pending-ledger/1"
KINDS = ("inflight", "terminating", "cleanup")
JOB_ID = re.compile(r"an_[0-9a-f]{32}")
MAX_BYTES = 1 << 20


class LedgerError(Exception):
    pass


class Ledger:
    def __init__(self, path):
        self.path = Path(path) if path is not None else None       # None: memory only (unit tests of unrelated behaviour)
        self.lock = threading.RLock()
        self.entries: dict[str, dict] = {}
        self.load()

    # ---------------------------------------------------------------- read
    def load(self):
        if self.path is None:
            return
        try:
            raw = self.path.read_bytes() if self.path.exists() else None
        except OSError as exc:
            raise LedgerError(f"cannot read {self.path}: {type(exc).__name__}") from exc
        if raw is None:
            return
        if len(raw) > MAX_BYTES:
            raise LedgerError(f"{self.path} is too large")
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise LedgerError(f"{self.path} is not valid JSON") from exc
        if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or not isinstance(doc.get("entries"), dict):
            raise LedgerError(f"{self.path} has an unexpected structure")
        out = {}
        for jid, e in doc["entries"].items():
            if not JOB_ID.fullmatch(str(jid)) or not isinstance(e, dict) or e.get("kind") not in KINDS:
                raise LedgerError(f"{self.path} has a malformed entry")
            since = e.get("since")
            if isinstance(since, bool) or not isinstance(since, (int, float)) or not math.isfinite(since):
                raise LedgerError(f"{self.path} has an entry with an invalid time")
            out[jid] = {"kind": e["kind"], "since": float(since)}
        self.entries = out

    # ---------------------------------------------------------------- write
    def _persist(self):
        if self.path is None:
            return
        doc = json.dumps({"schema": SCHEMA, "written_at": time.time(), "entries": self.entries}, sort_keys=True, indent=1).encode("utf-8")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name("." + self.path.name + f".{secrets.token_hex(4)}.tmp")
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(doc)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
            if os.name == "posix":
                dfd = os.open(self.path.parent, os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
        except OSError as exc:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise LedgerError(f"cannot write {self.path}: {type(exc).__name__}") from exc

    def set(self, jid, kind, since=None):
        if kind not in KINDS or not JOB_ID.fullmatch(jid):
            raise LedgerError("bad ledger entry")
        with self.lock:
            old = self.entries.get(jid)
            keep_since = old["since"] if old and since is None else (time.time() if since is None else float(since))
            self.entries[jid] = {"kind": kind, "since": keep_since}
            try:
                self._persist()
            except LedgerError:
                if old is None:
                    self.entries.pop(jid, None)
                else:
                    self.entries[jid] = old
                raise

    def drop(self, jid):
        with self.lock:
            old = self.entries.pop(jid, None)
            if old is None:
                return
            try:
                self._persist()
            except LedgerError:
                self.entries[jid] = old
                raise

    # ---------------------------------------------------------------- query
    def get(self, jid):
        with self.lock:
            e = self.entries.get(jid)
            return dict(e) if e else None

    def items(self):
        with self.lock:
            return [(j, dict(e)) for j, e in self.entries.items()]

    def __len__(self):
        with self.lock:
            return len(self.entries)
