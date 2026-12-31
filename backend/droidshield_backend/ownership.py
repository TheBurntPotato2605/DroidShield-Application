"""Exclusive cross-process ownership of the worker and of the durable pending-job ledger.

Only ONE backend process may reconcile, overwrite the ledger, purge uploads or hand jobs to a given worker. Two OS-level advisory locks (released
by the kernel when the holder exits or crashes, so a stale lock can never wedge the system) are taken, non-blocking, BEFORE the backend touches
anything:
  * a STATE lock inside the state directory (the ledger and uploads live there), and
  * a WORKER lock keyed by the worker's identity (ssh alias + spool, or local spool path) in a per-user lock directory, so two backends
    configured with different state directories still cannot drive the same worker from this machine.
A backend on ANOTHER machine cannot be excluded without a lease in the (unchanged) transport: operate one backend per worker.

POSIX: fcntl.flock; Windows: msvcrt.locking on byte 0 (the holder note is written after offset 16, outside the locked byte).
"""
from __future__ import annotations

import hashlib
import os
import threading
from pathlib import Path

try:
    import fcntl
except ImportError:                                      # Windows
    fcntl = None
    import msvcrt


class OwnershipError(Exception):
    """Another backend process owns the resource. Nothing was touched."""


class FileLock:
    def __init__(self, path):
        self.path = Path(path)
        self.fd = None
        self._mutex = threading.Lock()

    def acquire(self):
        with self._mutex:
            if self.fd is not None:
                raise OwnershipError(f"{self.path} is already held by this process")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                else:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                os.close(fd)
                raise OwnershipError(f"{self.path} is owned by another backend process") from exc
            self.fd = fd
            try:                                         # informational note for the operator; outside the locked byte
                os.lseek(fd, 16, os.SEEK_SET)
                os.write(fd, f"pid={os.getpid()}\n".encode())
            except OSError:
                pass

    def release(self):
        with self._mutex:
            fd, self.fd = self.fd, None
            if fd is None:
                return
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                else:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            finally:
                os.close(fd)


def default_lock_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_RUNTIME_DIR") or str(Path.home() / ".cache")
    return Path(base) / "droidshield-locks"


def worker_key(worker) -> str:
    kind = getattr(worker, "kind", "worker")
    ident = getattr(worker, "ownership_key", None)
    if callable(ident):
        ident = ident()
    return f"{kind}:{ident if ident else id(worker)}"


class Ownership:
    """Both locks, acquired together or not at all (never a partial hold)."""

    def __init__(self, state_dir, worker, lock_dir=None):
        self.locks = []
        ld = Path(lock_dir) if lock_dir is not None else default_lock_dir()
        key = hashlib.sha256(worker_key(worker).encode()).hexdigest()[:32]
        try:
            for path in (Path(state_dir) / "backend.lock", ld / f"worker-{key}.lock"):
                lock = FileLock(path)
                lock.acquire()
                self.locks.append(lock)
        except BaseException:
            self.release()
            raise

    def release(self):
        for lock in reversed(self.locks):
            lock.release()
        self.locks = []
