"""Run the pinned apktool decoder in a subprocess inside a job-private directory and return the decoded manifest bytes.

CONTROL BOUNDARY. Production containment is the Ubuntu guest's job: no network, unprivileged user, systemd/cgroup caps,
allow-listed execution. Nothing in this module claims those guarantees. What this module itself
enforces, on every platform: a scrubbed environment (no JAVA_TOOL_OPTIONS / _JAVA_OPTIONS / JDK_JAVA_OPTIONS injection),
job-private temp/home/framework directories, a JVM heap cap, the remaining wall-clock budget of the whole extraction, a post-run
bound on bytes written, and exception-safe termination that is VERIFIED (a decoder that survives termination is ERR-INTERNAL). The Job Object
is used for termination only when attachment succeeded; otherwise the process is killed directly.
Windows engineering control only: a Job Object with KILL_ON_JOB_CLOSE and ActiveProcessLimit=1 (no child processes); the
process is assigned right after creation, so a child spawned in that first instant is not covered (apktool decode spawns none).
POSIX: a new session; termination kills the whole process group.
"""
from __future__ import annotations

import os
import signal
import stat
import subprocess
import time
from pathlib import Path

from .codes import parser_error, reject
from .limits import Limits
from .toolchain import Toolchain

_STDERR_TAIL = 64 * 1024


class DecoderTerminationError(RuntimeError):
    """The decoder process could not be verified as terminated."""


def _env(tc: Toolchain, tmp: Path, home: Path) -> dict:
    if os.name == "nt":
        return {"SystemRoot": os.environ.get("SystemRoot", r"C:\Windows"), "TEMP": str(tmp), "TMP": str(tmp),
                "USERPROFILE": str(home), "PATH": str(tc.java.parent)}
    return {"PATH": "/usr/bin:/bin", "HOME": str(home), "TMPDIR": str(tmp), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}


def _bytes_written(root: Path) -> tuple[int, bool]:
    total, link = 0, False
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in filenames + dirnames:
            st = os.lstat(os.path.join(dirpath, name))
            if stat.S_ISLNK(st.st_mode):
                link = True
            elif stat.S_ISREG(st.st_mode):
                total += st.st_size
    return total, link


class _WinJob:
    """Windows Job Object: kill-on-close and a one-process limit (engineering control)."""

    def __init__(self):
        import ctypes
        from ctypes import wintypes
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.k.CreateJobObjectW.restype = wintypes.HANDLE
        self.k.OpenProcess.restype = wintypes.HANDLE
        self.handle = self.k.CreateJobObjectW(None, None)
        if not self.handle:
            raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")

        class BASIC(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class IOC(ctypes.Structure):
            _fields_ = [(n, ctypes.c_uint64) for n in ("r", "w", "o", "rb", "wb", "ob")]

        class EXT(ctypes.Structure):
            _fields_ = [("Basic", BASIC), ("Io", IOC), ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        info = EXT()
        info.Basic.LimitFlags = 0x2000 | 0x0008          # KILL_ON_JOB_CLOSE | ACTIVE_PROCESS
        info.Basic.ActiveProcessLimit = 1
        if not self.k.SetInformationJobObject(self.handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
            raise OSError(ctypes.get_last_error(), "SetInformationJobObject failed")

    def assign(self, pid: int) -> None:
        import ctypes
        h = self.k.OpenProcess(0x0001 | 0x0100, False, pid)   # PROCESS_TERMINATE | PROCESS_SET_QUOTA
        if not h:
            raise OSError(ctypes.get_last_error(), "OpenProcess failed")
        try:
            if not self.k.AssignProcessToJobObject(self.handle, h):
                raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject failed")
        finally:
            self.k.CloseHandle(h)

    def terminate(self) -> None:
        import ctypes
        if not self.k.TerminateJobObject(self.handle, 1):
            raise OSError(ctypes.get_last_error(), "TerminateJobObject failed")

    def close(self) -> None:
        if self.handle:
            self.k.CloseHandle(self.handle)               # KILL_ON_JOB_CLOSE: anything left in the job dies here
            self.handle = None


def _direct_kill(proc: subprocess.Popen) -> None:
    """Terminate the process itself (and its POSIX process group). Never relies on a Job Object."""
    try:
        if os.name == "nt":
            proc.kill()
        elif proc.pid > 1:                                  # never signal pgid 0/1 (own or init's group)
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _terminate(proc: subprocess.Popen, job=None, *, attached: bool = False, grace: float = 5.0) -> None:
    """Kill the decoder and VERIFY it is gone; raise DecoderTerminationError otherwise.

    The Job Object is used only if the process was actually ATTACHED to it. Terminating a job the process never joined (an
    empty job) kills nothing, so an unattached process is always terminated directly. Even for an attached process, a job
    termination that does not end the process within ``grace`` seconds falls back to a direct kill."""
    steps = []
    if proc.poll() is None:
        if attached and job is not None:
            try:
                job.terminate()
                steps.append("job")
            except OSError:
                steps.append("job-failed")
            try:
                proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                pass
        if proc.poll() is None:
            _direct_kill(proc)
            steps.append("direct")
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        pass
    if proc.poll() is None:
        raise DecoderTerminationError(
            f"decoder process survived termination (job attached: {attached}; steps: {','.join(steps) or 'none'})")


def decode_manifest(apk_bytes: bytes, workdir: Path, tc: Toolchain, limits: Limits,
                    deadline: float | None = None) -> tuple[bytes, dict]:
    """Decode ``apk_bytes`` (already admitted and pre-scanned). Return (manifest bytes, diagnostics). Raises Outcome on failure."""
    workdir = Path(workdir)
    if any(workdir.iterdir()):
        raise RuntimeError("decoder workdir must be empty and job-private")
    deadline = time.monotonic() + limits.wall_seconds if deadline is None else deadline
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise reject("REJECT-WALL")
    dirs = {k: workdir / k for k in ("in", "fw", "tmp", "home")}
    for d in dirs.values():
        d.mkdir()
    apk, out = dirs["in"] / "input.apk", workdir / "out"
    with open(apk, "xb") as fh:
        fh.write(apk_bytes)
    argv = tc.decoder_argv(heap_bytes=limits.heap_bytes, apk=apk, out=out, frame=dirs["fw"], tmp=dirs["tmp"],
                           home=dirs["home"])
    log = workdir / "decoder.log"
    kwargs = dict(stdin=subprocess.DEVNULL, cwd=str(dirs["tmp"]), env=_env(tc, dirs["tmp"], dirs["home"]))
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    t0 = time.monotonic()
    timed_out, job, proc, attached = False, None, None, False
    try:
        with open(log, "wb") as lf:
            if os.name == "nt":
                job = _WinJob()
            proc = subprocess.Popen(argv, stdout=lf, stderr=subprocess.STDOUT, **kwargs)
            if job is not None:
                job.assign(proc.pid)                        # may raise: the process is then NOT in the job
                attached = True
            try:
                rc = proc.wait(timeout=max(remaining, 0.001))
            except subprocess.TimeoutExpired:
                timed_out = True
                rc = None
    finally:
        try:
            if proc is not None:
                _terminate(proc, job, attached=attached)    # always, also on exceptions; raises if not verified dead
        finally:
            if job is not None:
                job.close()
    diag = {"decoder_exit": None if timed_out else rc, "decoder_ms": int((time.monotonic() - t0) * 1000),
            "timed_out": timed_out, "terminated_verified": True}
    if timed_out:
        raise reject("REJECT-WALL")
    written, has_link = _bytes_written(workdir)
    written -= len(apk_bytes)
    diag["bytes_written"] = written
    if written > limits.disk_bytes:
        raise reject("REJECT-DISK")
    if has_link:
        raise reject("REJECT-SYMLINK")
    if rc != 0:
        with open(log, "rb") as lf:
            lf.seek(max(0, log.stat().st_size - _STDERR_TAIL))
            tail = lf.read()
        if b"OutOfMemoryError" in tail:
            raise reject("REJECT-MEM")
        raise parser_error("ERR-DECOMPILE")
    manifest = out / "AndroidManifest.xml"
    try:
        st = os.lstat(manifest)
    except FileNotFoundError:
        raise parser_error("ERR-DECOMPILE") from None
    if not stat.S_ISREG(st.st_mode):
        raise parser_error("ERR-DECOMPILE")
    return manifest.read_bytes(), diag
