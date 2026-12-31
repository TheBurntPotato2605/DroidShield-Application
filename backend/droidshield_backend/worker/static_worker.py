"""DroidShield static-extraction worker (runs on Ubuntu as the restricted account ``apkworker`` inside a network-less systemd unit).

Standard library + the hash-verified apkx bundle only. It never opens a network socket, never reads credentials and never
executes APK content (apkx only decodes the manifest through the pinned apktool/JRE). One job at a time.

Spool protocol (fixed file names, no user-controlled paths; job ids are ``an_`` + 32 hex, validated on every read):
  <spool>/inbox/<id>.apk       written by the trusted transport (droidshield-transport), read-only for this worker
  <spool>/inbox/<id>.cancel    cancellation request from the transport
  <spool>/outbox/<id>.running  created by the worker when it starts the job
  <spool>/outbox/<id>.record.json   canonical droidshield-extract-record/1 bytes (EXTRACTED / REJECT_UNSAFE / PARSER_ERROR)
  <spool>/outbox/<id>.status.json   {"schema":"droidshield-worker-status/1","job_id":..,"status":"CANCELLED|TIMEOUT|DISK_LIMIT|WORKER_FAILED"}
  <spool>/outbox/heartbeat.json     refreshed every ~2 s
The parser (apktool JVM) runs in a child process group started by this worker; cancellation and the hard timeout kill the whole group.

    python3 -B -s -E static_worker.py serve  --bundle DIR --spool DIR --work DIR [--limits FILE] [--max-jobs N]
                                          [--extractor manifest|full --full-src DIR_CONTAINING_apkx_full]
                                          [--require-sandbox] [--verify-sums /opt/droidshield-worker/SHA256SUMS]   (production unit: both, fail closed)
    python3 -B -s -E static_worker.py identity --bundle DIR --work DIR
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

JOB_ID = re.compile(r"an_[0-9a-f]{32}")
STATUS_SCHEMA = "droidshield-worker-status/1"
HEARTBEAT_SECONDS = 2.0
KILL_GRACE = 5.0


def _atomic_write(path: Path, data: bytes, mode: int = 0o644) -> None:
    tmp = path.with_name("." + path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _load_bundle(bundle: Path):
    sys.path.insert(0, str(bundle))
    from apkx.extract.extractor import ApkExtractor, load_limits  # noqa: PLC0415
    from apkx.extract.toolchain import Toolchain  # noqa: PLC0415
    return ApkExtractor, load_limits, Toolchain


def _build_extractor(bundle: Path, work: Path, limits_file: Path | None, extractor: str = "manifest",
                     full_src: Path | None = None):
    ApkExtractor, load_limits, Toolchain = _load_bundle(bundle)
    limits = load_limits(limits_file or bundle / "apkx" / "conformance" / "ROUTE_B_LIMITS.json")
    tc = Toolchain.from_vendor(bundle / "apkx" / "vendor")
    if extractor == "full":
        if full_src is None:
            raise SystemExit("--full-src (directory containing apkx_full/) is required for --extractor full")
        sys.path.insert(1, str(full_src))
        from apkx_full.extractor_full import ApkExtractorFull  # noqa: PLC0415
        return ApkExtractorFull(toolchain=tc, limits=limits, workroot=work), limits
    return ApkExtractor(toolchain=tc, limits=limits, workroot=work), limits


def _ex_from(args, work):
    return _build_extractor(Path(args.bundle), work, Path(args.limits) if args.limits else None, args.extractor,
                            Path(args.full_src) if args.full_src else None)


def _children_map() -> dict:
    """ppid -> [pid] from /proc (Linux). The unit runs with ProtectProc=invisible: only this account's processes are visible."""
    m: dict = {}
    try:
        names = os.listdir("/proc")
    except OSError:
        return m
    for d in names:
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/stat", "rb") as fh:
                raw = fh.read()
            ppid = int(raw[raw.rindex(b")") + 2:].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        m.setdefault(ppid, []).append(int(d))
    return m


def descendants(pid: int) -> list:
    m, out, todo = _children_map(), [], [pid]
    while todo:
        for c in m.get(todo.pop(), []):
            out.append(c)
            todo.append(c)
    return out


def kill_tree(proc: subprocess.Popen) -> None:
    """Terminate the job's whole process TREE, not just its process group: the decoder starts the JVM in its own session
    (apkx decode.py: start_new_session=True), which a killpg of the child's group would never reach. Descendants are collected
    while the parent is still alive, frozen (SIGSTOP, so nothing can fork), then killed; the sweep repeats until none is left."""
    alive_at_start = proc.poll() is None
    if os.name == "nt":
        if alive_at_start:
            try:
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, timeout=20)
            except (subprocess.TimeoutExpired, OSError):
                pass
    else:
        for _ in range(8):
            pids = descendants(proc.pid) + ([proc.pid] if proc.poll() is None else [])
            if not pids:
                break
            for sig in (signal.SIGSTOP, signal.SIGKILL):
                for p in pids:
                    try:
                        os.kill(p, sig)
                    except (ProcessLookupError, PermissionError):
                        pass
            time.sleep(0.1)
        if alive_at_start:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
    try:
        proc.wait(timeout=KILL_GRACE)
    except subprocess.TimeoutExpired:
        pass


def sweep_strays() -> int:
    """After every job: anything still descended from the worker (orphans adopted through the subreaper) is a stray; kill it."""
    if os.name == "nt":
        return 0
    n = 0
    for _ in range(4):
        pids = descendants(os.getpid())
        if not pids:
            break
        for sig in (signal.SIGSTOP, signal.SIGKILL):
            for p in pids:
                try:
                    os.kill(p, sig)
                except (ProcessLookupError, PermissionError):
                    pass
        n += len(pids)
        time.sleep(0.1)
        while True:                                   # reap what we adopted
            try:
                if os.waitpid(-1, os.WNOHANG)[0] == 0:
                    break
            except ChildProcessError:
                break
    return n


def become_subreaper() -> bool:
    """Linux: orphans of the job's process tree are re-parented to the worker, so they stay findable (PR_SET_CHILD_SUBREAPER). The result
    is READ BACK (PR_GET_CHILD_SUBREAPER): True only if the kernel confirms it."""
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(36, 1, 0, 0, 0) != 0:
            return False
        val = ctypes.c_int(0)
        return libc.prctl(37, ctypes.byref(val), 0, 0, 0) == 0 and val.value == 1
    except Exception:  # noqa: BLE001
        return False


def proc_starttime(pid: int):
    """Field 22 of /proc/PID/stat (clock ticks since boot): with the PID it identifies one process INSTANCE."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            raw = fh.read()
        return int(raw[raw.rindex(b")") + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def heartbeat_doc(identity: str, limits_profile: str, *, busy: bool, subreaper: bool, sandbox_enforced: bool, cleanup_ok: bool = True) -> dict:
    """The heartbeat contract. The transport passes EVERY scalar field through to the backend, whose isolation check requires
    sandbox_enforced, subreaper, cleanup_ok and a pid/proc_start matching the systemd service instance."""
    return {"schema": "droidshield-worker-heartbeat/1", "time": time.time(), "pid": os.getpid(), "proc_start": proc_starttime(os.getpid()),
            "identity_sha256": identity, "limits_profile": limits_profile, "busy": busy, "subreaper": subreaper,
            "sandbox_enforced": sandbox_enforced, "cleanup_ok": cleanup_ok}


def confirm_cleanup(proc: subprocess.Popen, jobdir: Path) -> bool:
    """Terminate the job's tree, sweep strays, remove the job directory and CONFIRM all three. False means the worker must not go on."""
    for _ in range(6):
        kill_tree(proc)
        sweep_strays()
        if proc.poll() is not None and not descendants(os.getpid()):
            break
        time.sleep(0.2)
    shutil.rmtree(jobdir, ignore_errors=True)
    return proc.poll() is not None and not descendants(os.getpid()) and not jobdir.exists()


def tree_bytes(root: Path, cap: int) -> int:
    """Bytes below ``root`` (regular files only, links not followed); stops early once ``cap`` is exceeded."""
    total, stack = 0, [str(root)]
    while stack:
        try:
            with os.scandir(stack.pop()) as it:
                for e in it:
                    try:
                        if e.is_symlink():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        else:
                            total += e.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
        if total > cap:
            return total
    return total


class DiskWatch:
    """Rate-limited check (once a second) that a job directory has not outgrown its cap while the decoder is still writing."""

    def __init__(self, root: Path, cap: int):
        self.root, self.cap, self.last = root, cap, time.monotonic()

    def exceeded(self) -> bool:
        if time.monotonic() - self.last < 1.0:
            return False
        self.last = time.monotonic()
        return tree_bytes(self.root, self.cap) > self.cap


def run_job_child(args) -> int:
    """Child process: extract ONE input and write the canonical record bytes to --out. Exit codes: 0 ok, 3 binding error."""
    ex, _limits = _ex_from(args, Path(args.work))
    from apkx.extract import zipguard  # noqa: PLC0415
    try:
        res = ex.extract_file(args.input)
    except zipguard.InputBindingError:
        return 3
    Path(args.out).write_bytes(res.record_bytes)
    if getattr(args, 'evidence_out', None) and getattr(args, 'job_id', None) and res.record['extraction_status'] == 'EXTRACTED':
        try:
            from apkx_full.evidence_schema import bind
            payload = getattr(res, 'code_evidence', None)
            if payload is not None:
                raw = bind(payload, job_id=args.job_id, apk_sha256=res.record['input_sha256'],
                           core_bytes=res.record_bytes, identity=ex.identity_sha256)
                Path(args.evidence_out).write_bytes(raw)
        except Exception:
            try:
                Path(args.evidence_out).unlink(missing_ok=True)  # optional evidence only
            except OSError:
                pass
    return 0


def read_optional_evidence(path):
    """Bounded regular-file read before job-private cleanup; never follows links."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0))
        try:
            st = os.fstat(fd)
            if (st.st_mode & 0o170000) != 0o100000 or st.st_nlink != 1 or st.st_size > 65536:
                return None
            with os.fdopen(fd, 'rb', closefd=False) as fh:
                raw = fh.read(65537)
            return raw if len(raw) <= 65536 else None
        finally:
            os.close(fd)
    except OSError:
        return None


def publish_result(outbox, job_id, core_bytes, evidence_bytes):
    # The canonical core record is the completion marker and is published LAST.
    if evidence_bytes is not None and len(evidence_bytes) <= 65536:
        try:
            _atomic_write(outbox / f'{job_id}.evidence.json', evidence_bytes)
        except OSError:
            try:
                (outbox / f'{job_id}.evidence.json').unlink(missing_ok=True)
            except OSError:
                pass  # consumer binding/validation will reject any stale or malformed sidecar
    _atomic_write(outbox / f'{job_id}.record.json', core_bytes)


def _status(outbox: Path, job_id: str, status: str) -> None:
    (outbox / f'{job_id}.evidence.json').unlink(missing_ok=True)
    (outbox / f'.{job_id}.evidence.json.tmp').unlink(missing_ok=True)
    body = {"schema": STATUS_SCHEMA, "job_id": job_id, "status": status}
    _atomic_write(outbox / f"{job_id}.status.json", json.dumps(body, sort_keys=True, separators=(",", ":")).encode())


def sandbox_facts() -> dict:
    """What THIS process can observe about its own confinement (Linux). Used by --require-sandbox and by the isolation probe."""
    facts = {"uid": os.getuid(), "euid": os.geteuid(), "cap_eff": None, "no_new_privs": None, "seccomp": None, "interfaces": None,
             "inet_socket": None, "inet6_socket": None, "netlink_socket": None}
    try:
        with open("/proc/self/status") as fh:
            for line in fh:
                k, _, v = line.partition(":")
                if k == "CapEff":
                    facts["cap_eff"] = v.strip()
                elif k == "NoNewPrivs":
                    facts["no_new_privs"] = v.strip()
                elif k == "Seccomp":
                    facts["seccomp"] = v.strip()
    except OSError:
        pass
    try:
        import socket
        # /proc/self/net/dev, NOT socket.if_nameindex(): glibc's if_nameindex opens a netlink socket, which the unit forbids
        with open("/proc/self/net/dev") as fh:
            facts["interfaces"] = sorted(l.split(":", 1)[0].strip() for l in fh.read().splitlines()[2:] if ":" in l)
        for key, fam in (("inet_socket", socket.AF_INET), ("inet6_socket", socket.AF_INET6),
                         ("netlink_socket", getattr(socket, "AF_NETLINK", -1))):
            try:
                socket.socket(fam, socket.SOCK_DGRAM).close()
                facts[key] = "CREATED"
            except OSError as exc:
                facts[key] = "DENIED"
    except Exception:  # noqa: BLE001
        pass
    return facts


def assert_sandbox() -> None:
    """Fail closed (exit 4) unless the process is confined as the production unit promises. Defence in depth: it does not trust
    that the unit file was applied as written."""
    f = sandbox_facts()
    problems = []
    if f["euid"] == 0 or f["uid"] == 0:
        problems.append("running as root")
    if f["cap_eff"] != "0000000000000000":
        problems.append("capabilities present")
    if f["no_new_privs"] != "1":
        problems.append("NoNewPrivs not set")
    if f["interfaces"] != ["lo"]:
        problems.append("network interfaces other than loopback")
    if f["inet_socket"] != "DENIED" or f["inet6_socket"] != "DENIED":
        problems.append("IP sockets can be created")
    if problems:
        print("SANDBOX NOT ESTABLISHED, refusing to start: " + "; ".join(problems), file=sys.stderr, flush=True)
        raise SystemExit(4)


def verify_sums(sums_file: Path) -> None:
    """Fail closed (exit 5) if any file listed in the root-written SHA256SUMS differs, or the list is empty."""
    import hashlib
    root, bad, n = sums_file.parent, [], 0
    try:
        lines = sums_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        print("code hash list unreadable, refusing to start", file=sys.stderr, flush=True)
        raise SystemExit(5)
    for line in lines:
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        name = parts[1].strip().lstrip("*")
        name = name[2:] if name.startswith("./") else name
        n += 1
        try:
            if ".." in Path(name).parts or hashlib.sha256((root / name).read_bytes()).hexdigest() != parts[0]:
                bad.append(name)
        except OSError:
            bad.append(name)
    if n == 0 or bad:
        print(f"code integrity check failed ({len(bad)} file(s)), refusing to start", file=sys.stderr, flush=True)
        raise SystemExit(5)


def serve(args) -> int:
    if args.verify_sums:
        verify_sums(Path(args.verify_sums))
    if args.require_sandbox:
        assert_sandbox()
    subreaper = become_subreaper()
    if args.require_sandbox and not subreaper:
        print("SUBREAPER NOT AVAILABLE, refusing to start (orphaned decoders could not be found and killed)", file=sys.stderr, flush=True)
        return 6
    spool, bundle, work = Path(args.spool), Path(args.bundle), Path(args.work)
    inbox, outbox = spool / "inbox", spool / "outbox"
    for d in (inbox, outbox):
        if not d.is_dir():
            print(f"spool directory missing: {d}", file=sys.stderr)
            return 2
    work.mkdir(parents=True, exist_ok=True)
    for stale in list(work.glob("jw-*")) + list(work.glob("*.record")):         # leftovers of a previous crash: this account's own scratch only
        shutil.rmtree(stale, ignore_errors=True) if stale.is_dir() else stale.unlink(missing_ok=True)
    ex, limits = _ex_from(args, work / "ident")
    identity = ex.identity_sha256
    hard_timeout = limits.wall_seconds + 60
    done, jobs = set(), 0
    last_hb = [0.0]

    def beat(busy: bool, cleanup_ok: bool = True, force: bool = False):
        """Written between jobs AND while a job runs (a long job must not make the worker look dead)."""
        if force or time.monotonic() - last_hb[0] >= HEARTBEAT_SECONDS:
            hb = heartbeat_doc(identity, limits.profile, busy=busy, subreaper=subreaper, sandbox_enforced=bool(args.require_sandbox),
                               cleanup_ok=cleanup_ok)
            _atomic_write(outbox / "heartbeat.json", json.dumps(hb).encode())
            last_hb[0] = time.monotonic()

    print(f"worker up; extractor identity {identity}; limits {limits.profile}; subreaper={subreaper}", flush=True)
    while True:
        beat(False)
        job = None
        for p in sorted(inbox.glob("an_*.apk")):
            jid = p.name[:-4]
            if JOB_ID.fullmatch(jid) and jid not in done and not (outbox / f"{jid}.record.json").exists() \
                    and not (outbox / f"{jid}.status.json").exists() and p.is_file() and not p.is_symlink():
                job = jid
                break
        if job is None:
            if args.max_jobs and jobs >= args.max_jobs:
                return 0
            time.sleep(0.25)
            continue
        done.add(job)
        jobs += 1
        (outbox / f'{job}.evidence.json').unlink(missing_ok=True)
        (outbox / f'.{job}.evidence.json.tmp').unlink(missing_ok=True)
        _atomic_write(outbox / f"{job}.running", b"")
        if (inbox / f"{job}.cancel").exists():
            _status(outbox, job, "CANCELLED")
            continue
        out = work / f"{job}.record"
        jobdir = work / f"jw-{job}"
        shutil.rmtree(jobdir, ignore_errors=True)
        jobdir.mkdir(parents=True)
        cmd = [sys.executable, "-B", "-s", "-E", str(Path(__file__).resolve()), "child", "--bundle", str(bundle), "--work",
               str(jobdir), "--input", str(inbox / f"{job}.apk"), "--out", str(out)]
        cmd += ['--job-id', job, '--evidence-out', str(jobdir / 'evidence.json')]
        if args.limits:
            cmd += ["--limits", args.limits]
        cmd += ["--extractor", args.extractor] + (["--full-src", args.full_src] if args.full_src else [])
        kw = {"start_new_session": True} if os.name != "nt" else {"creationflags": 0x00000200}   # new process group
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)
        t0, outcome = time.monotonic(), None
        disk = DiskWatch(jobdir, limits.disk_bytes + limits.comp_bytes)     # decoded output + the input copy the decoder makes
        while outcome is None:
            beat(True)
            if proc.poll() is not None:
                outcome = "EXITED"
            elif (inbox / f"{job}.cancel").exists():
                outcome = "CANCELLED"
            elif time.monotonic() - t0 > hard_timeout:
                outcome = "TIMEOUT"
            elif disk.exceeded():
                outcome = "DISK_LIMIT"          # the decoder's own disk check runs only AFTER decoding; this stops a runaway while it writes
            else:
                time.sleep(0.2)
        # --- the tree must be gone, and CONFIRMED gone, BEFORE anything is published
        evidence_bytes = read_optional_evidence(jobdir / 'evidence.json') if outcome == 'EXITED' and proc.returncode == 0 else None
        cleaned = confirm_cleanup(proc, jobdir)
        if not cleaned:
            _status(outbox, job, "WORKER_FAILED")                       # tell the backend, trust nothing the job produced
            out.unlink(missing_ok=True)
            beat(False, cleanup_ok=False, force=True)
            print("PROCESS-TREE CLEANUP NOT CONFIRMED, stopping the worker (systemd kills the control group and restarts it)",
                  file=sys.stderr, flush=True)
            return 7
        try:
            if outcome == "EXITED":
                if proc.returncode == 0 and out.is_file() and out.stat().st_size <= limits.record_bytes:
                    publish_result(outbox, job, out.read_bytes(), evidence_bytes)
                else:
                    _status(outbox, job, "WORKER_FAILED")
            else:
                _status(outbox, job, outcome)
        finally:
            out.unlink(missing_ok=True)


def identity(args) -> int:
    ex, limits = _ex_from(args, Path(args.work))
    print(json.dumps({"identity_sha256": ex.identity_sha256, "semantic_sha256": ex.semantic_sha256, "limits_profile": limits.profile,
                      "profile": ex.tc.profile}))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("serve", "child", "identity"):
        p = sub.add_parser(name)
        p.add_argument("--bundle", required=True)
        p.add_argument("--work", required=True)
        p.add_argument("--limits")
        p.add_argument("--extractor", choices=("manifest", "full"), default="manifest")
        p.add_argument("--full-src")
        if name == "serve":
            p.add_argument("--spool", required=True)
            p.add_argument("--max-jobs", type=int, default=0)
            p.add_argument("--require-sandbox", action="store_true", help="exit 4 unless confined (root-less, no caps, NoNewPrivs, loopback only)")
            p.add_argument("--verify-sums", help="exit 5 unless every file in this SHA256SUMS matches (production: /opt/droidshield-worker/SHA256SUMS)")
        if name == "child":
            p.add_argument("--input", required=True)
            p.add_argument("--out", required=True)
            p.add_argument("--evidence-out")
            p.add_argument("--job-id", type=lambda v: v if JOB_ID.fullmatch(v) else ap.error("invalid job id"))
    a = ap.parse_args(argv)
    return {"serve": serve, "child": run_job_child, "identity": identity}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
