"""Trusted transport helper (runs on Ubuntu as ``droidshield-transport``, invoked over SSH by the Windows backend). It is the ONLY component that
exchanges files with the host. It never parses an APK. Fixed vocabulary, one JSON line of output, no shell, no caller-chosen paths:
the spool root comes from the command line fixed by the backend configuration and every job id must match ``an_`` + 32 hex.

    worker_transport.py --spool DIR put <id> <size>   (APK bytes on stdin, exactly <size> bytes)
    worker_transport.py --spool DIR poll <id>
    worker_transport.py --spool DIR cancel <id>
    worker_transport.py --spool DIR clean <id>
    worker_transport.py --spool DIR health
    worker_transport.py --spool DIR attest      (production only: read-only facts for the backend's isolation check)

SECURITY: everything under outbox/ is written by the parser account and must be treated as attacker-controlled. Every read of such a
file goes through ``safe_read``: O_NOFOLLOW (no symlink can redirect a read to a credential), regular file only, exactly one link,
size-capped, read from the already-opened descriptor (no check-then-open race).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

JOB_ID = re.compile(r"an_[0-9a-f]{32}")
MAX_APK = 268_435_456            # input_cap_bytes of the Route B profile
MAX_SIDECAR = 65536
MAX_RECORD = 200_000             # L_record is 140,677 B


def out(obj) -> int:
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    return 0


def safe_read(path, limit: int, single_link: bool = True):
    """Return up to ``limit``+1 bytes of a regular, non-symlink file, or None. Never follows links; no check-then-open race."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if (st.st_mode & 0o170000) != 0o100000 or (single_link and st.st_nlink != 1):
            return None
        chunks, got = [], 0
        while got <= limit:
            b = os.read(fd, min(1 << 16, limit + 1 - got))
            if not b:
                break
            chunks.append(b)
            got += len(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


def regular(p: Path) -> bool:
    """True for a regular, non-symlink, single-link file (existence probe only; contents are read through safe_read)."""
    try:
        st = os.lstat(p)
    except OSError:
        return False
    return (st.st_mode & 0o170000) == 0o100000 and st.st_nlink == 1


# ---------------------------------------------------------------------------------------------- attestation facts (production)
# Facts only; the backend decides (droidshield_backend/isolation.py). The verifier (root, prod/verify_isolation.py) imports THIS module from the
# installed copy, so the attestation it writes and the live facts the backend receives are computed by the very same functions.
UNIT = "droidshield-worker.service"
UNIT_FILE = Path("/etc/systemd/system/droidshield-worker.service")
CODE_ROOT = Path("/opt/droidshield-worker")
BUNDLE_DIR = Path("/opt/droidshield-extractor/bundle")
BOOT_ID_FILE = Path("/proc/sys/kernel/random/boot_id")
OWNER_UID = 0
ATTEST_MAX = 262144
EVIDENCE_MAX = 4 << 20
HB_MAX = 4096
EXTRA_PROPS = ("LoadState", "ActiveState", "SubState", "MainPID", "User", "InvocationID", "NeedDaemonReload", "DropInPaths", "FragmentPath")
CONFIG_EXTRA = ("LoadState", "NeedDaemonReload", "DropInPaths", "FragmentPath", "User")      # stable configuration facts (NOT the volatile runtime ones)


def perm_ok(st) -> bool:
    """Owned by the trusted owner (root) and not writable by group or others."""
    return st.st_uid == OWNER_UID and not (st.st_mode & 0o022)


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def sha256_file(p: Path):
    raw = safe_read(p, 64 << 20, single_link=False)
    return None if raw is None else hashlib.sha256(raw).hexdigest()


def _stream_sha256(path) -> str:
    h = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            h.update(b)
    finally:
        os.close(fd)
    return h.hexdigest()


def _parse_sums(raw: bytes) -> dict:
    listed = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            name = parts[1].strip().lstrip("*")
            listed[name[2:] if name.startswith("./") else name] = parts[0]
    return listed


def code_state() -> dict:
    """The installed code tree against its root-written SHA256SUMS; root ownership, no group/other write bit anywhere, no unlisted file."""
    sums_raw = safe_read(CODE_ROOT / "SHA256SUMS", 1 << 20, single_link=False)
    res = {"sums_sha256": None, "files_checked": 0, "files_ok": False, "perms_ok": False, "extra_files": None}
    if sums_raw is None:
        return res
    res["sums_sha256"] = hashlib.sha256(sums_raw).hexdigest()
    listed, ok = _parse_sums(sums_raw), True
    for rel, h in listed.items():
        ok &= ".." not in Path(rel).parts and sha256_file(CODE_ROOT / rel) == h
    res["files_checked"], res["files_ok"] = len(listed), bool(ok and listed)
    perms, extra = True, 0
    for dp, dns, fns in os.walk(CODE_ROOT, followlinks=False):
        for n in dns + fns:
            full = Path(dp) / n
            try:
                stt = os.lstat(full)
            except OSError:
                perms = False
                continue
            perms &= perm_ok(stt) and (stt.st_mode & 0o170000) in (0o100000, 0o040000)
            if n in fns:
                rel = full.relative_to(CODE_ROOT).as_posix()
                extra += int(rel not in listed and rel != "SHA256SUMS")
    res["perms_ok"], res["extra_files"] = bool(perms), extra
    return res


def bundle_state() -> dict:
    """BUNDLE INTEGRITY CONTRACT (see prod/bundle_contract.json). The pinned apkx bundle is judged by its CONTENTS and OWNERSHIP, not by the
    hash of its checksum list alone (that list covers only 187 files and none of the JRE):
      1. every file listed in BUNDLE/SHA256SUMS is a regular file whose SHA-256 matches;
      2. ``tree_sha256`` = SHA-256 over every entry of the whole bundle (relative path, type, mode, content hash / link target), so the JRE and
         apktool are covered as well; the verifier additionally proves, with the extractor's own pin check, that this tree is the pinned toolchain;
      3. every entry is owned by the trusted owner (root); no file or directory is group/other-writable; every symlink resolves inside the bundle;
         no special files."""
    root = BUNDLE_DIR
    res = {"sums_sha256": None, "sums_listed": 0, "sums_ok": False, "tree_sha256": None, "tree_entries": 0, "perms_ok": False, "symlinks_ok": False}
    sums_raw = safe_read(root / "SHA256SUMS", 1 << 20, single_link=False)
    if sums_raw is None:
        return res
    res["sums_sha256"] = hashlib.sha256(sums_raw).hexdigest()
    listed = _parse_sums(sums_raw)
    ok = bool(listed)
    for rel, h in listed.items():
        try:
            st = os.lstat(root / rel)
            ok &= ".." not in Path(rel).parts and (st.st_mode & 0o170000) == 0o100000 and _stream_sha256(root / rel) == h
        except OSError:
            ok = False
    res["sums_listed"], res["sums_ok"] = len(listed), bool(ok)
    real_root = os.path.realpath(root)
    entries, perms, links = [], True, True
    try:
        for dp, dns, fns in os.walk(root, followlinks=False):
            dns.sort()
            for n in sorted(dns + fns):
                full = Path(dp) / n
                st = os.lstat(full)
                rel, kind = full.relative_to(root).as_posix(), st.st_mode & 0o170000
                if kind == 0o120000:
                    target = os.readlink(full)
                    resolved = os.path.realpath(full)
                    links &= os.path.commonpath([real_root, resolved]) == real_root
                    perms &= st.st_uid == OWNER_UID
                    entries.append(["L", rel, target])
                elif kind == 0o040000:
                    perms &= perm_ok(st)
                    entries.append(["D", rel, st.st_mode & 0o7777])
                elif kind == 0o100000:
                    perms &= perm_ok(st)
                    entries.append(["F", rel, st.st_mode & 0o7777, _stream_sha256(full)])
                else:
                    perms = False
                    entries.append(["X", rel])
    except (OSError, ValueError):
        return res
    res["tree_sha256"], res["tree_entries"] = hashlib.sha256(canonical(entries)).hexdigest(), len(entries)
    res["perms_ok"], res["symlinks_ok"] = bool(perms), bool(links)
    return res


def expected_properties() -> dict | None:
    raw = safe_read(CODE_ROOT / "prod" / "expected_unit_properties.json", 1 << 16, single_link=False)
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def parse_tmpfs(value: str) -> dict:
    """`systemctl show` TemporaryFileSystem value ("/run:ro,nosuid,nodev,noexec /x:...") -> {path: frozenset(options)}."""
    out = {}
    for ent in (value or "").split():
        path, _, opts = ent.partition(":")
        out[path] = frozenset(o for o in opts.split(",") if o)
    return out


def property_keys(expected: dict) -> list:
    return sorted({*expected.get("equals", {}), *expected.get("contains_all", {}), *expected.get("path_sets", {}), *expected.get("starts_with", {}),
                   *expected.get("tmpfs_mounts", {}), *EXTRA_PROPS})


def normalize_props(show: dict, expected: dict) -> dict:
    """The effective systemd configuration (as ``systemctl show`` reports it, i.e. after ALL drop-ins and overrides) reduced to the
    properties the expectation covers; path lists are order-insensitive."""
    sets = set(expected.get("path_sets", {})) | {"DropInPaths"}
    out = {}
    for k in sorted({*expected.get("equals", {}), *expected.get("contains_all", {}), *expected.get("path_sets", {}), *expected.get("starts_with", {}),
                     *expected.get("tmpfs_mounts", {}), *CONFIG_EXTRA}):         # volatile runtime properties (InvocationID, MainPID, state) are bound separately, as the service instance
        v = (show.get(k) or "").strip()
        if k in expected.get("tmpfs_mounts", {}):
            out[k] = sorted(f"{p}:{','.join(sorted(o))}" for p, o in parse_tmpfs(v).items())
        else:
            out[k] = sorted(x.lstrip("-+!") for x in v.split() if x) if k in sets else v
    return out


def proc_starttime(pid: int):
    try:
        raw = safe_read(Path(f"/proc/{pid}/stat"), 4096, single_link=False)
        return int(raw[raw.rindex(b")") + 2:].split()[19]) if raw else None
    except (ValueError, IndexError):
        return None


def systemd_show(keys) -> dict:
    import subprocess
    try:
        cmd = ["/usr/bin/systemctl", "show", UNIT] + [a for k in keys for a in ("-p", k)]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=10, env={"PATH": "/usr/bin:/bin"})
        return dict(l.split("=", 1) for l in p.stdout.splitlines() if "=" in l)
    except (OSError, subprocess.SubprocessError):
        return {}


def systemd_state() -> dict:
    exp = expected_properties()
    keys = property_keys(exp) if exp else list(EXTRA_PROPS)
    show = systemd_show(keys)
    try:
        main_pid = int(show.get("MainPID") or 0)
    except ValueError:
        main_pid = 0
    st = {k: show.get(k) for k in ("LoadState", "ActiveState", "SubState", "MainPID", "User", "InvocationID", "NeedDaemonReload",
                                   "DropInPaths", "FragmentPath")}
    st["proc_starttime"] = proc_starttime(main_pid) if main_pid > 0 else None
    st["effective_props_sha256"] = hashlib.sha256(canonical(normalize_props(show, exp))).hexdigest() if exp and show else None
    return st


def owned_file_ok(p: Path) -> bool:
    try:
        st = os.lstat(p)
    except OSError:
        return False
    return (st.st_mode & 0o170000) == 0o100000 and st.st_nlink == 1 and perm_ok(st)


def heartbeat_fields(spool: Path):
    raw = safe_read(spool / "outbox" / "heartbeat.json", HB_MAX)
    try:
        hb = json.loads(raw) if raw and len(raw) <= HB_MAX else None
    except ValueError:
        return None
    if not isinstance(hb, dict):
        return None
    return {k: v for k, v in list(hb.items())[:32] if isinstance(v, (str, int, float, bool)) or v is None}   # the WHOLE heartbeat, scalars only


def attest(spool: Path) -> dict:
    """Facts only (no verdict): the root-written attestation and evidence plus live measurements. The backend decides."""
    var = spool.parent
    att_raw = safe_read(var / "attestation.json", ATTEST_MAX, single_link=False)
    att = None
    if att_raw is not None and len(att_raw) <= ATTEST_MAX:
        try:
            att = json.loads(att_raw)
        except ValueError:
            att = None
    ev_raw = safe_read(var / "isolation_evidence.json", EVIDENCE_MAX, single_link=False)
    boot = safe_read(BOOT_ID_FILE, 64, single_link=False)
    return {"state": "ok", "attestation": att,
            "live": {"unit_sha256": sha256_file(UNIT_FILE), "worker_sha256": sha256_file(CODE_ROOT / "worker" / "static_worker.py"),
                     "transport_sha256": sha256_file(Path(__file__).resolve()), "code": code_state(), "bundle": bundle_state(),
                     "systemd": systemd_state(), "heartbeat": heartbeat_fields(spool),
                     "files": {"attestation_ok": owned_file_ok(var / "attestation.json"), "evidence_ok": owned_file_ok(var / "isolation_evidence.json"),
                               "evidence_sha256": (hashlib.sha256(ev_raw).hexdigest() if ev_raw is not None and len(ev_raw) <= EVIDENCE_MAX else None)},
                     "boot_id": boot.decode().strip() if boot else None, "now": time.time()}}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--spool", required=True)
    ap.add_argument("cmd", choices=("put", "poll", "cancel", "clean", "health", "attest"))
    ap.add_argument("job_id", nargs="?")
    ap.add_argument("size", nargs="?", type=int)
    a = ap.parse_args(argv)
    inbox, outbox = Path(a.spool) / "inbox", Path(a.spool) / "outbox"
    if a.cmd == "attest":
        return out(attest(Path(a.spool)))
    if a.cmd == "health":
        hb = outbox / "heartbeat.json"
        raw = safe_read(hb, 4096)
        if raw is None or len(raw) > 4096:
            return out({"state": "unreachable", "age_s": None})
        try:
            body = json.loads(raw)
            age = time.time() - float(body["time"])
            return out({"state": "reachable" if age < 15 else "unreachable", "age_s": round(age, 1), "time": body["time"],
                        "identity_sha256": body.get("identity_sha256"), "limits_profile": body.get("limits_profile")})
        except (ValueError, KeyError, TypeError):
            return out({"state": "unreachable", "age_s": None})
    if not a.job_id or not JOB_ID.fullmatch(a.job_id):
        return out({"state": "error", "error": "BAD_JOB_ID"})
    jid = a.job_id
    apk, cancel = inbox / f"{jid}.apk", inbox / f"{jid}.cancel"
    rec, st, run = outbox / f"{jid}.record.json", outbox / f"{jid}.status.json", outbox / f"{jid}.running"
    evidence = outbox / f"{jid}.evidence.json"
    if a.cmd == "put":
        if a.size is None or not (0 < a.size <= MAX_APK) or any(os.path.lexists(p) for p in (apk, rec, st, run, evidence)):
            return out({"state": "error", "error": "BAD_SIZE_OR_EXISTS"})
        part = inbox / f".{jid}.part"
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        got = 0
        with os.fdopen(fd, "wb") as fh:
            while got < a.size:
                chunk = sys.stdin.buffer.read(min(1 << 20, a.size - got))
                if not chunk:
                    break
                fh.write(chunk)
                got += len(chunk)
        if got != a.size or sys.stdin.buffer.read(1):
            os.unlink(part)
            return out({"state": "error", "error": "SIZE_MISMATCH"})
        os.replace(part, apk)
        return out({"state": "queued", "bytes": got})
    if a.cmd == "cancel":
        cancel.touch(mode=0o640)
        return out({"state": "cancel_requested"})
    if a.cmd == "clean":
        for p in (apk, cancel, inbox / f".{jid}.part", rec, st, run, evidence, outbox / f".{jid}.evidence.json.tmp", outbox / f".{jid}.record.json.tmp"):
            try:
                p.unlink()
            except FileNotFoundError:
                pass
        return out({"state": "cleaned"})
    # poll
    if regular(rec):
        data = safe_read(rec, MAX_RECORD)
        if data is None or len(data) > MAX_RECORD:
            return out({"state": "status", "status": {"status": "WORKER_FAILED"}})
        sidecar = safe_read(evidence, MAX_SIDECAR)
        optional = {'evidence_status': 'missing'}
        if os.path.lexists(evidence):
            optional = ({'evidence_b64': base64.b64encode(sidecar).decode('ascii'), 'evidence_status': 'available'}
                        if sidecar is not None and len(sidecar) <= MAX_SIDECAR else {'evidence_status': 'invalid'})
        return out(dict(state='done', record_b64=base64.b64encode(data).decode('ascii'), **optional))
    if regular(st):
        try:
            raw = safe_read(st, 2048)
            return out({"state": "status", "status": json.loads(raw)})
        except (ValueError, TypeError):
            return out({"state": "status", "status": {"status": "WORKER_FAILED"}})
    if regular(run):
        return out({"state": "running"})
    if regular(apk):
        return out({"state": "queued"})
    return out({"state": "missing"})


if __name__ == "__main__":
    sys.exit(main())
