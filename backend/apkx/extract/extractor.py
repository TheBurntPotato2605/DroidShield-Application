"""apkx extractor: single-open bounded snapshot -> ZIP pre-scan -> pinned apktool decode -> manifest families -> exact projection ->
tri-state record.

Design B scope (V2-01): the six manifest families (2,899 IDs) are supported. RestrictedApi, UsedPermissions, SuspiciousApi and
URLDomain (1,662 IDs) are UNSUPPORTED: they are always ``unknown`` and never ``confirmed_absent``.

Input integrity (F02): the digest, the G-COMP admission count, the pre-scan, the decoded bytes and the features all derive from
ONE bounded private snapshot read through ONE descriptor; admission and hashing run inside the same wall-clock budget as decoding.

Identity (F03; V2-06 pins; C2 V7 §3.7 extractor_identity_sha256 = hash of the A_ext entry set):
  semantic_sha256  platform independent: the static import CLOSURE of apkx/extract/extractor.py (must be standard library +
                   apkx only) plus every file under apkx/extract, PINS.json, mapping, apktool jar, decoder + JVM argument
                   templates, limits, supported scope, PScout/PSL (none);
  identity_sha256  the profile identity written in records: semantic + platform profile + JRE tree hash +
                   Python implementation and version.
The grdy protocol adapter is harness code (apkx/capability/grdy_adapter.py), not part of the extractor identity.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import stat
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from .. import grammar
from . import codes, decode, manifest, project, record, sourceclosure, zipguard
from .limits import Limits
from .toolchain import Toolchain

APKX_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = APKX_ROOT.parent
MAPPING_PATH = APKX_ROOT / "reference" / "feature_mapping.csv"
SUPPORTED = manifest.MANIFEST_FAMILIES
UNSUPPORTED = {
    "RestrictedApi": "PScout mapping rights unresolved (D-B2(b)); outside V2-01 scope",
    "UsedPermissions": "PScout mapping rights unresolved (D-B2(b)); outside V2-01 scope",
    "SuspiciousApi": "smali family outside V2-01 manifest scope (decoder runs with --no-src)",
    "URLDomain": "smali/URL/PSL family outside V2-01 manifest scope",
}
IDENTITY_SCHEMA = "droidshield-apkx-identity/2"


class IdentityError(RuntimeError):
    pass


def identity_files() -> list[Path]:
    """Recursive extractor source set; refuses third-party imports or a closure escaping the identity set."""
    files, _stdlib, other = sourceclosure.closure(REPO_ROOT, [APKX_ROOT / "extract" / "extractor.py"], {"apkx"})
    if other:
        raise IdentityError(f"extractor imports outside the standard library and apkx: {sorted(other)}")
    allowed = {APKX_ROOT / "__init__.py", APKX_ROOT / "grammar.py"}
    escaped = [f for f in files if f not in allowed and APKX_ROOT / "extract" not in f.parents]
    if escaped:
        raise IdentityError(f"extractor closure escapes apkx/extract: {[str(f) for f in escaped]}")
    extra = [p for p in sorted((APKX_ROOT / "extract").rglob("*")) if p.is_file() and p.suffix in (".py", ".json")
             and "__pycache__" not in p.parts]
    return sorted(set(files) | set(extra) | allowed)


def _sha(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        raise IdentityError(f"missing identity input {path.name}") from exc


def semantic_identity(tc_pins: dict, apktool_sha256: str, mapping_sha256: str, limits: Limits) -> tuple[str, dict]:
    body = {
        "schema": IDENTITY_SCHEMA,
        "code": {p.relative_to(REPO_ROOT).as_posix(): _sha(p) for p in identity_files()},
        "mapping_sha256": mapping_sha256,
        "apktool_sha256": apktool_sha256,
        "jvm_argv": tc_pins["jvm_argv"], "decode_argv": tc_pins["decode_argv"],
        "limits": limits.as_dict(),
        "supported_families": list(SUPPORTED), "unsupported_families": sorted(UNSUPPORTED),
        "pscout_map": None, "psl_snapshot": None,
    }
    return hashlib.sha256(record.canonical(body)).hexdigest(), body


def python_runtime() -> dict:
    """Interpreter identity that is part of the per-profile record identity (not of the semantic identity)."""
    return {"implementation": platform.python_implementation(), "version": platform.python_version()}


def profile_identity(semantic_sha256: str, profile: str, jre_tree_sha256: str) -> str:
    prof = {"semantic_sha256": semantic_sha256, "profile": profile, "jre_tree_sha256": jre_tree_sha256,
            "python": python_runtime()}
    return hashlib.sha256(record.canonical(prof)).hexdigest()


@dataclass
class Result:
    record: dict
    record_bytes: bytes
    scope_complete: dict = field(default_factory=dict)   # internal evidence only; not part of the transfer record
    scan: dict = field(default_factory=dict)
    decoder: dict = field(default_factory=dict)

    @property
    def status(self) -> str:
        return self.record["extraction_status"]

    def deterministic_bytes(self) -> bytes:
        """Record bytes with the raw wall-time observation zeroed (for cross-run / cross-profile comparison)."""
        return record.canonical(dict(self.record, extraction_wall_ms=0))


class ApkExtractor:
    def __init__(self, *, toolchain: Toolchain, limits: Limits, workroot: str | Path, mapping_path: Path = MAPPING_PATH):
        self.tc, self.limits = toolchain, limits
        self.mapping = grammar.load_mapping(mapping_path)
        if limits.record_bytes < record.max_record_bytes():
            raise ValueError("L_record is below the largest canonical record (C-7)")
        self.workroot = Path(workroot)
        self.workroot.mkdir(parents=True, exist_ok=True)
        st = os.lstat(self.workroot)
        if not stat.S_ISDIR(st.st_mode) or os.path.normcase(os.path.realpath(self.workroot)) != os.path.normcase(os.path.abspath(self.workroot)):
            raise ValueError("workroot must be a real directory (no links on its path)")
        self.semantic_sha256, self.identity_body = semantic_identity(toolchain.pins, toolchain.apktool_sha256,
                                                                     self.mapping.sha256, limits)
        self.identity_sha256 = profile_identity(self.semantic_sha256, toolchain.profile, toolchain.jre_tree_sha256)

    # -- entry points -------------------------------------------------------------------------------------------------
    def extract_file(self, path: str | Path) -> Result:
        """Production entry. Raises zipguard.InputBindingError (no record) if the input cannot be bound to a digest."""
        t0 = time.monotonic()
        deadline = t0 + self.limits.wall_seconds
        report = zipguard.ScanReport()
        snap = zipguard.snapshot_file(str(path), self.limits, report, deadline)
        if snap.outcome is not None:
            return self._finish(snap.sha256, t0, report, outcome=snap.outcome)
        return self._run(snap.data, snap.sha256, t0, report, deadline)

    def extract_record(self, blob: bytes) -> Result:
        """In-memory entry (harness/tests): the caller's bytes object is the snapshot."""
        t0 = time.monotonic()
        report = zipguard.ScanReport()
        data = bytes(blob)
        digest = hashlib.sha256(data).hexdigest()
        try:
            data = zipguard.admit_bytes(data, self.limits, report)
        except codes.Outcome as o:
            return self._finish(digest, t0, report, outcome=o)
        return self._run(data, digest, t0, report, t0 + self.limits.wall_seconds)

    # -- pipeline -----------------------------------------------------------------------------------------------------
    def _run(self, data: bytes, digest: str, t0: float, report: zipguard.ScanReport, deadline: float) -> Result:
        work = Path(tempfile.mkdtemp(prefix="job-", dir=self.workroot))
        decoder: dict = {}
        try:
            zipguard.scan(data, self.limits, report)
            if time.monotonic() > deadline:
                raise codes.reject("REJECT-WALL")
            text, decoder = decode.decode_manifest(data, work, self.tc, self.limits, deadline)
            values = manifest.parse_manifest(text)
            scope = {f: True for f in SUPPORTED}
            proj = project.project(self.mapping, values, scope, SUPPORTED)
            return self._finish(digest, t0, report, proj=proj, scope=scope, decoder=decoder)
        except codes.Outcome as o:
            return self._finish(digest, t0, report, outcome=o, decoder=decoder)
        except Exception:                                    # fail closed: never EXTRACTED on an unexpected fault
            return self._finish(digest, t0, report, outcome=codes.parser_error("ERR-INTERNAL"), decoder=decoder)
        finally:
            _remove_tree(work)

    def _finish(self, digest, t0, report, *, outcome=None, proj=None, scope=None, decoder=None) -> Result:
        wall = int((time.monotonic() - t0) * 1000)
        if outcome is not None:
            rec = record.build(input_sha256=digest, extractor_identity_sha256=self.identity_sha256, status=outcome.status,
                               code=outcome.code, wall_ms=wall)
            scope = {}
        else:
            rec = record.build(input_sha256=digest, extractor_identity_sha256=self.identity_sha256, status=codes.EXTRACTED,
                               code=None, states=proj.states, mapped_count=proj.mapped_count,
                               unmapped_count=proj.unmapped_count, wall_ms=wall)
        data = record.canonical(rec)
        if len(data) > self.limits.record_bytes:
            raise RuntimeError("record exceeds L_record")      # unreachable when C-7 holds (checked at construction)
        scan = {"bytes_read": report.bytes_read, "entries_counted": report.entries_counted,
                "inflated_total": report.inflated_total, "stop_counter": dict(report.stop_counter)}
        return Result(rec, data, dict(scope or {}), scan, dict(decoder or {}))


def _remove_tree(path: Path) -> None:
    for _ in range(20):
        try:
            shutil.rmtree(path)
            return
        except FileNotFoundError:
            return
        except OSError:
            time.sleep(0.25)                                  # Windows: handles released shortly after the JVM exits
    shutil.rmtree(path, ignore_errors=True)
    if path.exists():
        raise RuntimeError("job directory could not be removed")


def load_limits(path: str | Path) -> Limits:
    body = json.loads(Path(path).read_text(encoding="utf-8"))
    return Limits(**body)
