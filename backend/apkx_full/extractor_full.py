"""Full-feature extractor (all ten LAMDA families) built on the verified apkx pipeline.

Reuses unchanged: bounded single-open snapshot, ZIP pre-scan, job-private pinned apktool run with kill/verify, manifest families,
exact-byte projection, record builder/validator. Differences from ``apkx.extract.extractor.ApkExtractor``:
  * apktool runs WITHOUT ``-s/--no-src`` so smali is produced (same decode otherwise: ``-f --no-assets -q -j 1``);
  * the smali tree is scanned once with the LAMDA-derived rules in ``smali_features`` (all .smali files under the decoded root);
  * the four smali families are reported with the SAME tri-state rule as the manifest families: present if the token was emitted,
    confirmed_absent if the whole scan completed, never confirmed_absent after any failure (a failed/undecodable scan fails the
    whole input as PARSER_ERROR; nothing is zero-filled);
  * identity = hash(base semantic identity, apkx_full sources, pinned resources, family scope) so it differs from the manifest-only
    extractor; the manifest-only extractor's own identity is untouched (this package lives outside apkx/extract on purpose).
Never executes APK code: apktool decodes only; the scanner only reads text.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import tempfile
import time
from pathlib import Path

from apkx.extract import codes, decode, manifest, project, record, zipguard
from apkx.extract.extractor import APKX_ROOT, ApkExtractor, profile_identity

from .psl import Psl
from .smali_features import Scanner
from .completeness import DecodeInventory

PKG_ROOT = Path(__file__).resolve().parent
RES = PKG_ROOT / "resources"
PINS_FULL = PKG_ROOT / "PINS_FULL.json"
FULL_DECODE_ARGV = ["d", "-f", "--no-assets", "-q", "-j", "1", "-p", "{frame}", "-o", "{out}", "{apk}"]
SMALI_FAMILIES = ("RestrictedApi", "SuspiciousApi", "URLDomain", "UsedPermissions")
ALL_FAMILIES = tuple(manifest.MANIFEST_FAMILIES) + SMALI_FAMILIES
IDENTITY_SCHEMA = "droidshield-apkx-full-identity/1"
PROFILE_NAME = "apkx-full-lamda-v1"


class ResourceError(RuntimeError):
    pass


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load_resources(res_dir: Path = RES, pins_path: Path = PINS_FULL):
    pins = json.loads(pins_path.read_text(encoding="utf-8"))["resources"]
    for name, want in pins.items():
        p = res_dir / name
        if not p.is_file() or _sha(p) != want:
            raise ResourceError(f"resource differs from its pin: {name}")
    body = json.loads((res_dir / "pscout_android_map.json").read_text(encoding="utf-8"))
    return body["map"], Psl.from_file(res_dir / "public_suffix_list.dat")


class ApkExtractorFull(ApkExtractor):
    def __init__(self, *, toolchain, limits, workroot, mapping_path=None):
        full_pins = dict(toolchain.pins, decode_argv=FULL_DECODE_ARGV)
        full_tc = dataclasses.replace(toolchain, pins=full_pins)
        kw = {} if mapping_path is None else {"mapping_path": mapping_path}
        super().__init__(toolchain=full_tc, limits=limits, workroot=workroot, **kw)
        self.pscout_map, self.psl = load_resources()
        code = {p.relative_to(PKG_ROOT).as_posix(): _sha(p) for p in sorted(PKG_ROOT.rglob("*.py")) if "__pycache__" not in p.parts
                and "tools" not in p.parts}
        body = {"schema": IDENTITY_SCHEMA, "base_semantic_sha256": self.semantic_sha256, "apkx_full_code": code,
                "resources": json.loads(PINS_FULL.read_text(encoding="utf-8"))["resources"],
                "decode_argv": FULL_DECODE_ARGV, "families": list(ALL_FAMILIES)}
        self.semantic_sha256 = hashlib.sha256(record.canonical(body)).hexdigest()
        self.identity_body = body
        self.identity_sha256 = profile_identity(self.semantic_sha256, full_tc.profile, full_tc.jre_tree_sha256)

    # -- pipeline (same as the base, plus the smali scan) --------------------------------------------------------------
    def _run(self, data, digest, t0, report, deadline):
        work = Path(tempfile.mkdtemp(prefix="job-", dir=self.workroot))
        decoder: dict = {}
        try:
            zipguard.scan(data, self.limits, report)
            inventory = DecodeInventory(data, self.limits, deadline)
            if time.monotonic() > deadline:
                raise codes.reject("REJECT-WALL")
            text, decoder = decode.decode_manifest(data, work, self.tc, self.limits, deadline)
            values = manifest.parse_manifest(text)
            scanner = Scanner(self.pscout_map, set(values["RequestedPermission"]), self.psl)
            observer = None
            try:
                from .evidence import EvidenceObserver
                observer = EvidenceObserver(self.mapping, self.pscout_map, set(values["RequestedPermission"]))
            except Exception:
                pass  # Optional observation cannot suppress a core failure or change feature states.
            self._scan_smali(work / "out", scanner, deadline, observer, inventory)
            inventory.verify()
            values.update(scanner.values())
            scope = {f: True for f in ALL_FAMILIES}
            proj = project.project(self.mapping, values, scope, ALL_FAMILIES)
            result = self._finish(digest, t0, report, proj=proj, scope=scope, decoder=decoder)
            try:
                result.code_evidence = observer.result(proj.states) if observer is not None else None
            except Exception:
                result.code_evidence = None
            return result
        except codes.Outcome as o:
            return self._finish(digest, t0, report, outcome=o, decoder=decoder)
        except Exception:                                    # fail closed
            return self._finish(digest, t0, report, outcome=codes.parser_error("ERR-INTERNAL"), decoder=decoder)
        finally:
            from apkx.extract.extractor import _remove_tree
            _remove_tree(work)

    @staticmethod
    def _scan_smali(root: Path, scanner: Scanner, deadline: float, observer=None, inventory=None) -> None:
        if not root.is_dir():
            raise codes.parser_error("ERR-DECOMPILE")
        def traversal_error(_error):
            raise codes.parser_error("ERR-DECOMPILE")
        for dirpath, _dirs, files in os.walk(root, followlinks=False, onerror=traversal_error):
            _dirs.sort()
            for name in sorted(files):
                if not name.endswith(".smali"):
                    continue
                if time.monotonic() > deadline:
                    raise codes.reject("REJECT-WALL")
                try:
                    with open(os.path.join(dirpath, name), "r", encoding="utf-8", newline=None) as fh:
                        relative = (Path(dirpath) / name).relative_to(root).as_posix()
                        lines = inventory.iter_lines(fh, relative) if inventory else fh
                        lines = observer.iter_lines(lines, relative) if observer else lines
                        scanner.scan_lines(lines)            # one shared stream; no second disassembly or file read
                except (UnicodeDecodeError, OSError):
                    raise codes.parser_error("ERR-DECOMPILE") from None   # reference silently drops the file; we fail the input
