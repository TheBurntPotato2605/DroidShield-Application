"""Pinned decoder toolchain (apktool jar + headless JRE per platform profile) and its verification. Fail closed: any hash or
layout difference refuses construction. No network, no downloads: binaries are staged by the operator and only verified here.

JRE identity = tree hash: SHA-256 over canonical JSON of the sorted list of ["F", relpath, sha256(file)] and ["L", relpath, target]
entries below the JRE root (directories implicit). The same function is computed from the published archive (zip or tar.gz,
first path component stripped) and from the installed tree, so a profile can be pinned from its archive and verified in place.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import stat
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

PINS_PATH = Path(__file__).with_name("PINS.json")
PINS_SCHEMA = "droidshield-apkx-toolchain-pins/1"


class ToolchainError(RuntimeError):
    pass


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _tree_digest(entries: list) -> str:
    entries = sorted(entries)
    if len({e[1] for e in entries}) != len(entries):
        raise ToolchainError("duplicate path in tree")
    return hashlib.sha256(json.dumps(entries, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()


def tree_sha256(root: Path) -> str:
    root = Path(root)
    entries = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames) + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                entries.append(["L", rel, os.readlink(p).replace("\\", "/")])
            elif stat.S_ISREG(st.st_mode):
                entries.append(["F", rel, _sha256_file(p)])
            else:
                raise ToolchainError(f"special file in JRE tree: {rel}")
    return _tree_digest(entries)


def _strip_first(name: str) -> str | None:
    parts = name.replace("\\", "/").split("/", 1)
    return parts[1] if len(parts) == 2 and parts[1] else None


def archive_tree_sha256(archive: Path) -> str:
    archive = Path(archive)
    entries = []
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                rel = _strip_first(info.filename)
                if rel is None or info.is_dir():
                    continue
                if (info.external_attr >> 16) and stat.S_ISLNK(info.external_attr >> 16):
                    entries.append(["L", rel.rstrip("/"), z.read(info).decode("utf-8")])
                else:
                    entries.append(["F", rel, hashlib.sha256(z.read(info)).hexdigest()])
    elif archive.name.endswith(".tar.gz"):
        with tarfile.open(archive, "r:gz") as t:
            members = t.getmembers()
            by_name = {m.name: m for m in members}
            for m in members:
                rel = _strip_first(m.name)
                if rel is None or m.isdir():
                    continue
                rel = rel.rstrip("/")
                if m.issym():
                    entries.append(["L", rel, m.linkname])
                elif m.islnk():
                    target = by_name[m.linkname]
                    entries.append(["F", rel, hashlib.sha256(t.extractfile(target).read()).hexdigest()])
                elif m.isfile():
                    entries.append(["F", rel, hashlib.sha256(t.extractfile(m).read()).hexdigest()])
                else:
                    raise ToolchainError(f"special member in JRE archive: {rel}")
    else:
        raise ToolchainError("unsupported archive type")
    return _tree_digest(entries)


def load_pins(path: Path = PINS_PATH) -> dict:
    pins = json.loads(Path(path).read_text(encoding="utf-8"))
    if pins.get("schema") != PINS_SCHEMA:
        raise ToolchainError("unknown pins schema")
    return pins


def current_profile() -> str:
    machine = platform.machine().lower()
    arch = "x64" if machine in ("amd64", "x86_64") else machine
    if os.name == "nt":
        return f"windows-{arch}"
    if platform.system() == "Linux":
        return f"linux-{arch}"
    raise ToolchainError(f"no pinned profile for {platform.system()} {machine}")


@dataclass(frozen=True)
class Toolchain:
    profile: str
    java: Path
    jar: Path
    jre_root: Path
    jre_tree_sha256: str
    apktool_sha256: str
    pins: dict

    @classmethod
    def from_vendor(cls, vendor_dir: Path, profile: str | None = None, pins: dict | None = None) -> "Toolchain":
        pins = load_pins() if pins is None else pins
        profile = profile or current_profile()
        jre_pin = pins["jre"]["profiles"].get(profile)
        if jre_pin is None:
            raise ToolchainError(f"profile {profile} is not pinned")
        vendor_dir = Path(vendor_dir).resolve()
        jar = vendor_dir / "apktool" / pins["apktool"]["file"]
        root = vendor_dir / jre_pin["install_dir"]
        java = root / jre_pin["java"]
        for p in (jar, java):
            if not p.is_file() or p.is_symlink():
                raise ToolchainError(f"missing pinned tool file: {p.name}")
        jar_sha = _sha256_file(jar)
        if jar_sha != pins["apktool"]["sha256"] or jar.stat().st_size != pins["apktool"]["size"]:
            raise ToolchainError("apktool jar differs from its pin")
        tree = tree_sha256(root)
        if tree != jre_pin["tree_sha256"]:
            raise ToolchainError(f"JRE tree differs from its {profile} pin")
        return cls(profile, java, jar, root, tree, jar_sha, pins)

    def decoder_argv(self, *, heap_bytes: int, apk: Path, out: Path, frame: Path, tmp: Path, home: Path) -> list[str]:
        subst = {"{heap_mib}": str(max(16, heap_bytes >> 20)), "{tmp}": str(tmp), "{home}": str(home),
                 "{frame}": str(frame), "{out}": str(out), "{apk}": str(apk)}

        def fill(arg: str) -> str:
            for k, v in subst.items():
                arg = arg.replace(k, v)
            return arg

        return ([str(self.java)] + [fill(a) for a in self.pins["jvm_argv"]] + ["-jar", str(self.jar)]
                + [fill(a) for a in self.pins["decode_argv"]])
