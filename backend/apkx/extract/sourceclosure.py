"""Static import closure of Python sources (F03): every module reachable from the entry files through ``import`` /
``from ... import`` statements (including function-local imports), resolved inside the repository.

Imports that resolve to an allowed in-repository package are followed recursively and their files hashed. Standard-library
imports are recorded by name only. Anything else (third-party or unresolvable) is reported, so a caller can either refuse
(extractor: standard library + apkx only) or pin it by name and version (harness).
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

STDLIB = frozenset(getattr(sys, "stdlib_module_names", ())) | {"__future__"}


class ClosureError(RuntimeError):
    pass


def _module_file(root: Path, dotted: str) -> Path | None:
    base = root.joinpath(*dotted.split("."))
    if (base / "__init__.py").is_file():
        return base / "__init__.py"
    if base.with_suffix(".py").is_file():
        return base.with_suffix(".py")
    return None


def _package_of(root: Path, file: Path) -> list[str]:
    rel = file.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    return parts[:-1] if parts[-1] != "__init__" else parts[:-1]


def closure(root: Path, entries, allowed_roots) -> tuple[list[Path], set[str], set[str]]:
    """Return (in-repo files, stdlib module names, other top-level module names)."""
    root = Path(root).resolve()
    seen: set[Path] = set()
    stdlib, other = set(), set()
    todo = [Path(e).resolve() for e in entries]
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        if not f.is_file():
            raise ClosureError(f"missing source file: {f}")
        seen.add(f)
        # package __init__ files on the path are executed on import: include them
        pkg = _package_of(root, f)
        for i in range(1, len(pkg) + 1):
            init = root.joinpath(*pkg[:i], "__init__.py")
            if init.is_file():
                todo.append(init.resolve())
        tree = ast.parse(f.read_bytes(), filename=str(f))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    base = pkg[: len(pkg) - (node.level - 1)] if node.level > 1 else pkg
                    if node.level - 1 > len(pkg):
                        raise ClosureError(f"relative import beyond top level in {f}")
                    prefix = ".".join(base + ([node.module] if node.module else []))
                else:
                    prefix = node.module or ""
                names = [prefix] + [f"{prefix}.{a.name}" if prefix else a.name for a in node.names]
            for dotted in names:
                if not dotted:
                    continue
                top = dotted.split(".")[0]
                if top in allowed_roots:
                    target = _module_file(root, dotted)
                    if target is not None:
                        todo.append(target.resolve())
                    elif _module_file(root, dotted.rsplit(".", 1)[0]) is None and "." not in dotted:
                        raise ClosureError(f"unresolvable in-repo import {dotted!r} in {f}")
                elif top in STDLIB:
                    stdlib.add(top)
                else:
                    other.add(top)
    return sorted(seen), stdlib, other
