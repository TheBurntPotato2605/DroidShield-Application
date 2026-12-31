"""Standard-library re-implementation of ``tldextract.extract`` with its DEFAULT settings (ICANN section of the Public Suffix List only,
``include_psl_private_domains=False``), which is how LAMDA's drebin-feature-extractor calls it.

Why not the package: the worker is standard-library only and has no network. Equivalence with tldextract 5.4.0 (same PSL file via
``suffix_list_urls=("file:///...",)``) is checked by ``tests_demo/test_psl_equivalence.py`` on the whole URLDomain vocabulary plus a
generated corpus. The PSL snapshot (Mozilla, MPL-2.0) is a pinned resource file; its hash enters the extractor identity.
"""
from __future__ import annotations

import re
from pathlib import Path

_PRIVATE_SEP = "// ===BEGIN PRIVATE DOMAINS==="
_RULE = re.compile(r"^(?P<suffix>[.*!]*\w[\S]*)", re.UNICODE | re.MULTILINE)


class _Node:
    __slots__ = ("matches", "end")

    def __init__(self):
        self.matches: dict[str, _Node] = {}
        self.end = False


def _decode(label: str) -> str:
    low = label.lower()
    if low.startswith("xn--"):
        try:
            return low.encode("ascii").decode("idna")
        except (UnicodeError, IndexError):
            pass
    return low


class Psl:
    def __init__(self, text: str):
        public_text = text.partition(_PRIVATE_SEP)[0]
        self.root = _Node()
        for m in _RULE.finditer(public_text):
            node = self.root
            for label in reversed(m.group("suffix").split(".")):
                node = node.matches.setdefault(label, _Node())
            node.end = True

    @classmethod
    def from_file(cls, path) -> "Psl":
        return cls(Path(path).read_text(encoding="utf-8"))

    def _suffix_index(self, labels: list[str]):
        node = self.root
        suffix_idx = label_idx = len(labels)
        for label in reversed(labels):
            dl = _decode(label)
            if dl in node.matches:
                label_idx -= 1
                node = node.matches[dl]
                if node.end:
                    suffix_idx = label_idx
                continue
            if "*" in node.matches:
                return label_idx if ("!" + dl) in node.matches else label_idx - 1
            break
        if suffix_idx == len(labels):
            return None
        return suffix_idx

    def extract(self, host: str) -> tuple[str, str, str]:
        """Return (subdomain, domain, suffix); suffix == '' when no public suffix matches. Case is preserved."""
        host = host.replace("。", ".").replace("．", ".").replace("｡", ".")
        labels = host.split(".")
        idx = self._suffix_index(labels)
        if idx is None:
            return ".".join(labels[:-1]), labels[-1], ""
        sub = ".".join(labels[: idx - 1]) if idx >= 2 else ""
        dom = labels[idx - 1] if idx > 0 else ""
        return sub, dom, ".".join(labels[idx:])
