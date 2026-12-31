"""Token grammar of the pinned LAMDA feature mapping and a hash-pinned loader.

A token is ``<Prefix>_<value>`` where ``<Prefix>`` is one of ten fixed group prefixes and ``<value>`` is the remainder, kept as exact
bytes: never stripped, case-folded or normalised (the mapping contains a trailing-space token, an empty value and case-only
collisions). Standard library only; no network; refuses any file whose SHA-256 or size differs from the pin.
"""
from __future__ import annotations

import csv
import hashlib
import io
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

PINNED_SHA256 = "2b981d25e0b10f28cbd1918b9bead99af674e3bd13fbb08aeb7afb65f4250435"
PINNED_SIZE = 286531
WIDTH = 4561
HEADER = ("feature_name", "mapped_name")

# token prefix (without the trailing underscore) -> group name used by the research constants
PREFIX_TO_GROUP = MappingProxyType({
    "ActivityList": "Activity",
    "BroadcastReceiverList": "BroadcastReceiver",
    "HardwareComponentsList": "Hardware",
    "IntentFilterList": "IntentFilter",
    "RequestedPermissionList": "RequestedPermission",
    "RestrictedApiList": "RestrictedApi",
    "ServiceList": "Service",
    "SuspiciousApiList": "SuspiciousApi",
    "URLDomainList": "URLDomain",
    "UsedPermissionsList": "UsedPermissions",
})
GROUP_TO_PREFIX = MappingProxyType({g: p for p, g in PREFIX_TO_GROUP.items()})


class GrammarError(ValueError):
    """A token or mapping file does not satisfy the grammar or the pin."""


def parse_token(token: str) -> tuple[str, str]:
    """Return ``(group, value)``. The value may be empty and may contain any characters, including ``_`` and spaces."""
    if not isinstance(token, str):
        raise GrammarError("token must be str")
    head, sep, value = token.partition("_")
    if not sep or head not in PREFIX_TO_GROUP:
        raise GrammarError(f"unknown token prefix: {token[:40]!r}")
    return PREFIX_TO_GROUP[head], value


def make_token(group: str, value: str) -> str:
    """Inverse of :func:`parse_token` (exact bytes)."""
    if group not in GROUP_TO_PREFIX:
        raise GrammarError(f"unknown group: {group!r}")
    return f"{GROUP_TO_PREFIX[group]}_{value}"


@dataclass(frozen=True)
class Mapping:
    tokens: tuple            # index i -> exact token of feat_i
    token_to_id: MappingProxyType
    groups: tuple            # index i -> group name
    group_ranges: MappingProxyType  # group -> (first_id, last_id), contiguous
    sha256: str

    def lookup(self, token: str) -> int | None:
        """Exact-byte lookup; no trimming or case folding."""
        return self.token_to_id.get(token)


def load_mapping(path: str | Path, expected_sha256: str = PINNED_SHA256, expected_size: int = PINNED_SIZE) -> Mapping:
    data = Path(path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha256 or len(data) != expected_size:
        raise GrammarError(f"mapping pin mismatch: sha256={digest} size={len(data)}")
    text = data.decode("utf-8", errors="strict")
    rows = list(csv.reader(io.StringIO(text, newline="")))
    if not rows or tuple(rows[0]) != HEADER:
        raise GrammarError("unexpected header")
    body = rows[1:]
    if len(body) != WIDTH:
        raise GrammarError(f"expected {WIDTH} rows, got {len(body)}")
    tokens, groups, token_to_id = [], [], {}
    for i, row in enumerate(body):
        if len(row) != 2:
            raise GrammarError(f"row {i}: expected 2 fields")
        token, mapped = row
        if mapped != f"feat_{i}":
            raise GrammarError(f"row {i}: mapped_name {mapped!r} is not feat_{i} (file order must equal schema order)")
        if token in token_to_id:
            raise GrammarError(f"duplicate token at rows {token_to_id[token]} and {i}")
        group, _ = parse_token(token)
        tokens.append(token)
        groups.append(group)
        token_to_id[token] = i
    ranges: dict[str, tuple[int, int]] = {}
    for i, g in enumerate(groups):
        if g in ranges:
            lo, hi = ranges[g]
            if hi != i - 1:
                raise GrammarError(f"group {g} is not contiguous at feat_{i}")
            ranges[g] = (lo, i)
        else:
            ranges[g] = (i, i)
    if set(ranges) != set(GROUP_TO_PREFIX):
        raise GrammarError("not every group is present")
    return Mapping(tuple(tokens), MappingProxyType(token_to_id), tuple(groups), MappingProxyType(ranges), digest)
