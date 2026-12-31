"""Immutable transfer record ``droidshield-extract-record/1`` (record contract): builder and strict validator.

Canonical encoding: UTF-8 JSON, keys sorted, no insignificant whitespace, no duplicate keys, decimal integers without leading
zeros, no floats. Exactly the keys below; EXTRACTED carries the 4,561 feat_i states and the coverage counters, the two other
statuses carry nulls. No free text and no APK-derived string can appear (enforced by the closed key/value domains).
"""
from __future__ import annotations

import json
import re

from .codes import CODES_BY_STATUS, EXTRACTED, FEATURE_STATES

SCHEMA = "droidshield-extract-record/1"
WIDTH = 4561
KEYS = ("code", "coverage", "extraction_status", "extraction_wall_ms", "extractor_identity_sha256", "features",
        "input_sha256", "schema")
FEATURE_KEYS = tuple(f"feat_{i}" for i in range(WIDTH))
_FEATURE_KEYSET = frozenset(FEATURE_KEYS)
UINT64_MAX = (1 << 64) - 1
_HEX64 = re.compile(r"[0-9a-f]{64}")


class RecordError(ValueError):
    """Schema violation (maps to CH-REJECT-SCHEMA / host quarantine)."""


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def build(*, input_sha256: str, extractor_identity_sha256: str, status: str, code, states=None, mapped_count=None,
          unmapped_count=None, wall_ms: int) -> dict:
    rec = {
        "schema": SCHEMA, "input_sha256": input_sha256, "extractor_identity_sha256": extractor_identity_sha256,
        "extraction_status": status, "code": code, "extraction_wall_ms": wall_ms,
        "features": None if status != EXTRACTED else {k: s for k, s in zip(FEATURE_KEYS, states)},
        "coverage": None if status != EXTRACTED else {"mapped_count": mapped_count, "unmapped_count": unmapped_count},
    }
    validate(rec)
    return rec


def _uint64(v) -> bool:
    return type(v) is int and 0 <= v <= UINT64_MAX


def validate(rec) -> None:
    """Validate a decoded record object (raise RecordError)."""
    if type(rec) is not dict or tuple(sorted(rec)) != KEYS:
        raise RecordError("record keys differ from droidshield-extract-record/1")
    if rec["schema"] != SCHEMA:
        raise RecordError("schema")
    for k in ("input_sha256", "extractor_identity_sha256"):
        if type(rec[k]) is not str or not _HEX64.fullmatch(rec[k]):
            raise RecordError(k)
    status = rec["extraction_status"]
    if type(status) is not str or status not in CODES_BY_STATUS:
        raise RecordError("extraction_status")
    code = rec["code"]
    if not (code is None and status == EXTRACTED) and not (type(code) is str and code in CODES_BY_STATUS[status]
                                                            and status != EXTRACTED):
        raise RecordError("status/code pair")
    if not _uint64(rec["extraction_wall_ms"]):
        raise RecordError("extraction_wall_ms")
    feats, cov = rec["features"], rec["coverage"]
    if status == EXTRACTED:
        if type(feats) is not dict or len(feats) != WIDTH or feats.keys() != _FEATURE_KEYSET:
            raise RecordError("features must have exactly the 4,561 feat_i keys")
        for v in feats.values():
            if type(v) is not str or v not in FEATURE_STATES:
                raise RecordError("feature state")
        if (type(cov) is not dict or tuple(sorted(cov)) != ("mapped_count", "unmapped_count")
                or not _uint64(cov["mapped_count"]) or not _uint64(cov["unmapped_count"])):
            raise RecordError("coverage")
        if cov["mapped_count"] != sum(v == "present" for v in feats.values()):
            raise RecordError("mapped_count differs from distinct present feature IDs")
    elif feats is not None or cov is not None:
        raise RecordError("features/coverage must be null unless EXTRACTED")


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise RecordError("duplicate key")
        out[k] = v
    return out


def _no_float(_s):
    raise RecordError("floating-point value")


def _no_const(_s):
    raise RecordError("non-finite constant")


def parse(data: bytes, *, max_bytes: int) -> dict:
    """Bounded strict parse of record bytes: size, UTF-8, duplicate keys, floats, schema, and canonical-encoding equality."""
    if type(data) is not bytes or len(data) > max_bytes:
        raise RecordError("record larger than L_record")
    try:
        text = data.decode("utf-8", errors="strict")
        rec = json.loads(text, object_pairs_hook=_no_dupes, parse_float=_no_float, parse_constant=_no_const)
    except RecordError:
        raise
    except (UnicodeDecodeError, ValueError) as exc:
        raise RecordError("malformed JSON") from exc
    validate(rec)
    if canonical(rec) != data:
        raise RecordError("non-canonical encoding")
    return rec


def max_record_bytes() -> int:
    """C-7: the largest canonical record allowed by the finite domains (computed over the three status shapes)."""
    big = UINT64_MAX
    shapes = [
        build(input_sha256="f" * 64, extractor_identity_sha256="f" * 64, status=EXTRACTED, code=None,
              states=["confirmed_absent"] * WIDTH, mapped_count=0, unmapped_count=big, wall_ms=big),
    ]
    for status in ("REJECT_UNSAFE", "PARSER_ERROR"):
        longest = max(CODES_BY_STATUS[status], key=len)
        shapes.append(build(input_sha256="f" * 64, extractor_identity_sha256="f" * 64, status=status, code=longest,
                            wall_ms=big))
    return max(len(canonical(s)) for s in shapes)
