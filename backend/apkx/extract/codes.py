"""Per-input outcome states and codes (input outcome contract) and the droidshield-extract-record/1 feature states."""
from __future__ import annotations

EXTRACTED, REJECT_UNSAFE, PARSER_ERROR = "EXTRACTED", "REJECT_UNSAFE", "PARSER_ERROR"
EXTRACTION_STATUSES = (EXTRACTED, REJECT_UNSAFE, PARSER_ERROR)

REJECT_CODES = (
    "REJECT-COMP-SIZE", "REJECT-ENTRY-COUNT", "REJECT-DECOMP-TOTAL", "REJECT-RATIO", "REJECT-DEPTH", "REJECT-PATH",
    "REJECT-SYMLINK", "REJECT-DUP-ENTRY", "REJECT-NAME-LENGTH", "REJECT-WALL", "REJECT-CPU", "REJECT-MEM", "REJECT-DISK",
    "REJECT-PIDS", "REJECT-EXEC-ATTEMPT",
)
PARSER_CODES = ("ERR-NOT-ZIP", "ERR-TRUNCATED", "ERR-CRC", "ERR-SIGNATURE", "ERR-DECOMPILE", "ERR-SCHEMA", "ERR-INTERNAL")
CODES_BY_STATUS = {EXTRACTED: (None,), REJECT_UNSAFE: REJECT_CODES, PARSER_ERROR: PARSER_CODES}

PRESENT, ABSENT, UNKNOWN = "present", "confirmed_absent", "unknown"
FEATURE_STATES = (PRESENT, ABSENT, UNKNOWN)

# Precedence when several conditions apply to one input (§3.6): lower rank wins.
PRECEDENCE = {REJECT_UNSAFE: 0, PARSER_ERROR: 1, EXTRACTED: 2}


class Outcome(Exception):
    """A terminal non-EXTRACTED outcome for the whole input. Carries no input-derived text."""

    def __init__(self, status: str, code: str):
        if status not in (REJECT_UNSAFE, PARSER_ERROR) or code not in CODES_BY_STATUS[status]:
            raise ValueError("invalid outcome status/code pair")
        super().__init__(f"{status}:{code}")
        self.status, self.code = status, code


def reject(code: str) -> Outcome:
    return Outcome(REJECT_UNSAFE, code)


def parser_error(code: str) -> Outcome:
    return Outcome(PARSER_ERROR, code)


def worst(a: Outcome | None, b: Outcome | None) -> Outcome | None:
    """The outcome that wins under §3.6 precedence (first one kept on ties)."""
    if a is None:
        return b
    if b is None:
        return a
    return b if PRECEDENCE[b.status] < PRECEDENCE[a.status] else a
