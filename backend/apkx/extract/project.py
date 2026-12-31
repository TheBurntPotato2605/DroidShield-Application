"""Exact-byte token projection and tri-state per feature .

present           the family emitted a value whose token <Prefix>_<value> equals the mapped token byte-for-byte;
confirmed_absent  not seen AND the family is supported AND its complete frozen scope was traversed successfully;
unknown           everything else (unsupported family, incomplete scope). Never 0 by default.
Unmapped tokens are counted, never exported.
"""
from __future__ import annotations

from dataclasses import dataclass

from .. import grammar
from .codes import ABSENT, PRESENT, UNKNOWN


@dataclass(frozen=True)
class Projection:
    states: tuple            # index i -> state of feat_i
    mapped_count: int        # distinct emitted tokens found in the mapping
    unmapped_count: int      # distinct emitted tokens of supported families not in the mapping


def project(mapping: grammar.Mapping, values: dict, scope_complete: dict, supported: tuple) -> Projection:
    if set(values) - set(supported) or set(scope_complete) - set(supported):
        raise ValueError("values/scope reported for an unsupported family")
    seen_ids, unmapped = set(), 0
    for family in sorted(values):
        for value in sorted(values[family]):
            token = grammar.make_token(family, value)
            i = mapping.lookup(token)
            if i is None:
                unmapped += 1
            else:
                if mapping.groups[i] != family:
                    raise ValueError("token resolved to a different group")  # impossible with a valid mapping
                seen_ids.add(i)
    states = []
    for i, family in enumerate(mapping.groups):
        if i in seen_ids:
            states.append(PRESENT)
        elif family in supported and scope_complete.get(family) is True:
            states.append(ABSENT)
        else:
            states.append(UNKNOWN)
    return Projection(tuple(states), len(seen_ids), unmapped)
