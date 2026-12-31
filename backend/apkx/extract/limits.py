"""Resource limits for one extraction. Every value is an explicit constructor argument (no defaults): the production values come
from the operator-provided sandbox configuration. Engineering/test profiles must label themselves as such."""
from __future__ import annotations

from dataclasses import asdict, dataclass

_INT_FIELDS = ("comp_bytes", "input_cap_bytes", "entries", "decomp_bytes", "ratio", "depth", "chunk_bytes",
               "entry_name_bytes", "wall_seconds", "heap_bytes", "disk_bytes", "record_bytes")


@dataclass(frozen=True)
class Limits:
    profile: str            # e.g. "SYNTHETIC-TEST"; does not establish production readiness
    comp_bytes: int         # L_comp: bytes of the input actually read (G-COMP)
    input_cap_bytes: int    # hard cap on bytes ever read from the drop for hashing an over-L_comp input (>= L_comp; host L_req)
    entries: int           # L_entries: central-directory records parsed (G-ENTRIES)
    decomp_bytes: int       # L_decomp: cumulative inflated bytes over all entries (G-DECOMP)
    ratio: int              # L_ratio: per-entry inflated / actually-consumed compressed bytes (G-RATIO)
    depth: int              # L_depth: nested-archive opening depth; apkx never opens nested archives, so it must be 0
    chunk_bytes: int        # L_chunk: read/inflate step bound
    entry_name_bytes: int   # L_entryname (Z02)
    wall_seconds: int       # L_wall: decoder wall clock (REJECT-WALL)
    heap_bytes: int         # JVM maximum heap for the decoder (-Xmx); exhaustion => REJECT-MEM
    disk_bytes: int         # bytes the decoder may write into the job directory (REJECT-DISK, checked after decode)
    record_bytes: int       # L_record: maximum canonical record size (C-7)

    def __post_init__(self):
        if not isinstance(self.profile, str) or not self.profile.strip():
            raise ValueError("limits profile label required")
        for name in _INT_FIELDS:
            v = getattr(self, name)
            if type(v) is not int or v < 0:
                raise ValueError(f"limit {name} must be a non-negative int")
        if self.depth != 0:
            raise ValueError("apkx treats nested archives as opaque bytes: L_depth must be 0")
        if self.input_cap_bytes < self.comp_bytes:
            raise ValueError("input_cap_bytes must be >= comp_bytes")
        if self.chunk_bytes < 1 or self.ratio < 1 or self.wall_seconds < 1 or self.heap_bytes < (16 << 20):
            raise ValueError("chunk, ratio, wall and heap limits must be positive (heap >= 16 MiB)")

    def as_dict(self) -> dict:
        return asdict(self)
