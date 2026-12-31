"""Bounded APK (ZIP) admission and pre-scan before any decoder runs; guards cover compressed/inflated sizes, entry counts,
expansion ratios, nesting, paths, links, duplicate names and name length.

Own central-directory reader; every limit is counted on ACTUAL bytes (input bytes read, central records parsed, inflated bytes
produced, compressed bytes actually consumed by the inflater), never on declared metadata. Nested archives are never opened
(L_depth = 0: they are opaque bytes counted by G-DECOMP only). Entry names stay inside this module; nothing APK-derived is returned
except counts.

Precedence: REJECT_UNSAFE > PARSER_ERROR. A corrupt entry is remembered as a parser error and scanning continues, so a later unsafe
entry still yields REJECT_UNSAFE. Structural errors that make further parsing impossible stop the scan immediately.
"""
from __future__ import annotations

import os
import stat
import struct
import zlib
from dataclasses import dataclass, field

from .codes import Outcome, parser_error, reject, worst
from .limits import Limits

MANIFEST_ENTRY = "AndroidManifest.xml"
_EOCD_SIG, _CD_SIG, _LFH_SIG = b"PK\x05\x06", b"PK\x01\x02", b"PK\x03\x04"
_EOCD_MIN = 22
_MAX_COMMENT = 0xFFFF


@dataclass
class ScanReport:
    bytes_read: int = 0
    entries_counted: int = 0
    inflated_total: int = 0
    max_entry_ratio_num: int = 0     # inf_e of the entry with the highest inf/comp seen (diagnostic only)
    max_entry_ratio_den: int = 1
    has_manifest: bool = False
    outcome: Outcome | None = None
    stop_counter: dict = field(default_factory=dict)  # counter values at the stopping point (evidence)


class InputBindingError(RuntimeError):
    """The input cannot be bound to a job: not a regular file, replaced while opening, over the hashing cap, or over the
    wall-clock budget before its digest was complete. No record is produced (the host job deadline applies)."""


@dataclass
class Snapshot:
    data: bytes | None          # the admitted bytes (<= L_comp) or None when G-COMP fired
    sha256: str                 # digest of EVERY byte read through the same file descriptor
    size: int
    outcome: Outcome | None     # REJECT-COMP-SIZE when the admission bound was exceeded


def snapshot_file(path: str, limits: Limits, report: ScanReport, deadline: float) -> Snapshot:
    """Single-open, bounded, private snapshot (F02): the digest, the G-COMP count and the bytes later decoded all come from
    ONE read through ONE descriptor. Links are refused (O_NOFOLLOW where available; on Windows lstat/fstat identity check)
    and the opened object must be a regular file. Bytes beyond L_comp are hashed but not retained, up to input_cap_bytes."""
    import hashlib
    import time
    pre = os.lstat(path)
    if not stat.S_ISREG(pre.st_mode):
        raise InputBindingError("input path is not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NOINHERIT", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:                            # e.g. ELOOP: a link swapped in after inspection (O_NOFOLLOW)
        raise InputBindingError(f"input could not be opened as a regular file ({exc.errno})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (pre.st_dev, pre.st_ino):
            raise InputBindingError("input changed between inspection and open")
        h, parts, total, outcome = hashlib.sha256(), [], 0, None
        while True:
            if time.monotonic() > deadline:
                raise InputBindingError("wall-clock budget exhausted before the input digest was complete")
            chunk = os.read(fd, limits.chunk_bytes)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
            if total > limits.input_cap_bytes:
                raise InputBindingError("input exceeds the hashing cap")
            if outcome is None:
                parts.append(chunk)
                report.bytes_read = total
                if total > limits.comp_bytes:                # G-COMP: first step whose count exceeds L_comp
                    report.stop_counter = {"bytes_read": total}
                    outcome, parts = reject("REJECT-COMP-SIZE"), []
    finally:
        os.close(fd)
    return Snapshot(None if outcome else b"".join(parts), h.hexdigest(), total, outcome)


def admit_bytes(blob: bytes, limits: Limits, report: ScanReport) -> bytes:
    """G-COMP over an in-memory input, with the same step semantics as :func:`read_input`."""
    if not isinstance(blob, (bytes, bytearray)):
        raise TypeError("input must be bytes")
    n = len(blob)
    if n > limits.comp_bytes:
        # bytes read after the first L_chunk step whose cumulative count exceeds L_comp: in [L_comp + 1, L_comp + L_chunk]
        report.bytes_read = min(n, (limits.comp_bytes // limits.chunk_bytes + 1) * limits.chunk_bytes)
        report.stop_counter = {"bytes_read": report.bytes_read}
        raise reject("REJECT-COMP-SIZE")
    report.bytes_read = n
    return bytes(blob)


def _name_problem(raw: bytes, utf8: bool) -> str | None:
    """Return a REJECT code for an unsafe entry name, else None."""
    try:
        name = raw.decode("utf-8") if utf8 else raw.decode("cp437")
    except UnicodeDecodeError:
        return "REJECT-PATH"
    if not name or "\x00" in name or ":" in name:
        return "REJECT-PATH"
    if name[0] in "/\\":
        return "REJECT-PATH"
    parts = name.replace("\\", "/").split("/")
    if any(p == ".." for p in parts):
        return "REJECT-PATH"
    return None


def _normalised(raw: bytes, utf8: bool) -> str:
    name = raw.decode("utf-8") if utf8 else raw.decode("cp437")
    return name.replace("\\", "/")


@dataclass
class _Entry:
    name: str
    flags: int
    method: int
    crc: int
    csize: int
    usize: int
    offset: int


def scan(data: bytes, limits: Limits, report: ScanReport) -> None:
    """Pre-scan an admitted input. Raises :class:`Outcome` for REJECT_UNSAFE / PARSER_ERROR; returns normally if safe and sound."""
    n = len(data)
    if n < _EOCD_MIN:
        raise parser_error("ERR-TRUNCATED" if data[:2] == b"PK" else "ERR-NOT-ZIP")
    lo = max(0, n - (_EOCD_MIN + _MAX_COMMENT))
    eocd = data.rfind(_EOCD_SIG, lo)
    while eocd >= 0:
        (comment_len,) = struct.unpack_from("<H", data, eocd + 20) if eocd + 22 <= n else (None,)
        if comment_len is not None and eocd + _EOCD_MIN + comment_len == n:
            break
        eocd = data.rfind(_EOCD_SIG, lo, eocd)
    if eocd < 0:
        raise parser_error("ERR-TRUNCATED" if data[:4] == _LFH_SIG else "ERR-NOT-ZIP")
    disk, cd_disk, here, total, cd_size, cd_off, _ = struct.unpack_from("<HHHHIIH", data, eocd + 4)
    if disk or cd_disk or here != total:
        raise parser_error("ERR-NOT-ZIP")                      # multi-disk archives are not APKs
    if 0xFFFF in (here, total) or 0xFFFFFFFF in (cd_size, cd_off):
        raise parser_error("ERR-NOT-ZIP")                      # ZIP64 is not accepted for APK input
    if cd_off + cd_size > eocd:
        raise parser_error("ERR-TRUNCATED")

    entries: list[_Entry] = []
    seen: set[str] = set()
    pending: Outcome | None = None
    pos, end = cd_off, cd_off + cd_size
    while pos < end:
        if report.entries_counted + 1 > limits.entries:       # G-ENTRIES: refuse on parsing record L_entries + 1
            report.entries_counted += 1
            report.stop_counter = {"entries_counted": report.entries_counted, "entries_extracted": 0}
            raise reject("REJECT-ENTRY-COUNT")
        if pos + 46 > end or data[pos:pos + 4] != _CD_SIG:
            raise parser_error("ERR-NOT-ZIP")
        report.entries_counted += 1
        (made_by, _need, flags, method, _t, _d, crc, csize, usize, nlen, xlen, clen, _ds, _ia, ext_attr,
         offset) = struct.unpack_from("<HHHHHHIIIHHHHHII", data, pos + 4)
        raw = data[pos + 46:pos + 46 + nlen]
        if pos + 46 + nlen + xlen + clen > end:
            raise parser_error("ERR-NOT-ZIP")
        pos += 46 + nlen + xlen + clen
        utf8 = bool(flags & 0x800)
        if nlen > limits.entry_name_bytes:
            raise reject("REJECT-NAME-LENGTH")
        problem = _name_problem(raw, utf8)
        if problem:
            raise reject(problem)
        if (made_by >> 8) == 3:                                 # Unix host: the mode is in the high 16 bits
            ftype = stat.S_IFMT(ext_attr >> 16)
            if ftype and ftype not in (stat.S_IFREG, stat.S_IFDIR):
                raise reject("REJECT-SYMLINK")                  # symlink or other special file
        name = _normalised(raw, utf8)
        if name in seen:
            raise reject("REJECT-DUP-ENTRY")
        seen.add(name)
        if flags & 0x41:                                        # traditional or strong encryption
            pending = worst(pending, parser_error("ERR-NOT-ZIP"))
        elif method not in (0, 8):
            pending = worst(pending, parser_error("ERR-NOT-ZIP"))
        entries.append(_Entry(name, flags, method, crc, csize, usize, offset))
    if report.entries_counted != total:
        raise parser_error("ERR-NOT-ZIP")
    report.has_manifest = MANIFEST_ENTRY in seen

    # Local headers: consistent with the central directory, inside the local-data region and non-overlapping.
    spans = []
    for e in entries:
        if e.offset + 30 > cd_off:
            pending = worst(pending, parser_error("ERR-TRUNCATED" if e.offset + 30 > n else "ERR-NOT-ZIP"))
            e.method = -1
            continue
        if data[e.offset:e.offset + 4] != _LFH_SIG:
            pending = worst(pending, parser_error("ERR-NOT-ZIP"))
            e.method = -1
            continue
        (_lneed, lflags, lmethod, _lt, _ld, lcrc, lcsize, lusize, lnlen, lxlen) = struct.unpack_from(
            "<HHHHHIIIHH", data, e.offset + 4)
        start = e.offset + 30 + lnlen + lxlen
        # Local header must agree with the central directory (F02): method, encryption / data-descriptor / UTF-8 flags,
        # and, without a data descriptor, CRC and both sizes. Readers that trust different headers must not diverge.
        consistent = lmethod == e.method and (lflags & 0x0849) == (e.flags & 0x0849)
        if consistent and not (e.flags & 0x08):
            consistent = (lcrc, lcsize, lusize) == (e.crc, e.csize, e.usize)
        if not consistent:
            pending = worst(pending, parser_error("ERR-NOT-ZIP"))
            e.method = -1
            continue
        if _normalised(data[e.offset + 30:e.offset + 30 + lnlen], bool(e.flags & 0x800)) != e.name:
            pending = worst(pending, parser_error("ERR-NOT-ZIP"))
            e.method = -1
            continue
        if start + e.csize > cd_off:
            pending = worst(pending, parser_error("ERR-TRUNCATED" if start + e.csize > n else "ERR-NOT-ZIP"))
            e.method = -1
            continue
        spans.append((e.offset, start + e.csize))
        e.offset = start                                        # now the data start
    spans.sort()
    for (a0, a1), (b0, _b1) in zip(spans, spans[1:]):
        if b0 < a1:
            pending = worst(pending, parser_error("ERR-NOT-ZIP"))  # overlapping entries
            break

    # Streaming inflation with actual-byte counters (G-DECOMP, G-RATIO) and integrity checks.
    step = limits.chunk_bytes
    for e in entries:
        if e.method == -1 or e.flags & 0x41 or e.method not in (0, 8):
            continue
        src = memoryview(data)[e.offset:e.offset + e.csize]
        inf_e = comp_e = 0
        crc = 0
        corrupt = None
        if e.method == 0:
            for i in range(0, len(src), step):
                piece = src[i:i + step]
                comp_e += len(piece)
                inf_e += len(piece)
                report.inflated_total += len(piece)
                crc = zlib.crc32(piece, crc)
                _check_counters(report, limits, inf_e, comp_e)
        else:
            d = zlib.decompressobj(-15)
            fed = 0
            try:
                while not d.eof:
                    if d.unconsumed_tail:
                        buf = d.unconsumed_tail
                    elif fed < len(src):
                        buf = src[fed:fed + step]
                        fed += len(buf)
                    else:
                        break
                    out = d.decompress(buf, step)
                    comp_e = fed - len(d.unconsumed_tail) - len(d.unused_data)
                    inf_e += len(out)
                    report.inflated_total += len(out)
                    crc = zlib.crc32(out, crc)
                    _check_counters(report, limits, inf_e, comp_e)
            except zlib.error:
                corrupt = "ERR-CRC"
            if corrupt is None and not d.eof:
                corrupt = "ERR-TRUNCATED"
        if inf_e * report.max_entry_ratio_den > report.max_entry_ratio_num * max(comp_e, 1):
            report.max_entry_ratio_num, report.max_entry_ratio_den = inf_e, max(comp_e, 1)
        if corrupt is None and (crc != e.crc or inf_e != e.usize):
            corrupt = "ERR-CRC"
        if corrupt:
            pending = worst(pending, parser_error(corrupt))
    if pending is not None:
        raise pending
    if not report.has_manifest:
        raise parser_error("ERR-DECOMPILE")                    # no manifest: nothing can be decoded


def _check_counters(report: ScanReport, limits: Limits, inf_e: int, comp_e: int) -> None:
    if report.inflated_total > limits.decomp_bytes:
        report.stop_counter = {"inflated_total": report.inflated_total}
        raise reject("REJECT-DECOMP-TOTAL")
    if inf_e > limits.ratio * comp_e:                           # zero-byte case: comp_e == 0 and inf_e >= 1 violates
        report.stop_counter = {"inf_e": inf_e, "comp_e": comp_e}
        raise reject("REJECT-RATIO")
