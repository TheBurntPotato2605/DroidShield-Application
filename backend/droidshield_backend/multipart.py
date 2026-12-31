"""Streaming multipart/form-data reader (stdlib ``cgi`` is gone in Python 3.13). Never buffers the upload in memory: the ``file`` part
is written to a server-chosen temp path while its SHA-256 and size are computed, and the byte cap is enforced WHILE streaming.
Only the parts ``file`` (one) and ``container`` (small text) are accepted; anything else is read and discarded within a small cap.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

CHUNK = 1 << 16
FIELD_CAP = 4096


class UploadError(Exception):
    def __init__(self, status, code, message, details=None):
        super().__init__(code)
        self.status, self.code, self.message, self.details = status, code, message, details


@dataclass
class Upload:
    filename: str | None
    path: Path | None
    size: int
    sha256: str | None
    container: str | None


def sanitize_name(raw: str | None) -> str | None:
    if not raw:
        return None
    name = re.split(r"[\\/]", raw)[-1]
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '<>:"|?*')
    name = name.strip(" .")
    return name[:255] if name and name not in (".", "..") else None


def read_upload(rfile, content_type: str, content_length: int, upload_dir: Path, max_file_bytes: int) -> Upload:
    m = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type or "")
    if not m or not (content_type or "").lower().startswith("multipart/form-data"):
        raise UploadError(400, "BAD_REQUEST", "Expected multipart/form-data.")
    boundary = (m.group(1) or m.group(2)).encode("latin-1", "replace")
    if not (1 <= len(boundary) <= 200):
        raise UploadError(400, "BAD_REQUEST", "Invalid multipart boundary.")
    first, delim = b"--" + boundary, b"\r\n--" + boundary
    remaining = content_length
    hard_cap = max_file_bytes + (1 << 20)
    if content_length > hard_cap:
        raise UploadError(413, "FILE_TOO_LARGE", "The file exceeds the upload limit.", {"max_upload_bytes": max_file_bytes})

    def pull():
        nonlocal remaining
        if remaining <= 0:
            return b""
        chunk = rfile.read(min(CHUNK, remaining))
        if not chunk:
            raise UploadError(400, "BAD_REQUEST", "The request body ended early.")
        remaining -= len(chunk)
        return chunk

    buf = b"\r\n" + b""                        # so the first boundary is found with the same delimiter logic
    state, part, seen_file, container = "preamble", None, False, None
    out_fh, out_path, hasher, fsize, filename = None, None, None, 0, None
    try:
        while True:
            if state == "preamble":
                i = buf.find(b"\r\n" + first)
                if i < 0:
                    more = pull()
                    if not more:
                        raise UploadError(400, "BAD_REQUEST", "Malformed multipart body.")
                    buf = buf[-(len(first) + 4):] + more
                    continue
                buf = buf[i + 2 + len(first):]
                state = "after_boundary"
            elif state == "after_boundary":
                while len(buf) < 2:
                    more = pull()
                    if not more:
                        raise UploadError(400, "BAD_REQUEST", "Malformed multipart body.")
                    buf += more
                if buf[:2] == b"--":
                    break                       # closing boundary
                if buf[:2] != b"\r\n":
                    raise UploadError(400, "BAD_REQUEST", "Malformed multipart body.")
                buf = buf[2:]
                state = "headers"
            elif state == "headers":
                i = buf.find(b"\r\n\r\n")
                if i < 0:
                    if len(buf) > 16384:
                        raise UploadError(400, "BAD_REQUEST", "Part headers too large.")
                    more = pull()
                    if not more:
                        raise UploadError(400, "BAD_REQUEST", "Malformed multipart body.")
                    buf += more
                    continue
                head, buf = buf[:i].decode("utf-8", "replace"), buf[i + 4:]
                disp = next((h for h in head.split("\r\n") if h.lower().startswith("content-disposition:")), "")
                nm = re.search(r'\bname="([^"]*)"', disp)
                fn = re.search(r'\bfilename="([^"]*)"', disp)
                part = nm.group(1) if nm else None
                if part == "file":
                    if seen_file:
                        raise UploadError(400, "BAD_REQUEST", "Only one file may be uploaded.")
                    seen_file = True
                    filename = fn.group(1) if fn else None
                    out_path = upload_dir / f"up_{secrets.token_hex(16)}"
                    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    out_fh, hasher, fsize = os.fdopen(fd, "wb"), hashlib.sha256(), 0
                state = "body"
                field = bytearray()
            else:  # body
                i = buf.find(delim)
                if i >= 0:
                    data, buf, ended = buf[:i], buf[i + len(delim):], True
                else:
                    keep = len(delim) - 1
                    data, buf, ended = buf[:-keep] if len(buf) > keep else b"", buf[-keep:] if len(buf) > keep else buf, False
                if data:
                    if part == "file":
                        fsize += len(data)
                        if fsize > max_file_bytes:
                            raise UploadError(413, "FILE_TOO_LARGE", "The file exceeds the upload limit.",
                                              {"max_upload_bytes": max_file_bytes})
                        out_fh.write(data)
                        hasher.update(data)
                    elif part == "container":
                        field += data
                        if len(field) > FIELD_CAP:
                            raise UploadError(400, "BAD_REQUEST", "Field too large.")
                    elif len(data) > FIELD_CAP and part is not None:
                        pass                     # unknown parts are discarded
                if ended:
                    if part == "file":
                        out_fh.close()
                        out_fh = None
                    elif part == "container":
                        container = bytes(field).decode("utf-8", "replace").strip()
                    state = "after_boundary"
                    continue
                more = pull()
                if not more:
                    raise UploadError(400, "BAD_REQUEST", "Malformed multipart body.")
                buf += more
        # drain whatever follows the closing boundary (epilogue) without storing it
        while remaining > 0:
            pull()
    except BaseException:
        if out_fh:
            out_fh.close()
        if out_path:
            try:
                os.unlink(out_path)
            except OSError:
                pass
        raise
    if not seen_file:
        raise UploadError(400, "FILE_MISSING", 'No file was provided in the "file" field.')
    return Upload(filename, out_path, fsize, hasher.hexdigest(), container)
