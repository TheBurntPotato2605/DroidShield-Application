"""Static, bounded, validated research-dashboard resources for ``GET /api/v2/research/results?track=A|B``.

Design rules (contract 3.1 + research dashboard delta 1):

* The endpoint serves two fixed files, ``research_track_A.json`` and ``research_track_B.json``, from ONE configured directory. The file
  names are derived from the (validated) track letter; no request value ever reaches the filesystem.
* Files are read once at startup (bounded size). A file that is missing, oversized, malformed, tampered with (content digest), or that
  violates the panel schema is rejected as a whole and that track falls back to the pending stub. This never raises and never affects the
  APK-analysis path. No Ubuntu connectivity, model, training or feature extraction is involved.
* Resources hold aggregate numbers only (no sample records, no raw data, no filesystem paths, no operational records).
* ``capabilities.research_results`` is true only if at least one track loaded and holds at least one AVAILABLE panel.
"""
from __future__ import annotations

import copy
import hashlib
import json
import logging
import math
import re
from pathlib import Path

log = logging.getLogger("droidshield.research")

RESOURCE_SCHEMA = "droidshield-research-resource/1"
DASHBOARD_REVISION = "1"
MAX_RESOURCE_BYTES = 4_000_000          # per track file
MAX_DEPTH = 12
MAX_PANELS = 32
STATUSES = ("RESULTS_PENDING", "NOT_AUTHORIZED", "AVAILABLE")      # MOCK_SYNTHETIC is never valid in a production resource
HEX64 = re.compile(r"[0-9a-f]{64}")
# a private/local path or an internal record marker must never be served
FORBIDDEN_TEXT = re.compile(r"[A-Za-z]:[\\/]|\\\\|/home/|/var/|/etc/|/Users/|internal[-_ ]log|private[-_ ]record", re.I)

# Panel identifiers per track, in display order. The first block of each track is the V3.1 stub set (same ids, same order relative to one
# another); the dashboard adds further panels. A resource must contain exactly these ids.
PANELS = {
    "A": ["dataset_overview", "model_comparison", "representation_comparison", "feature_reduction", "curves", "confusion_matrix",
          "temporal_generalization", "computational_cost", "global_explainability", "drebin_retrospective"],
    "B": ["candidate_comparison", "selected_model", "threshold_calibration", "heldout_summary", "curves", "confusion_matrix",
          "temporal_generalization", "size_latency", "apk_integration", "benign_pilot"],
}
V31_STUB_KINDS = {"A": ["model_comparison", "curves", "confusion_matrix", "temporal_generalization", "representation_comparison",
                        "global_explainability"],
                  "B": ["heldout_summary", "curves", "confusion_matrix", "temporal_generalization", "size_latency"]}
STUB_TITLES = {"A": "Research benchmark (dataset feature vectors)",
               "B": "Deployment Model Development and Evaluation"}
STUB_STATUS = {"A": ("NOT_AUTHORIZED", "Track A results are published here only after the project team makes them available."),
               "B": ("RESULTS_PENDING", "No held-out evaluation of the deployed V2 model has been run or authorized for display.")}


class ResourceError(ValueError):
    pass


def schema_id(track: str, kind: str) -> str:
    return f"droidshield.research.{track}.{kind}/1"


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def content_digest(panels) -> str:
    return hashlib.sha256(canonical(panels)).hexdigest()


def _reject_constant(name):
    raise ResourceError(f"non-finite number literal {name}")


def _walk(o, depth=0):
    """Depth bound, finite numbers, no private paths in any string (keys included)."""
    if depth > MAX_DEPTH:
        raise ResourceError("nesting too deep")
    if isinstance(o, dict):
        for k, v in o.items():
            if not isinstance(k, str) or FORBIDDEN_TEXT.search(k):
                raise ResourceError("forbidden object key")
            _walk(v, depth + 1)
    elif isinstance(o, list):
        for v in o:
            _walk(v, depth + 1)
    elif isinstance(o, str):
        if FORBIDDEN_TEXT.search(o):
            raise ResourceError("a string looks like a private path or an internal record")
    elif isinstance(o, float):
        if not math.isfinite(o):
            raise ResourceError("non-finite number")
    elif o is not None and not isinstance(o, (bool, int)):
        raise ResourceError("unsupported value type")


def _nonempty_str(v) -> bool:
    return isinstance(v, str) and 0 < len(v.strip()) <= 4000


def validate_resource(doc, track: str) -> None:
    """Raise ResourceError unless ``doc`` is a well-formed, authorized, untampered research resource for ``track``."""
    if not isinstance(doc, dict):
        raise ResourceError("resource is not an object")
    if doc.get("schema") != RESOURCE_SCHEMA or doc.get("track") != track:
        raise ResourceError("schema/track mismatch")
    auth = doc.get("authorization")
    if not (isinstance(auth, dict) and auth.get("granted") is True and _nonempty_str(auth.get("scope"))):
        raise ResourceError("research display is not authorized")
    if not _nonempty_str(doc.get("track_title")):
        raise ResourceError("track_title missing")
    lim = doc.get("limitations")
    if not (isinstance(lim, list) and lim and all(_nonempty_str(x) for x in lim) and len(lim) <= 20):
        raise ResourceError("limitations invalid")
    panels = doc.get("panels")
    if not isinstance(panels, list) or len(panels) > MAX_PANELS:
        raise ResourceError("panels invalid")
    _walk(doc)
    if doc.get("content_sha256") != content_digest(panels):
        raise ResourceError("content digest mismatch (file altered or corrupted)")
    expected = [f"{track}-{k}" for k in PANELS[track]]
    if [p.get("panel_id") if isinstance(p, dict) else None for p in panels] != expected:
        raise ResourceError("panel ids differ from the registered set")
    for p, kind in zip(panels, PANELS[track]):
        keys = {"panel_id", "title", "track", "kind", "status", "pending_reason", "provenance", "data", "caption"}
        if set(p) != keys:
            raise ResourceError(f"{p['panel_id']}: unexpected or missing panel keys")
        if p["track"] != track or p["kind"] != kind or not _nonempty_str(p["title"]):
            raise ResourceError(f"{p['panel_id']}: identity fields invalid")
        if p["status"] not in STATUSES:
            raise ResourceError(f"{p['panel_id']}: invalid status")
        if p["status"] == "AVAILABLE":
            if p["pending_reason"] is not None or not _nonempty_str(p["caption"]):
                raise ResourceError(f"{p['panel_id']}: AVAILABLE needs a caption and no pending_reason")
            d = p["data"]
            if not (isinstance(d, dict) and d.get("schema") == schema_id(track, kind)):
                raise ResourceError(f"{p['panel_id']}: data schema id invalid")
            if not (isinstance(d.get("limitations"), list) and d["limitations"] and all(_nonempty_str(x) for x in d["limitations"])):
                raise ResourceError(f"{p['panel_id']}: data.limitations required")
            prov = p["provenance"]
            if not (isinstance(prov, list) and prov):
                raise ResourceError(f"{p['panel_id']}: provenance required")
            for s in prov:
                if not (isinstance(s, dict) and set(s) == {"source_id", "description", "evidence_class", "sha256"}
                        and _nonempty_str(s["source_id"]) and _nonempty_str(s["description"]) and _nonempty_str(s["evidence_class"])
                        and isinstance(s["sha256"], str) and HEX64.fullmatch(s["sha256"])):
                    raise ResourceError(f"{p['panel_id']}: provenance entry invalid")
        else:
            if p["data"] is not None or p["provenance"] is not None or p["caption"] is not None or not _nonempty_str(p["pending_reason"]):
                raise ResourceError(f"{p['panel_id']}: an unavailable panel carries a reason and no data")


def stub_doc(track: str) -> dict:
    """The V3.1 stub: every panel pending. Used when no valid resource exists for the track."""
    status, reason = STUB_STATUS[track]
    return {"source": "production", "api_version": "2", "track": track, "track_title": STUB_TITLES[track],
            "panels": [{"panel_id": f"{track}-{k}", "title": k.replace("_", " ").capitalize(), "track": track, "kind": k, "status": status,
                        "pending_reason": reason, "provenance": None, "data": None, "caption": None} for k in V31_STUB_KINDS[track]]}


class ResearchStore:
    """Loads both tracks once. ``document(track)`` always returns a V3.1-compatible Research envelope."""

    def __init__(self, directory):
        self.problems: dict[str, str] = {}
        self._docs: dict[str, dict] = {}
        base = Path(directory) if directory else None
        for track in ("A", "B"):
            try:
                if base is None:
                    raise ResourceError("no research directory configured")
                self._docs[track] = self._load(base / f"research_track_{track}.json", track)
            except (ResourceError, OSError, ValueError, UnicodeError, RecursionError) as exc:
                self.problems[track] = str(exc)[:200]
                log.warning("research track %s unavailable: %s", track, self.problems[track])
        # serialise once (the document is immutable after startup)
        self._bytes = {t: json.dumps(self.document(t), ensure_ascii=False).encode("utf-8") for t in ("A", "B")}

    @staticmethod
    def _load(path: Path, track: str) -> dict:
        if not path.is_file() or path.is_symlink():
            raise ResourceError("resource file missing")
        if path.stat().st_size > MAX_RESOURCE_BYTES:
            raise ResourceError("resource file too large")
        raw = path.read_bytes()
        if len(raw) > MAX_RESOURCE_BYTES:
            raise ResourceError("resource file too large")
        doc = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
        validate_resource(doc, track)
        return doc

    def has_data(self) -> bool:
        return any(p["status"] == "AVAILABLE" for d in self._docs.values() for p in d["panels"])

    def document(self, track: str) -> dict:
        d = self._docs.get(track)
        if d is None:
            return stub_doc(track)
        out = {"source": "production", "api_version": "2", "track": track, "track_title": d["track_title"], "panels": copy.deepcopy(d["panels"]),
               "dashboard_revision": DASHBOARD_REVISION, "evidence_scope": d.get("evidence_scope"), "limitations": list(d["limitations"])}
        return out

    def body(self, track: str) -> bytes:
        return self._bytes[track]
