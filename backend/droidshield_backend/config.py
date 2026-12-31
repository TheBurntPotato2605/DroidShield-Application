"""Deterministic startup configuration (one JSON file). Relative paths resolve against the repository root. The selected model and
extractor profile are bound explicitly here; nothing is auto-detected at run time (no silent per-APK model switching)."""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

DEFAULTS = {
    "server": {"host": "127.0.0.1", "port": 8780, "poll_interval_ms": 1000, "max_upload_bytes": 134_217_728, "max_page_size": 500,
               "client_header": {"name": "X-DroidShield-Client", "value": "droidshield-ui"}, "extra_allowed_origins": [], "static_dir": None},
    "lifecycle": {"worker_poll_seconds": 1.0, "job_deadline_seconds": 330, "retention_seconds": 86400, "tombstone_seconds": 3600,
                  "cancel_confirm_seconds": 15, "cleanup_interval_seconds": 30,
                  "handover_resolve_seconds": 60, "startup_reconcile_seconds": 60, "shutdown_join_seconds": 30},
    "explanation": {"enabled": True, "top_k": 20},
    "warnings": {"low_coverage_ratio": None},
    "storage": {"upload_dir": "droidshield_backend/runtime/uploads", "evidence_dir": "droidshield_backend/runtime", "lock_dir": None},
    # worker_sandbox_attested is IGNORED since contract 3.1: the sandbox state is measured (isolation.py), never configured.
    "security": {"upload_policy": "trusted_fixtures_only", "trusted_sha256_file": "droidshield_backend/config/trusted_sha256.json",
                 "worker_sandbox_attested": False, "isolation": {"max_age_hours": 24, "cache_seconds": 30}},
    "research": {"results_dir": "droidshield_backend/research_data"},   # static aggregate JSON (research_track_A.json / _B.json); missing or invalid => pending stub
}


ORIGIN_RX = re.compile(r"http://(localhost|127\.0\.0\.1):[1-9][0-9]{1,4}")


class ConfigError(ValueError):
    pass


def _merge(base, over):
    out = copy.deepcopy(base)
    for k, v in over.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def resolve(p):
    p = Path(p)
    return p if p.is_absolute() else (REPO / p).resolve()


def load(path, overrides: dict | None = None) -> dict:
    cfg = _merge(DEFAULTS, json.loads(Path(path).read_text(encoding="utf-8")))
    if overrides:
        cfg = _merge(cfg, overrides)
    for k in ("config_id", "selected", "model", "extractor_profile", "worker"):
        if k not in cfg:
            raise ConfigError(f"missing configuration section: {k}")
    if cfg["server"]["host"] not in ("127.0.0.1", "localhost", "::1"):
        raise ConfigError("the demo API may only bind to loopback")
    if cfg["security"]["upload_policy"] not in ("trusted_fixtures_only", "any_apk"):
        raise ConfigError("unknown upload_policy")
    for o in cfg["server"].get("extra_allowed_origins", []):
        if not isinstance(o, str) or not ORIGIN_RX.fullmatch(o):
            raise ConfigError("server.extra_allowed_origins accepts exact loopback origins only (http://localhost:PORT or "
                              "http://127.0.0.1:PORT); no wildcard, no other host, no https")
    iso = cfg["security"]["isolation"]
    if not (isinstance(iso.get("max_age_hours"), (int, float)) and 0 < iso["max_age_hours"] <= 24 * 30):
        raise ConfigError("security.isolation.max_age_hours must be in (0, 720]")
    return cfg
