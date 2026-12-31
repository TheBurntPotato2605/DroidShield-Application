"""Model-agnostic inference + TreeSHAP service around a verified deployment XGBoost package.

Nothing model specific is hard-coded: identity, threshold, calibration, feature order and required IDs come from the package.
Startup (``ModelService``) refuses to enable inference unless:
  * every pinned package file hash verifies (also *before* ``inference_v2.py`` is imported/executed),
  * the identity equals the one the deployment configuration expects (candidate, package, model hash, representation),
  * the model input order is strictly ascending, within 0..4560, and equal to the booster width,
  * every required ID is supported by the bound extractor profile,
  * the shipped fixture rows reproduce their stored raw scores through the real ``decide`` path (serving parity).
All access to the shared booster is serialised by one lock (thread-safety of a shared V2Model is only empirically established).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import threading
from pathlib import Path

from .profile import WIDTH, Catalog

DIRECTION = {"TOWARD_MALWARE": "increases_score", "TOWARD_BENIGN": "decreases_score"}


class StartupError(RuntimeError):
    """Deterministic startup refusal (model/profile/identity mismatch). The process must not serve inference."""


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 22):
            h.update(chunk)
    return h.hexdigest()


def _empty_record_states(present_ids, unknown_ids=(), width=WIDTH):
    present, unknown = set(present_ids), set(unknown_ids)
    return {f"feat_{i}": ("unknown" if i in unknown else "present" if i in present else "confirmed_absent") for i in range(width)}


class ModelService:
    def __init__(self, package_dir, expected: dict, supported_ids, *, nthread: int = 1, run_parity: bool = True):
        self.dir = Path(package_dir).resolve()
        try:
            manifest_bytes = (self.dir / "manifest.json").read_bytes()
            manifest = json.loads(manifest_bytes)
            pins = json.loads(Path(__file__).with_name("model_manifest_pins.json").read_bytes())["accepted_manifest_sha256"]
            package_id = manifest["identity"]["package_id"]
            self.manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
            if pins.get(package_id) != self.manifest_sha256:
                raise StartupError("model manifest differs from independently accepted pin")
        except StartupError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise StartupError(f"manifest unreadable: {type(exc).__name__}") from exc
        # 1) hash-verify everything, notably the loader source, BEFORE importing it
        for rel, pin in manifest["files"].items():
            p = self.dir / rel
            if not p.is_file() or _sha(p) != pin:
                raise StartupError(f"package file differs from its manifest pin: {rel}")
        ident = manifest["identity"]
        for k, v in expected.items():
            if ident.get(k) != v:
                raise StartupError(f"package identity mismatch for {k}: expected {v!r}, found {ident.get(k)!r}")
        spec = importlib.util.spec_from_file_location(f"droidshield_v2_{ident['candidate_id'].replace('-', '_')}", self.dir / "inference_v2.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self._mod = mod
        try:
            self.model = mod.V2Model(self.dir, verify=True, nthread=nthread)
        except mod.PackageError as exc:
            raise StartupError(f"model package cannot be loaded: {exc}") from exc
        self.manifest = self.model.manifest
        self.lock = threading.RLock()
        self.catalog = Catalog(self.dir / "feature_mapping.csv")
        self.all_ids = [int(i) for i in self.model.all_ids]
        self.required_ids = [int(i) for i in self.model.required_ids]
        self.required_set = frozenset(self.required_ids)
        self.all_set = frozenset(self.all_ids)
        # 2) feature order / width
        if self.all_ids != sorted(set(self.all_ids)) or not (0 <= self.all_ids[0] and self.all_ids[-1] < WIDTH):
            raise StartupError("model input order is not strictly ascending within 0..4560")
        if int(self.model.booster.num_features()) != len(self.all_ids):
            raise StartupError("booster width differs from the package feature order")
        if not self.required_set <= self.all_set:
            raise StartupError("required IDs are not a subset of the model input")
        if int(self.manifest["representation"]["width"]) != len(self.all_ids):
            raise StartupError("manifest width differs from the feature order")
        # 3) extractor-profile compatibility: every required ID must be determinable by the extractor
        self.supported = frozenset(supported_ids)
        self.unsupported_required = sorted(self.required_set - self.supported)
        if self.unsupported_required:
            fam = {}
            for i in self.unsupported_required:
                fam[self.catalog.group[i]] = fam.get(self.catalog.group[i], 0) + 1
            raise StartupError(f"extractor profile cannot determine {len(self.unsupported_required)} required features {fam}; "
                               "the model would abstain on every APK, so inference is not enabled")
        self.t_raw = self.model.t_raw
        self.in_model = {i: p for p, i in enumerate(self.all_ids)}
        if run_parity:
            self.parity = self._parity_selftest()
        else:
            self.parity = None

    # ------------------------------------------------------------------ identity / metadata
    @property
    def ref(self) -> dict:
        return dict(self.model.ref)

    def describe(self) -> dict:
        m = self.manifest
        return {"candidate_id": m["identity"]["candidate_id"], "package_id": m["identity"]["package_id"],
                "package_sha256": m["identity"]["package_sha256"], "model_sha256": m["identity"]["model_sha256"],
                "representation": m["identity"]["representation"], "family": m["model"]["family"],
                "model_width": len(self.all_ids), "required_feature_count": len(self.required_ids),
                "t_raw": self.t_raw, "t_raw_hex": m["threshold"]["t_raw_hex"], "alpha": m["calibration"]["alpha"],
                "beta": m["calibration"]["beta"], "calibration_label": m["calibration"]["label"],
                "iteration_end": m["scoring"]["iteration_end"], "threshold_policy": m["threshold"]["policy"]}

    # ------------------------------------------------------------------ inference
    def decide(self, record) -> dict:
        with self.lock:
            return self.model.decide(record)

    def explain(self, record, top_k: int = 20) -> dict:
        with self.lock:
            return self.model.explain(record, top_k=top_k)

    def contract_explanation(self, raw: dict) -> dict:
        """Map the package explanation onto the frontend-handoff V2 explanation body (status, group names, direction enum)."""
        out = dict(raw)
        out["top_contributions"] = None
        if raw.get("status") == "OK":
            tops = []
            for t in raw["top_contributions"]:
                t = dict(t)
                t["group"] = self.catalog.group[t["feature_id"]]
                t["token"] = self.catalog.token[t["feature_id"]]
                t["direction"] = DIRECTION[t["direction"]]
                tops.append(t)
            out["top_contributions"] = tops
        return out

    # ------------------------------------------------------------------ serving parity
    def _parity_selftest(self) -> dict:
        fixtures = json.loads((self.dir / "tests" / "fixture_rows.json").read_bytes())["rows"] \
            if (self.dir / "tests" / "fixture_rows.json").is_file() else []
        worst, checked, add_worst = 0.0, 0, 0.0
        for row in fixtures:
            rec = {"features": _empty_record_states(row["present_ids"])}
            res = self.decide(rec)
            if res["status"] != "DECISION":
                raise StartupError(f"serving-parity fixture did not produce a DECISION: {res['status']}")
            worst = max(worst, abs(res["raw_score"] - row["expected_raw_score"]))
            want = "MALWARE" if row["expected_raw_score"] >= self.t_raw else "BENIGN"
            if res["decision"] != want:
                raise StartupError("serving-parity fixture decision differs from the threshold rule")
            ex = self.explain(rec, top_k=5)
            if ex["status"] != "OK":
                raise StartupError(f"serving-parity explanation not OK: {ex}")
            add_worst = max(add_worst, ex["additivity"]["abs_error"])
            checked += 1
        if checked and worst > 1e-9:
            raise StartupError(f"serving parity failed: max |score diff| = {worst}")
        if checked == 0:
            raise StartupError("package has no fixture rows: serving parity cannot be established")
        # score direction + calibration monotonicity sanity
        cal = self.manifest["calibration"]
        if not (cal["beta"] > 0):
            raise StartupError("calibration slope must be positive (score direction)")
        return {"fixture_rows": checked, "max_abs_score_diff": worst, "max_additivity_error": add_worst}


def display_value(alpha: float, beta: float, raw: float):
    z = alpha + beta * raw
    return 1.0 / (1.0 + math.exp(-z)) if z > -700 else 0.0
