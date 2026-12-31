"""deployment inference + explanation for a single XGBoost margin model (contract DROIDSHIELD-INFERENCE-CONTRACT/1).

Dependencies: numpy, scipy, xgboost (versions in manifest.json).  Everything model specific is read from manifest.json
and feature_ids.json; nothing is hard-coded.  The response mirrors DROIDSHIELD-INFERENCE-CONTRACT/1 (frontend handoff V2).

CRITICAL SEMANTICS: the model was trained on a CSR matrix of 1.0 values; in XGBoost an ABSENT CSR entry is MISSING (it follows
each split's learned default direction), it is NOT the number 0.  Scoring a dense 0.0 vector gives different scores (up to ~25 logits
in tests).  Always score through ``V2Model.score`` / ``decide`` (CSR path).  Never zero-fill, drop or substitute a feature.
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
from pathlib import Path

import numpy as np
import scipy.sparse as sp
import xgboost as xgb

CONTRACT = "DROIDSHIELD-INFERENCE-CONTRACT/1"
STATES = ("present", "confirmed_absent", "unknown")
WIDTH = 4561
STATUSES = ("DECISION", "RAW_SCORE_ONLY", "ABSTAIN_UNKNOWN_REQUIRED", "REJECTED_RECORD")
FAMILIES = [("ActivityList", 0, 1394), ("BroadcastReceiverList", 1395, 1707), ("HardwareComponentsList", 1708, 1753),
            ("IntentFilterList", 1754, 2155), ("RequestedPermissionList", 2156, 2496), ("RestrictedApiList", 2497, 2671),
            ("ServiceList", 2672, 3073), ("SuspiciousApiList", 3074, 3120), ("URLDomainList", 3121, 4523),
            ("UsedPermissionsList", 4524, 4560)]


class PackageError(Exception):
    """Model package missing, altered or incompatible (model loading failure)."""


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 22):
            h.update(chunk)
    return h.hexdigest()


def group_of(feature_id):
    for name, lo, hi in FAMILIES:
        if lo <= feature_id <= hi:
            return name
    return "UNKNOWN"


class V2Model:
    def __init__(self, package_dir, *, verify=True, nthread=4):
        self.dir = Path(package_dir)
        try:
            self.manifest = json.loads((self.dir / "manifest.json").read_bytes())
            if verify:
                for rel, pin in self.manifest["files"].items():
                    if _sha(self.dir / rel) != pin:
                        raise PackageError(f"file differs from manifest pin: {rel}")
            feats = json.loads((self.dir / "feature_ids.json").read_bytes())
            self.all_ids = np.asarray(feats["all_ids"], dtype=np.int64)
            self.required_ids = np.asarray(feats["required_ids"], dtype=np.int64)
            self.booster = xgb.Booster(params={"nthread": nthread})
            self.booster.load_model(str(self.dir / self.manifest["model"]["file"]))
            # Read the (hash-pinned) token mapping at load time so explain() performs no file I/O and cannot raise
            with open(self.dir / "feature_mapping.csv", encoding="utf-8") as fh:
                self._tokens = {int(r["mapped_name"].split("_")[1]): r["feature_name"] for r in csv.DictReader(fh)}
        except PackageError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise PackageError(f"model package cannot be loaded: {type(exc).__name__}: {exc}") from exc
        sc = self.manifest["scoring"]
        self.iteration_end = int(sc["iteration_end"])
        thr = self.manifest["threshold"]["t_raw"]
        self.t_raw = None if thr is None else float(thr)
        self.calibration = self.manifest["calibration"]
        self.position = {int(f): i for i, f in enumerate(self.all_ids)}
        ident = self.manifest["identity"]
        self.ref = {k: ident[k] for k in ("candidate_id", "package_id", "model_sha256", "representation")}

    # ------------------------------------------------------------------ record handling
    def _tok(self):
        return self._tokens

    @staticmethod
    def _features(record):
        feats = record.get("features") if isinstance(record, dict) and "features" in record else record
        if (not isinstance(feats, dict) or len(feats) != WIDTH
                or any(feats.get(f"feat_{i}") not in STATES for i in range(WIDTH))):
            return None
        return feats

    def _csr(self, feats):
        cols = sorted(self.position[i] for i in self.position if feats[f"feat_{i}"] == "present")
        # unknown NON-required features are left absent: no scoring tree splits on them (verified in tests)
        return sp.csr_matrix((np.ones(len(cols)), np.asarray(cols, dtype=np.int64), np.array([0, len(cols)])),
                             shape=(1, len(self.all_ids)))

    @staticmethod
    def _dmat(m):
        return xgb.DMatrix(m, missing=np.nan)

    def score_matrix(self, X):
        """Raw margins for a canonical CSR matrix in model-position columns (batch path)."""
        return self.booster.predict(self._dmat(X), output_margin=True,
                                    iteration_range=(0, self.iteration_end)).astype(np.float64)

    def score(self, feats):
        return float(self.score_matrix(self._csr(feats))[0])

    # ------------------------------------------------------------------ decision
    def _base(self, status, reasons=(), **kw):
        cal = self.calibration
        out = {"status": status, "decision": None, "raw_score": None, "threshold_raw": self.t_raw, "display_value": None,
               "display_label": cal["label"], "unknown_required_count": 0, "reasons": list(reasons),
               "model_ref": dict(self.ref)}
        out.update(kw)
        return out

    def decide(self, record, *, extractor_profile=None):
        feats = self._features(record)
        if feats is None:
            return self._base("REJECTED_RECORD", ["RECORD_NOT_4561_TRISTATE"])
        ok = self.manifest["extractor"]["compatible_profiles"]
        if extractor_profile is not None and ok is not None and extractor_profile not in ok:
            return self._base("REJECTED_RECORD", ["EXTRACTOR_PROFILE_NOT_COMPATIBLE_WITH_MODEL"])
        unknown = [int(i) for i in self.required_ids if feats[f"feat_{int(i)}"] == "unknown"]
        if unknown:
            groups = {}
            for i in unknown:
                groups[group_of(i)] = groups.get(group_of(i), 0) + 1
            return self._base("ABSTAIN_UNKNOWN_REQUIRED", ["REQUIRED_FEATURE_UNKNOWN"],
                              unknown_required_count=len(unknown), unknown_required_by_group=groups)
        try:
            score = self.score(feats)
        except Exception as exc:  # noqa: BLE001
            return self._base("REJECTED_RECORD", [f"SCORING_ERROR:{type(exc).__name__}"])
        if not math.isfinite(score):
            return self._base("REJECTED_RECORD", ["NONFINITE_SCORE"])
        display = None
        if self.calibration["status"] == "OK":
            z = self.calibration["alpha"] + self.calibration["beta"] * score
            display = 1.0 / (1.0 + math.exp(-z)) if z > -700 else 0.0
        if self.t_raw is None:
            return self._base("RAW_SCORE_ONLY", ["NO_DECISION_POINT"], raw_score=score, display_value=display)
        return self._base("DECISION", [], decision="MALWARE" if score >= self.t_raw else "BENIGN", raw_score=score,
                          display_value=display)

    # ------------------------------------------------------------------ explanation (exact TreeSHAP of the margin)
    def explain(self, record, *, top_k=20, tolerance=1e-4):
        feats = self._features(record)
        label = ("Feature attribution of the model score; not evidence of malicious behaviour. "
                 "Prediction is unchanged by the explanation.")
        na = {"status": "NOT_APPLICABLE", "label": label, "prediction_unchanged": True}
        if feats is None:
            return dict(na, reason="INVALID_RECORD")
        if any(feats[f"feat_{int(i)}"] == "unknown" for i in self.required_ids):
            return dict(na, reason="ABSTAINED_UNKNOWN_REQUIRED")
        try:
            X = self._csr(feats)
            contrib = self.booster.predict(self._dmat(X), pred_contribs=True,
                                           iteration_range=(0, self.iteration_end))[0].astype(np.float64)
            target = self.score_matrix(X)[0]
        except Exception as exc:  # noqa: BLE001
            return {"status": "UNAVAILABLE", "reason": "ERROR", "detail": type(exc).__name__, "label": label,
                    "prediction_unchanged": True}
        phi, base = contrib[:-1], float(contrib[-1])
        err = abs(base + float(phi.sum()) - float(target))
        add = {"abs_error": err, "tolerance": tolerance, "pass": bool(err <= tolerance)}
        if not add["pass"]:
            return {"status": "UNAVAILABLE", "reason": "ADDITIVITY", "additivity": add, "label": label,
                    "prediction_unchanged": True}
        tok = self._tok()
        order = np.argsort(-np.abs(phi), kind="stable")
        top = []
        for pos in order[:top_k]:
            fid = int(self.all_ids[pos])
            if phi[pos] == 0.0:
                break
            top.append({"feature_id": fid, "column": f"feat_{fid}", "token": tok.get(fid), "group": group_of(fid),
                        "in_model": True, "model_position": int(pos), "state": feats[f"feat_{fid}"],
                        "contribution": float(phi[pos]),
                        "direction": "TOWARD_MALWARE" if phi[pos] > 0 else "TOWARD_BENIGN"})
        return {"status": "OK",
                "explained": {"model": self.ref["candidate_id"], "output": "raw margin (log-odds of malware)",
                              "space": "XGBoost margin", "method": "TreeSHAP (xgboost pred_contribs, path-dependent)",
                              "exactness": "EXACT for this single tree ensemble"},
                "base_value": base, "target_score": float(target), "additivity": add, "base_terms": [],
                "top_contributions": top, "contributions_complete_count": int((phi != 0).sum()),
                "other_features_sum": float(phi.sum() - sum(t["contribution"] for t in top)),
                "label": label, "prediction_unchanged": True}
