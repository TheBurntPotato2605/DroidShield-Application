"""Extractor profile: which of the 4,561 feature IDs the bound extractor can actually determine, and the group naming used by the
API (short names) versus the dataset mapping (``ActivityList_...``).

The profile is *declared* here and cross-checked against the extractor's own source of truth (``apkx.extract.manifest``) whenever
apkx is importable (tests, and the worker host). A model may be enabled only if every ID it requires is supported by the profile.
"""
from __future__ import annotations

import csv
from pathlib import Path

WIDTH = 4561
PROFILE_ID = "apkx-design-b-manifest-v1"
RECORD_SCHEMA = "droidshield-extract-record/1"

# dataset prefix -> API group name (identical to the frontend handoff V2 vocabulary)
PREFIX_GROUP = {"ActivityList": "Activity", "BroadcastReceiverList": "BroadcastReceiver", "HardwareComponentsList": "Hardware",
                "IntentFilterList": "IntentFilter", "RequestedPermissionList": "RequestedPermission",
                "RestrictedApiList": "RestrictedApi", "ServiceList": "Service", "SuspiciousApiList": "SuspiciousApi",
                "URLDomainList": "URLDomain", "UsedPermissionsList": "UsedPermissions"}
GROUPS = list(PREFIX_GROUP.values())
# The six AndroidManifest families the pinned apkx extractor reads (apkx.extract.manifest.MANIFEST_FAMILIES)
SUPPORTED_PREFIXES = ("ActivityList", "BroadcastReceiverList", "HardwareComponentsList", "IntentFilterList",
                      "RequestedPermissionList", "ServiceList")
SUPPORTED_GROUPS = [PREFIX_GROUP[p] for p in SUPPORTED_PREFIXES]
UNSUPPORTED_GROUPS = [g for g in GROUPS if g not in SUPPORTED_GROUPS]
NOT_ANALYZED = ["Program code (dex bytecode), so no API-call or URL features", "Resources, assets and native libraries",
                "Certificates and signatures", "Runtime or network behaviour (the APK is never executed)"]


_NOT_ANALYZED_FULL = ["Resources, assets and native libraries", "Certificates and signatures",
                      "Obfuscation, reflection, dynamic loading and unsupported constructs may limit static feature recognition and evidence completeness",
                      "Runtime or network behaviour (the APK is never executed)"]
PROFILES = {
    "apkx-design-b-manifest-v1": {"extractor": "manifest", "prefixes": SUPPORTED_PREFIXES,
                                  "basis": "AndroidManifest.xml static properties", "not_analyzed": NOT_ANALYZED},
    "apkx-full-lamda-v1": {"extractor": "full", "prefixes": tuple(PREFIX_GROUP),
                           "basis": "AndroidManifest.xml and decoded smali (DEX) static properties, LAMDA/Drebin-style rules",
                           "not_analyzed": _NOT_ANALYZED_FULL},
}


def profile_info(profile_id: str) -> dict:
    p = PROFILES[profile_id]
    return {"id": profile_id, "extractor": p["extractor"], "basis": p["basis"], "not_analyzed": p["not_analyzed"],
            "analyzed_groups": [PREFIX_GROUP[x] for x in p["prefixes"]], "prefixes": p["prefixes"]}


class Catalog:
    """Feature catalogue from the package's own ``feature_mapping.csv`` (token, group per feature id)."""

    def __init__(self, mapping_csv: Path):
        with open(mapping_csv, encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        if len(rows) != WIDTH:
            raise ValueError("feature mapping must have 4,561 rows")
        self.token, self.prefix, self.group = {}, {}, {}
        for r in rows:
            i = int(r["mapped_name"].split("_", 1)[1])
            pre = r["feature_name"].split("_", 1)[0]
            self.token[i], self.prefix[i], self.group[i] = r["feature_name"], pre, PREFIX_GROUP[pre]
        if sorted(self.token) != list(range(WIDTH)):
            raise ValueError("feature mapping ids must be exactly 0..4560")
        self.universe = {g: sum(1 for v in self.group.values() if v == g) for g in GROUPS}


def supported_ids(catalog: "Catalog", profile_id: str) -> frozenset:
    pre = PROFILES[profile_id]["prefixes"]
    return frozenset(i for i, p in catalog.prefix.items() if p in pre)


def check_against_extractor() -> None:
    """Fail if the declared profile differs from the extractor source of truth (raises ImportError if apkx is unavailable)."""
    from apkx.extract import manifest as m  # noqa: PLC0415
    if set(m.MANIFEST_FAMILIES) != set(SUPPORTED_GROUPS):
        raise AssertionError(f"profile {sorted(SUPPORTED_GROUPS)} differs from apkx MANIFEST_FAMILIES {sorted(m.MANIFEST_FAMILIES)}")
