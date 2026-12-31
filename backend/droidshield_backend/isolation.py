"""Worker isolation readiness (G3). The backend never trusts a configuration flag for the sandbox state. It evaluates
  * the attestation document written by root (``verify_isolation.py``) after probing the INSTALLED unit, and
  * live measurements taken now by the trusted transport (``worker_transport.py attest``),
and reports ``verified`` only if every binding still holds. Anything missing, invalid, stale or changed means NOT verified (fail closed).

Bindings checked (each has its own reason code):
  document   schema, result flags, self-test, finite timestamps, age (Ubuntu clock) <= max_age, not from the future
  boot       the boot id at verification equals the current boot id (a reboot requires a new verification)
  files      attestation and evidence files are root-owned, single-link, not group/other-writable; the evidence file is byte-identical to the
             one the verifier hashed into the attestation
  code       unit file, worker, transport, the whole root-owned /opt/droidshield-worker tree (every file, ownership, no unlisted file)
  bundle     the pinned apkx bundle by CONTENTS and OWNERSHIP: every listed file, a digest of the entire tree (JRE and apktool included),
             root ownership, no group/other write, symlinks inside the bundle; the hash of the checksum list alone is not accepted
  service    active/running as apkworker, no pending daemon-reload, NO drop-in, the unit fragment is the installed file, the effective systemd
             configuration (as `systemctl show` reports it after all overrides) equals the verified one
  instance   systemd InvocationID, MainPID and the process start time are those of the verified service instance (a restart needs re-verification)
  heartbeat  fresh (two-sided), written by that process (pid + proc_start), pinned identity, sandbox self-check enforced, subreaper active,
             last job cleanup confirmed
  config     the spool and identity of the backend configuration equal the attested ones
Pure functions: unit-testable without Ubuntu. ``evaluate`` never raises.
"""
from __future__ import annotations

import hashlib
import math
import re
import time
from pathlib import Path

SCHEMA = "droidshield-worker-attestation/1"
HEARTBEAT_MAX_AGE_S = 15
FUTURE_SKEW_S = 60
UNIT_FRAGMENT = "/etc/systemd/system/droidshield-worker.service"
EXPECTED_PROPS_FILE = Path(__file__).resolve().parent / "worker" / "prod" / "expected_unit_properties.json"
_HEX64 = re.compile(r"[0-9a-f]{64}")


def expected_properties_sha256() -> str:
    return hashlib.sha256(EXPECTED_PROPS_FILE.read_bytes()).hexdigest()


def _finite(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def _hex(x) -> bool:
    return isinstance(x, str) and bool(_HEX64.fullmatch(x))


def _pos_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and x > 0


def _to_int(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return None


# status vocabulary exposed by the API: verified | not_installed | invalid | stale | mismatch | unknown
def evaluate(facts, *, spool: str, identity_pin: str, max_age_hours: float, expected_props_sha256: str | None = None) -> tuple[str, str]:
    """Return (status, reason_code). ``facts`` is the transport's ``attest`` reply (or None if it could not be obtained)."""
    try:
        return _evaluate(facts, spool, identity_pin, max_age_hours, expected_props_sha256)
    except Exception:  # noqa: BLE001 - malformed input of any shape is simply "not verified"
        return "invalid", "ATTESTATION_MALFORMED"


def _evaluate(facts, spool, identity_pin, max_age_hours, expected_props_sha256):
    if not isinstance(facts, dict) or facts.get("state") != "ok" or not isinstance(facts.get("live"), dict):
        return "unknown", "ATTESTATION_FACTS_UNAVAILABLE"
    att, live = facts.get("attestation"), facts["live"]
    if att is None:
        return "not_installed", "ATTESTATION_MISSING"
    if not isinstance(att, dict) or att.get("schema") != SCHEMA or att.get("all_ok") is not True or att.get("probe_ok") is not True:
        return "invalid", "ATTESTATION_CHECKS_NOT_PASSED"
    st = att.get("selftest")
    if not isinstance(st, dict) or st.get("extracted") is not True or st.get("identity_sha256") != identity_pin:
        return "invalid", "SELFTEST_NOT_PASSED"
    now, created = live.get("now"), att.get("created_at")
    if not (_finite(now) and _finite(created) and now > 0 and created > 0):
        return "invalid", "TIMESTAMP_NOT_FINITE"
    for k in ("unit_sha256", "worker_sha256", "transport_sha256", "code_sums_sha256", "bundle_sums_sha256", "bundle_tree_sha256",
              "expected_properties_sha256", "effective_props_sha256", "evidence_sha256", "identity_sha256"):
        if not _hex(att.get(k)):
            return "invalid", "ATTESTATION_FIELD_MISSING"
    if not (isinstance(att.get("boot_id"), str) and att["boot_id"] and isinstance(att.get("invocation_id"), str) and att["invocation_id"]
            and _pos_int(att.get("main_pid")) and _pos_int(att.get("proc_starttime"))):
        return "invalid", "ATTESTATION_FIELD_MISSING"
    if created - now > FUTURE_SKEW_S:
        return "invalid", "ATTESTATION_FROM_THE_FUTURE"
    if now - created > max_age_hours * 3600:
        return "stale", "ATTESTATION_TOO_OLD"
    if att["expected_properties_sha256"] != (expected_props_sha256 or expected_properties_sha256()):
        return "mismatch", "EXPECTED_PROPERTIES_CHANGED"
    if att.get("spool") != spool:
        return "mismatch", "SPOOL_DIFFERS_FROM_ATTESTED"
    if att["identity_sha256"] != identity_pin:
        return "mismatch", "IDENTITY_DIFFERS_FROM_ATTESTED"
    # boot
    if not isinstance(live.get("boot_id"), str) or live["boot_id"] != att["boot_id"]:
        return "mismatch", "BOOT_CHANGED_REVERIFY_REQUIRED"
    # files
    files = live.get("files") or {}
    if files.get("attestation_ok") is not True:
        return "mismatch", "ATTESTATION_FILE_NOT_ROOT_OWNED"
    if files.get("evidence_ok") is not True:
        return "mismatch", "EVIDENCE_FILE_NOT_ROOT_OWNED"
    if files.get("evidence_sha256") != att["evidence_sha256"]:
        return "mismatch", "EVIDENCE_CHANGED"
    # code
    for live_k, att_k, reason in (("unit_sha256", "unit_sha256", "UNIT_FILE_CHANGED"), ("worker_sha256", "worker_sha256", "WORKER_CODE_CHANGED"),
                                  ("transport_sha256", "transport_sha256", "TRANSPORT_CHANGED")):
        if live.get(live_k) != att[att_k]:
            return "mismatch", reason
    code = live.get("code") or {}
    if code.get("sums_sha256") != att["code_sums_sha256"]:
        return "mismatch", "CODE_LIST_CHANGED"
    if code.get("files_ok") is not True:
        return "mismatch", "CODE_FILE_MODIFIED"
    if code.get("perms_ok") is not True:
        return "mismatch", "CODE_PERMISSIONS_UNSAFE"
    if code.get("extra_files") != 0:
        return "mismatch", "UNLISTED_CODE_FILE"
    # bundle: contents and ownership, never only the hash of the checksum list
    b = live.get("bundle") or {}
    if b.get("sums_sha256") != att["bundle_sums_sha256"]:
        return "mismatch", "BUNDLE_LIST_CHANGED"
    if b.get("sums_ok") is not True:
        return "mismatch", "BUNDLE_FILE_MODIFIED"
    if b.get("tree_sha256") != att["bundle_tree_sha256"]:
        return "mismatch", "BUNDLE_TREE_CHANGED"
    if b.get("perms_ok") is not True:
        return "mismatch", "BUNDLE_PERMISSIONS_UNSAFE"
    if b.get("symlinks_ok") is not True:
        return "mismatch", "BUNDLE_SYMLINK_ESCAPES"
    # service
    sd = live.get("systemd") or {}
    main_pid = _to_int(sd.get("MainPID")) or 0
    if sd.get("ActiveState") != "active" or sd.get("SubState") != "running" or sd.get("User") != "apkworker" or main_pid <= 0 \
            or sd.get("LoadState") != "loaded":
        return "mismatch", "SERVICE_NOT_RUNNING_AS_EXPECTED"
    if sd.get("NeedDaemonReload") != "no":
        return "mismatch", "UNIT_CHANGED_ON_DISK_NOT_LOADED"
    if (sd.get("DropInPaths") or "").strip():
        return "mismatch", "UNIT_DROPIN_PRESENT"
    if sd.get("FragmentPath") != UNIT_FRAGMENT:
        return "mismatch", "UNIT_FRAGMENT_NOT_THE_INSTALLED_FILE"
    if sd.get("effective_props_sha256") != att["effective_props_sha256"]:
        return "mismatch", "EFFECTIVE_CONFIG_CHANGED"
    # instance
    if sd.get("InvocationID") != att["invocation_id"] or main_pid != att["main_pid"] or sd.get("proc_starttime") != att["proc_starttime"]:
        return "mismatch", "SERVICE_INSTANCE_CHANGED_REVERIFY_REQUIRED"
    # heartbeat
    hb = live.get("heartbeat")
    if not isinstance(hb, dict):
        return "mismatch", "HEARTBEAT_MISSING"
    hbt = hb.get("time")
    if not _finite(hbt):
        return "mismatch", "HEARTBEAT_TIMESTAMP_INVALID"
    age = now - hbt
    if age > HEARTBEAT_MAX_AGE_S or age < -FUTURE_SKEW_S:
        return "mismatch", "HEARTBEAT_STALE"
    if hb.get("pid") != main_pid or hb.get("proc_start") != sd.get("proc_starttime"):
        return "mismatch", "HEARTBEAT_NOT_FROM_THE_SERVICE"
    if hb.get("identity_sha256") != identity_pin:
        return "mismatch", "IDENTITY_MISMATCH"
    if hb.get("sandbox_enforced") is not True:
        return "mismatch", "WORKER_NOT_ENFORCING_SANDBOX_SELFCHECK"
    if hb.get("subreaper") is not True:
        return "mismatch", "WORKER_SUBREAPER_INACTIVE"
    if hb.get("cleanup_ok") is not True:
        return "mismatch", "WORKER_CLEANUP_NOT_CONFIRMED"
    return "verified", "OK"


class IsolationMonitor:
    """Caches the evaluation for ``ttl`` seconds for INFORMATION (config/health). ``status()`` never raises.
    ENFORCEMENT never uses the cache: ``verified_now()`` always measures again."""

    def __init__(self, worker, *, spool: str, identity_pin: str, max_age_hours: float, ttl: float = 30.0, clock=time.monotonic,
                 expected_props_sha256: str | None = None):
        self.worker, self.spool, self.pin, self.max_age = worker, spool, identity_pin, max_age_hours
        self.ttl, self.clock, self.eprops = ttl, clock, expected_props_sha256
        self._doc, self._t = None, None

    def status(self, force: bool = False) -> dict:
        if not force and self._doc is not None and self.clock() - self._t < self.ttl:
            return dict(self._doc)
        try:
            facts = self.worker.attestation()
        except Exception:  # noqa: BLE001
            facts = None
        status, reason = evaluate(facts, spool=self.spool, identity_pin=self.pin, max_age_hours=self.max_age,
                                  expected_props_sha256=self.eprops)
        att = (facts or {}).get("attestation") if isinstance(facts, dict) else None
        created = att.get("created_at") if isinstance(att, dict) else None
        attested = None
        if _finite(created) and 0 < created < 4e9:
            attested = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(created)))
        doc = {"status": status, "reason": reason, "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "attested_at": attested,
               "max_age_hours": self.max_age}
        self._doc, self._t = doc, self.clock()
        return dict(doc)

    def verified(self, force: bool = False) -> bool:
        return self.status(force)["status"] == "verified"

    def verified_now(self) -> dict:
        """Fresh measurement for an enforcement decision (upload acceptance, hand-over of a file to the worker). Never cached."""
        return self.status(force=True)

    def worker_mode(self) -> str:
        return "sandboxed_verified" if self.status()["status"] == "verified" else "development"
