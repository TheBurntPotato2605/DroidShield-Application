"""Manifest families from the decoder's text AndroidManifest.xml (EXTRACTOR_SEMANTICS_SPEC §3 manifest rules; V2-01 ruleset;
V2-06 namespace/identity criteria).

Rules (exact; no trimming, case folding, expansion or normalisation of values):
  RequestedPermission  <uses-permission>                      android:name
  Hardware             <uses-feature>                         android:name
  Activity             <activity>   (not activity-alias)      android:name, relative names verbatim
  Service              <service>                              android:name
  BroadcastReceiver    <receiver>                             android:name
  IntentFilter         <action> that has an <intent-filter> ancestor   android:name (empty value allowed)
Elements match anywhere in the tree by local name with NO namespace. The attribute is matched by the Android namespace URI
(any prefix, including aliases); a same-named attribute without namespace or in another namespace contributes nothing; an absent
attribute contributes nothing, an empty attribute contributes the empty value. Duplicates collapse (sets).

Parsing is namespace-aware expat from the standard library. DOCTYPE, entity declarations and external entities are refused
(XXE / entity expansion); any parse error makes the manifest undecodable => PARSER_ERROR ERR-DECOMPILE for the whole input.
"""
from __future__ import annotations

import xml.parsers.expat

from .codes import parser_error

ANDROID_NS = "http://schemas.android.com/apk/res/android"
_SEP = "\x01"
_NAME = ANDROID_NS + _SEP + "name"
ELEMENT_FAMILY = {
    "uses-permission": "RequestedPermission",
    "uses-feature": "Hardware",
    "activity": "Activity",
    "service": "Service",
    "receiver": "BroadcastReceiver",
}
MANIFEST_FAMILIES = ("Activity", "BroadcastReceiver", "Hardware", "IntentFilter", "RequestedPermission", "Service")


class _Refused(Exception):
    pass


def _refuse(*_args, **_kw):
    raise _Refused()


def parse_manifest(text: bytes) -> dict[str, set[str]]:
    """Return {family: set(values)} for the six manifest families. Raises Outcome(PARSER_ERROR, ERR-DECOMPILE) on any failure."""
    values: dict[str, set[str]] = {f: set() for f in MANIFEST_FAMILIES}
    stack: list[str] = []
    in_filter = [0]

    def start(name, attrs):
        stack.append(name)
        if name == "intent-filter":
            in_filter[0] += 1
        fam = ELEMENT_FAMILY.get(name)
        if fam is None and name == "action" and in_filter[0] > 0:
            fam = "IntentFilter"
        if fam is not None and _NAME in attrs:
            values[fam].add(attrs[_NAME])

    def end(name):
        stack.pop()
        if name == "intent-filter":
            in_filter[0] -= 1

    p = xml.parsers.expat.ParserCreate(namespace_separator=_SEP)
    p.SetParamEntityParsing(xml.parsers.expat.XML_PARAM_ENTITY_PARSING_NEVER)
    p.StartDoctypeDeclHandler = _refuse
    p.EntityDeclHandler = _refuse
    p.UnparsedEntityDeclHandler = _refuse
    p.ExternalEntityRefHandler = _refuse
    p.NotationDeclHandler = _refuse
    p.StartElementHandler = start
    p.EndElementHandler = end
    p.buffer_text = False
    try:
        p.Parse(text, True)
    except (_Refused, xml.parsers.expat.ExpatError, ValueError, UnicodeError):
        raise parser_error("ERR-DECOMPILE") from None
    if stack or in_filter[0] != 0:
        raise parser_error("ERR-DECOMPILE")
    return values
