"""Smali-level feature families of the LAMDA/Drebin-style extractor, reimplemented from its published behaviour.

Reference (read for semantics only, nothing copied): IQSeC-Lab/LAMDA ``code/dataset_preparation/drebin-feature-extractor/extractor.py``
(SHA-256 24c10c68cf900e3e850541eb9539d015b406147bbf0b9397ae3af1bab3bb536b, 15,901 bytes, no licence file published).
Each rule below states the reference behaviour it mirrors; ``tests_demo/test_full_semantics.py`` pins every rule.

Families produced (token = ``<Prefix>_<value>``, applied by the caller):
  SuspiciousApi   every line containing "invoke-" is split on ","; a part containing ";->" is stripped and, if it starts with
                  "Landroid", yields ApiClass (text before ";->", leading "L" kept, no trailing ";") and ApiName (text between
                  ";->" and "(").  ApiName in ANDROID_SUSPICIOUS => token "ApiClass.ApiName".  Independently, every part of an
                  invoke- line containing one of OTHER_SUSPICIOUS (substring) => that literal; every line (any text) containing one
                  of NOT_LIKE (substring) => that literal.
  RestrictedApi / UsedPermissions
                  the Landroid API above is normalised: "/"->".", "Landroid"->"android", strip; key = class.lower()+method.lower()
                  (no separator) looked up in the PScout permission map.  Permission found AND exactly in the manifest's
                  uses-permission set => UsedPermissions token = the permission; found but NOT requested => RestrictedApi token
                  "class.ApiName" (normalised class, original-case method).
  URLDomain       every stripped line: IP pattern (anchored, only a line that is entirely an IP) and URL pattern
                  ``https?://([a-zA-Z0-9.-]+\\.[a-zA-Z]{2,})(?=[/:\\s]|$)`` via findall (host only); each host through the
                  tldextract-equivalent; kept iff the public suffix is non-empty; value = subdomain.domain.suffix (or domain.suffix).
                  No lower-casing anywhere.
"""
from __future__ import annotations

import re

ANDROID_SUSPICIOUS = frozenset({"getExternalStorageDirectory", "getSimCountryIso", "execHttpRequest", "sendTextMessage",
                                "getSubscriberId", "getDeviceId", "getPackageInfo", "getSystemService", "getWifiState",
                                "setWifiEnabled", "setWifiDisabled", "Cipher"})
OTHER_SUSPICIOUS = ("Ljava/net/HttpURLconnection;->setRequestMethod(Ljava/lang/String;)", "Ljava/net/HttpURLconnection",
                    "Lorg/apache/http/client/methods/HttpPost", "Landroid/telephony/SmsMessage;->getMessageBody",
                    "Ljava/io/IOException;->printStackTrace", "Ljava/lang/Runtime;->exec")
NOT_LIKE = ("system/bin/su", "android/os/Exec")
IP_PATTERN = re.compile(r"^((25[0-5]|(2[0-4]|1\d|[1-9]|)\d)\.?\b){4}$")
URL_PATTERN = re.compile(r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?=[/:\s]|$)")


class Scanner:
    """Accumulates the family values over any number of smali files (one ``scan_lines`` call per file)."""

    def __init__(self, perm_map: dict, requested_permissions: set, psl):
        self.perm_map, self.requested, self.psl = perm_map, requested_permissions, psl
        self.urls: set = set()
        self.suspicious: set = set()
        self.restricted: set = set()
        self.used: set = set()

    def scan_lines(self, lines) -> None:
        psl, urls = self.psl, self.urls
        for raw in lines:
            if "invoke-" in raw:
                for part in raw.split(","):
                    if ";->" in part:
                        part = part.strip()
                        if part.startswith("Landroid"):
                            api_class, api_name = part.split(";->")[0], part.split(";->")[1].split("(")[0]
                            if api_name in ANDROID_SUSPICIOUS:
                                self.suspicious.add(f"{api_class}.{api_name}")
                            norm = api_class.replace("/", ".").replace("Landroid", "android").strip()
                            perm = self.perm_map.get(norm.lower() + api_name.lower())
                            if perm:
                                if perm in self.requested:
                                    self.used.add(perm)
                                else:
                                    self.restricted.add(f"{norm}.{api_name}")
                    for el in OTHER_SUSPICIOUS:
                        if el in part:
                            self.suspicious.add(el)
            for el in NOT_LIKE:
                if el in raw:
                    self.suspicious.add(el)
            line = raw.strip()
            # IP pattern: findall on the 3-group pattern yields tuples in the reference; they are added as-is (str() for the token)
            ips = IP_PATTERN.findall(line)
            if ips:
                urls.update(str(t) for t in ips)
            if "http" in line:                         # pre-filter only: URL_PATTERN cannot match without "http"
                for host in URL_PATTERN.findall(line):
                    sub, dom, suf = psl.extract(host)
                    if suf:
                        urls.add(f"{sub}.{dom}.{suf}" if sub else f"{dom}.{suf}")

    def values(self) -> dict:
        return {"SuspiciousApi": self.suspicious, "RestrictedApi": self.restricted, "UsedPermissions": self.used,
                "URLDomain": self.urls}
