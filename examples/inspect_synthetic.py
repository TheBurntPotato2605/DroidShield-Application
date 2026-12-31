"""Illustrative component path; no file upload, APK execution, projection, or scoring."""
import hashlib
import json
from apkx.extract import manifest, record

xml=b'<manifest xmlns:android="http://schemas.android.com/apk/res/android"><uses-permission android:name="android.permission.INTERNET"/><application><activity android:name=".Example"/></application></manifest>'
families=manifest.parse_manifest(xml)
# Deliberately synthetic feature states independent of the manifest tokens.
states=["confirmed_absent"]*record.WIDTH
states[0]="present"
states[1]="unknown"
obj=record.build(input_sha256=hashlib.sha256(xml).hexdigest(),
    extractor_identity_sha256="0"*64,status="EXTRACTED",code=None,
    states=states,mapped_count=1,unmapped_count=0,wall_ms=0)
record.parse(record.canonical(obj),max_bytes=1<<20)
print(json.dumps({"mode":"synthetic components only",
    "manifest_tokens":{k:sorted(v) for k,v in families.items()},
    "synthetic_record":{"valid":True,"width":record.WIDTH,"first_two_states":states[:2]},
    "verdict":None,"note":"No APK or model used; synthetic record states are not mapped from this manifest."},indent=2))
