"""Synthetic-only smoke tests for the publication-oriented source snapshot."""
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from apkx.extract import manifest, record, zipguard
from apkx.extract.codes import Outcome
from apkx.extract.limits import Limits
from droidshield_backend.config import load, ConfigError
from droidshield_backend.ledger import Ledger, LedgerError
from droidshield_backend.multipart import read_upload, UploadError
from droidshield_backend.modelsvc import ModelService, StartupError

XML = b'<manifest xmlns:android="http://schemas.android.com/apk/res/android"><uses-permission android:name="android.permission.INTERNET"/><application><activity android:name=".Example"/></application></manifest>'

def synthetic_record():
    states = ["confirmed_absent"] * record.WIDTH
    states[0] = "present"
    states[1] = "unknown"
    return record.build(input_sha256=hashlib.sha256(XML).hexdigest(),
        extractor_identity_sha256="0"*64, status="EXTRACTED", code=None, states=states,
        mapped_count=1, unmapped_count=0, wall_ms=1)

def fixture_archive(name="AndroidManifest.xml"):
    f = io.BytesIO()
    with zipfile.ZipFile(f, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr(name, XML)
    return f.getvalue()

def limits():
    return Limits(profile="SYNTHETIC-TEST", comp_bytes=1<<20, input_cap_bytes=1<<20,
        entries=10, decomp_bytes=1<<20, ratio=100, depth=0, chunk_bytes=4096,
        entry_name_bytes=256, wall_seconds=1, heap_bytes=16<<20, disk_bytes=1<<20,record_bytes=1<<20)

class Components(unittest.TestCase):
    def test_manifest(self):
        result=manifest.parse_manifest(XML)
        self.assertEqual(result["RequestedPermission"], {"android.permission.INTERNET"})
        self.assertEqual(result["Activity"], {".Example"})
    def test_manifest_rejects_invalid(self):
        with self.assertRaises(Outcome):
            manifest.parse_manifest(b"<manifest><application>")
    def test_manifest_rejects_dtd(self):
        with self.assertRaises(Outcome):
            manifest.parse_manifest(b'<!DOCTYPE manifest [<!ENTITY x "synthetic">]><manifest>&x;</manifest>')
    def test_canonical_record(self):
        obj=synthetic_record()
        self.assertEqual(record.parse(record.canonical(obj),max_bytes=1<<20),obj)
        self.assertEqual(obj["features"]["feat_1"],"unknown")
    def test_missing_feature_refused(self):
        obj=synthetic_record()
        del obj["features"]["feat_1"]
        with self.assertRaises(record.RecordError):record.validate(obj)
    def test_noncanonical_record_refused(self):
        with self.assertRaises(record.RecordError):
            record.parse(json.dumps(synthetic_record(),indent=2).encode(),max_bytes=1<<20)
    def test_bounded_record(self):
        with self.assertRaises(record.RecordError):
            record.parse(record.canonical(synthetic_record()),max_bytes=32)
    def test_zip_guard(self):
        report=zipguard.ScanReport()
        data=zipguard.admit_bytes(fixture_archive(),limits(),report)
        zipguard.scan(data,limits(),report)
        self.assertTrue(report.has_manifest)
        self.assertIsNone(report.outcome)
    def test_zip_guard_refuses_invalid(self):
        with self.assertRaises(Outcome):
            zipguard.scan(b"not an archive",limits(),zipguard.ScanReport())
    def test_upload_stream(self):
        content=b"synthetic fixture"
        data=b'--demo\r\nContent-Disposition: form-data; name="file"; filename="fixture.apk"\r\n\r\n'+content+b'\r\n--demo--\r\n'
        with tempfile.TemporaryDirectory() as d:
            res=read_upload(io.BytesIO(data),"multipart/form-data; boundary=demo",len(data),Path(d),1024)
            self.assertEqual(res.path.read_bytes(),content)
            self.assertEqual(res.sha256,hashlib.sha256(content).hexdigest())
    def test_upload_stream_caps_bytes(self):
        data=b'--demo\r\nContent-Disposition: form-data; name="file"; filename="fixture.apk"\r\n\r\n123456789\r\n--demo--\r\n'
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(UploadError):
                read_upload(io.BytesIO(data),"multipart/form-data; boundary=demo",len(data),Path(d),4)
            self.assertEqual(list(Path(d).iterdir()),[])
    def test_ledger_survives_restart(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"ledger.json"; jid="an_"+"a"*32
            Ledger(path).set(jid,"inflight",since=123)
            self.assertEqual(Ledger(path).get(jid)["kind"],"inflight")
            Ledger(path).drop(jid)
            self.assertIsNone(Ledger(path).get(jid))
    def test_ledger_refuses_invalid_state(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"ledger.json";p.write_text("invalid")
            with self.assertRaises(LedgerError):Ledger(p)
    def test_config_refuses_nonloopback(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"config.json"
            p.write_text(json.dumps({"config_id":"test","selected":{},"model":{},"extractor_profile":{},"worker":{},"server":{"host":"0.0.0.0"}}))
            with self.assertRaises(ConfigError):load(p)
    def test_model_missing_package_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(StartupError):ModelService(d,{},set())
    def test_model_unapproved_manifest_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"manifest.json";p.write_text('{"identity":{"package_id":"synthetic"}}')
            with self.assertRaises(StartupError):ModelService(d,{},set())

if __name__=="__main__":unittest.main()
