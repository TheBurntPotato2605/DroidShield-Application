"""Local HTTP route smoke checks, with an unavailable synthetic worker and no real model."""
import csv
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from droidshield_backend import config
from droidshield_backend.profile import WIDTH
from droidshield_backend.server import build_app
from droidshield_backend.worker_client import FakeWorker

class NoInference:
    all_ids = [0]
    required_ids = [0]
    all_set = frozenset(all_ids)
    required_set = frozenset(required_ids)
    def describe(self):
        return {"candidate_id":"SYNTHETIC", "package_id":"SYNTHETIC", "model_sha256":"0"*64}
    def decide(self, *a, **kw):
        raise AssertionError("Inference must never run in this test")

class ApiSmoke(unittest.TestCase):
    def test_health_and_guard(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with (root/"feature_mapping.csv").open("w",newline="") as f:
                w=csv.writer(f);w.writerow(["feature_name","mapped_name"])
                for i in range(WIDTH):w.writerow([f"ActivityList_synthetic_{i}",f"feat_{i}"])
            (root/"allow.json").write_text('{"entries":[]}')
            path=root/"config.json"
            path.write_text(json.dumps({
                "config_id":"synthetic-no-inference","selected":{},
                "model":{"package_dir":str(root),"expected":{}},
                "extractor_profile":{"id":"apkx-full-lamda-v1","identity_sha256":"0"*64},
                "worker":{"spool":str(root/"spool")},
                "server":{"host":"127.0.0.1","port":0},
                "storage":{"upload_dir":str(root/"uploads"),"evidence_dir":str(root/"evidence"),"lock_dir":str(root/"locks")},
                "security":{"upload_policy":"trusted_fixtures_only","trusted_sha256_file":str(root/"allow.json")},
                "research":{"results_dir":None}
            }))
            cfg=config.load(path)
            worker=FakeWorker(lambda *a: {"state":"missing"},healthy=False)
            app=build_app(cfg,worker=worker,model=NoInference())
            t=threading.Thread(target=app.httpd.serve_forever,daemon=True);t.start()
            def request(route,headers=None,method="GET"):
                conn=http.client.HTTPConnection("127.0.0.1",app.port,timeout=3)
                try:
                    conn.request(method,route,headers=headers or {})
                    r=conn.getresponse()
                    return r.status,json.loads(r.read())
                finally:conn.close()
            try:
                code,health=request("/api/v2/health")
                self.assertEqual(code,200)
                self.assertEqual(health["status"],"degraded")
                self.assertFalse(health["accepting_analyses"])
                code,_=request("/api/v2/health",{"Host":"example.invalid"})
                self.assertEqual(code,421)
                code,_=request("/api/v2/analyses",{"Origin":"https://example.invalid"},method="POST")
                self.assertEqual(code,403)
                self.assertFalse(worker.submit_calls)
            finally:
                self.assertTrue(app.close());t.join(3)
                self.assertFalse(t.is_alive())
