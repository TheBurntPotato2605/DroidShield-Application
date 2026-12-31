"""python -m droidshield_backend --config droidshield_backend/config/demo_full.json   (loopback only; Ctrl+C to stop)"""
import argparse
import logging
import sys

from . import config as cfgmod
from .modelsvc import StartupError
from .server import build_app


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", required=True)
    ap.add_argument("--port", type=int)
    ap.add_argument("--allow-origin", action="append", default=[], metavar="ORIGIN",
                    help="exact loopback origin of a local dev server (http://localhost:5173); repeatable; no wildcards (validated)")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    ov = {"server": {}}
    if a.port:
        ov["server"]["port"] = a.port
    if a.allow_origin:
        base = cfgmod.load(cfgmod.resolve(a.config))["server"]["extra_allowed_origins"]
        ov["server"]["extra_allowed_origins"] = list(dict.fromkeys(base + a.allow_origin))
    try:
        cfg = cfgmod.load(cfgmod.resolve(a.config), ov)
    except cfgmod.ConfigError as exc:
        print(f"CONFIG REFUSED: {exc}", file=sys.stderr)
        return 2
    try:
        app = build_app(cfg)
    except StartupError as exc:
        print(f"STARTUP REFUSED: {exc}", file=sys.stderr)
        return 3
    d = app.model.describe()
    print(f"DroidShield backend ready on http://{cfg['server']['host']}:{app.port}/api/v2  model={d['candidate_id']} ({d['package_id']}) "
          f"profile={cfg['extractor_profile']['id']} upload_policy={cfg['security']['upload_policy']}", flush=True)
    try:
        app.httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
