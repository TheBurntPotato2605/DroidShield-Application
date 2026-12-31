# DroidShield | Static Android APK analysis

**FPT University team capstone (2026) · Application engineering source snapshot**

DroidShield connects a research-stage Android malware classifier to an isolated static-analysis workflow. My contributions included deployment-oriented model evaluation, model and threshold selection, the Python backend/API, static APK feature extraction, worker integration and inference testing. The frontend was implemented by a teammate; it is not included in this source snapshot.

- [Scientific benchmark code and archived aggregate results](https://github.com/TheBurntPotato2605/static_android_malware_detection_using_permission_and_api_based_features)
- [DroidShield case study and reported engineering results](https://github.com/TheBurntPotato2605/My-Portfolio/blob/main/docs/droidshield-application.md)
- [Engineering walkthrough and API contract](docs/engineering.md)

![Application architecture](docs/architecture.svg)

## What is in this repository?

| Component | Source | Responsibilities |
|---|---|---|
| HTTP API and job orchestration | [droidshield_backend](backend/droidshield_backend/) | Loopback HTTP service, streaming multipart admission, job lifecycle, durable recovery ledger, feature results, model/extraction validation |
| Static feature extraction | [apkx/extract](backend/apkx/extract/) | Bounded ZIP scanning; manifest parsing, pinned decoder interface, feature projection and canonical records |
| Full static extraction | [apkx_full](backend/apkx_full/) | Manifest and decoded DEX/smali traversal, completeness checks, evidence and static feature extraction |
| Worker boundary | [worker](backend/droidshield_backend/worker/) | Static-analysis worker and spool transport implementation; isolation monitoring is in the backend |
| Inference and explanation | [inference loader](backend/inference/inference_v2.py), [model service](backend/droidshield_backend/modelsvc.py) | Hash-checked model loading, tri-state input handling, sparse XGBoost raw-margin scoring, threshold-based decision and TreeSHAP |
| Reproducible component checks | [tests](tests/) | Synthetic fixtures only; no real APK, model or worker required |

## Explore locally: component checks

Python 3.10+; the tests below use only the standard library. The archived application uses additional dependencies for model inference and APK decode. No third-party downloads are needed for these component checks.

Linux/macOS:
```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=backend python -m unittest discover -s tests -v
PYTHONPATH=backend python examples/inspect_synthetic.py
```

Windows PowerShell:
```powershell
$env:PYTHONPATH = "backend"
$env:PYTHONDONTWRITEBYTECODE = "1"
python -m unittest discover -s tests -v
python examples/inspect_synthetic.py
```

The example passes a hard-coded synthetic Android manifest to the original manifest parser and demonstrates a separate canonical tri-state record. Its feature states are illustrative and are **not projected from a real feature mapping**. It does not run, classify or make claims about any APK.

## Scope

This is an implementation-source snapshot prepared from the capstone source archive. Names and documentation have been normalized for external readership; it is not a byte-identical deployed image. The actual private deployment used independently pinned resources and a restricted Ubuntu worker. The model weights, package verification pins, feature-mapping data, PScout/PSL resources, per-sample records, APKs, dependency binaries, environment-specific configs, keys, live attestation and frontend source are deliberately not distributed. The empty model-pin list refuses unapproved packages. Do not disable verification or isolation to run the historical service.

Therefore the repository is intended for code inspection and synthetic component checks, **not a turnkey live APK scanner**. There is no publicly exposed upload service. The recorded historical measurements (5.18 MiB selected XGBoost artifact, median 0.842 ms model-only inference and 24 observed integration passes) are not fresh benchmark results for this snapshot. Development AP 0.9376 is not a held-out or real-APK accuracy claim.

No open-source license is asserted here. Reuse or distribution of team and third-party materials requires applicable rights and permissions. Third-party software and data are not bundled.
