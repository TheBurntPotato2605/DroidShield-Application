# Engineering walkthrough

## Separation of scientific benchmark and application

The scientific comparison uses dataset feature vectors; the application takes an APK and derives static features. The selected deployment model was evaluated on 2023 development-selection vectors, not an independently held-out labeled APK dataset. Feature-extractor equivalence to the original LAMDA feature generator was not established.

## Implementation path
1. `droidshield_backend/server.py` implements a standard-library HTTP service with loopback-only configuration; `multipart.py` bounds uploads and hashes the bytes.
2. `pipeline.py`, `ledger.py` and `ownership.py` coordinate the job lifecycle. A durable record allows conservative recovery when a handover or cancellation cannot be confirmed.
3. The original static worker passed the APK to `apkx/extract` and `apkx_full`. It snapshots input through a single descriptor, checks archive bounds, rejects unsafe archives, and calls a pinned decoder; decoded manifest and smali are inspected as data, never executed.
4. `record.py` validates canonical JSON records. A normal record carries 4,561 tri-state features (present, confirmed absent, unknown), identity/digest binding and bounded counters. Failed extraction does not silently become a benign result.
5. `modelsvc.py` checks package integrity and compatibility, then loads `inference/inference_v2.py` as the package implementation. Sparse CSR entries represent presence; absent entries follow the model's learned missing-value directions, not dense zeros. Unknown required features cause abstention. Raw decision margins are compared with the frozen threshold; display values are explicitly not validated malware-risk probabilities.
6. The model service requests TreeSHAP attribution asynchronously. Signed contributions explain model arithmetic, not runtime behavior or intent. Optional static-evidence summaries are separate from model attributions.

## API entry points
The historical service used `/api/v2` with health/model/capabilities, analyses submission, polling/listing, feature paging, results, explanation and cancellation/deletion operations. Inspect `backend/droidshield_backend/server.py` for exact route and status contracts. Source is included for review; the original service cannot be started from this snapshot alone.

## Dependencies not shipped

| Dependency | Why omitted |
|---|---|
| XGBoost model package, manifest with accepted pins, model feature ordering and token mapping | No redistribution permission asserted; source loader remains inspectable |
| PScout permission map, Public Suffix List and APK decoder/runtime | Third-party license/provenance and exact integrity checks must be resolved separately |
| Original systemd installation and site-specific SSH, host and worker configuration | Deployment-specific operational material |
| Frontend code | Teammate-authored; separate publication permission required |
| Original model-dependent end-to-end tests and fixtures | Rely on non-distributed artifacts; historical evidence remains in thesis/case study |
| Security content and knowledge base JSON | Mapping-derived resources require separate review |

The source extraction kept core implementation modules from the capstone submission and normalized public-facing names. This changes source identities and protocol names, so it is not interchangeable with the original pinned deployment. A real end-to-end reproduction would require a separately authorized complete package of all compatible resources and renewed validation. No production or real-APK testing is part of this snapshot.
