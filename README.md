# Advanced Real-Time Network Detection and Response (NDR) Platform

A Zeek-driven network detection platform with a multi-dataset flow classifier, rule-based
detectors, a FastAPI backend and a live security dashboard — built on top of the original
CICIDS2017 intrusion-detection ML pipeline, which is still in the repository and still runs.

> **Read this before trusting a number.** The live classifier is trained on public datasets
> (CICIDS2017, UNSW-NB15, NSL-KDD). Its in-distribution scores are strong, its cross-dataset
> transfer is weak (0% recall on an unseen dataset in the zero-day probe), and the API has no
> authentication. It is a decision-support tool, not an unattended production sensor.

---

## What works today

| Capability | State |
|---|---|
| Zeek `conn.log` ingestion (TSV and JSON) | Implemented, tested |
| Incremental tailing with rotation / truncation / partial-line handling | Implemented, tested |
| SQLite persistence with duplicate protection | Implemented, tested |
| 23-feature extractor shared by training and inference | Implemented, tested |
| Multi-dataset model training + evaluation + model card | Executed (`models/zeek`, `reports/zeek_model`) |
| 10 rule-based behavioural detectors | Implemented, tested |
| FastAPI REST + WebSocket API | Implemented, tested, executed |
| React SOC console, 8 pages, cookie-authenticated live updates | Built, executed in a browser |
| Authenticated remote ingestion (`POST /api/v1/zeek/ingest/records`) | Implemented, tested |
| Sensor forwarder (tailing agent, container image, endpoint auto-detection) | Implemented, tested |
| Hosted deployment — platform service (Render, Docker, `$PORT`, persistent disk) | Configured (`render.yaml`), see [`docs/DEPLOY_RENDER.md`](docs/DEPLOY_RENDER.md) |
| Hosted deployment — one service for dashboard + API (`src.serving`, `/api/v1`, `/ws/alerts`) | Verified in a container and on Render, see [`docs/DEPLOY_SERVING.md`](docs/DEPLOY_SERVING.md) |
| 233 automated tests | Passing |
| Batch CICIDS2017 pipeline (MLflow/DagsHub/DVC) | Preserved |
| Live Zeek capture on a real interface | **Not verified here** (no Zeek in this container) |

Full detail: [`docs/PROJECT_ARCHITECTURE.md`](docs/PROJECT_ARCHITECTURE.md).

---

## Quick start

```bash
python -m pip install -r requirements.txt

cd frontend && npm ci && npm run build && cd ..

NDR_API_KEY=dev-key PYTHONPATH=$PWD python -m uvicorn src.serving.app:app --host 0.0.0.0 --port 8000
```

Open <http://localhost:8000> and sign in with `dev-key`. That one process serves the React
console (`frontend/dist`), the dashboard API under `/api/v1`, the alert stream at
`/ws/alerts` and both ingestion paths. `src.api.app` remains available as the dev variant
(`/api`, its own database) if you want the rule-based detector engine instead.

Or run both containers (Zeek sensor + API/dashboard) with Compose:

```bash
docker compose -f deploy/docker-compose.yml up --build
```

The sensor container needs `NET_RAW`/`NET_ADMIN` and a real interface (`IFACE=eth0`).

Frontend development with hot reload:

```bash
cd frontend && npm install && npm run dev     # http://localhost:5173
```

### Feed it traffic

Real Zeek sensor (needs Zeek and an interface):

```bash
sudo ./scripts/zeek_live.sh -i eth0
```

Replay without a sensor:

```bash
NDR_SENSOR_MODE=replay PYTHONPATH=$PWD python scripts/replay_zeek_holdout.py --rate 2 --loop
```

Replayed records are tagged `"_replay": true`. The API reports `sensor.mode = "replay"` and the
dashboard shows a **Replay data detected** banner — a replay can never be mistaken for live
capture. With no traffic arriving the dashboard says **"No new network events received."**
instead of inventing activity.

### Tests

```bash
PYTHONPATH=$PWD python -m pytest tests/ -q      # 85 passed
cd frontend && npx tsc --noEmit && npm run build
```

---

## Architecture at a glance

```
Zeek conn.log ──► reader.py ──► zeek_parser.py ──► features.py ──┬──► model.py (HGB classifier)
                                                                 └──► detectors.py (10 rules)
                                        │
                                        ▼
                                   store.py (SQLite: events, predictions, alerts,
                                             ingestion_state, dead_letters, service_state)
                                        │
                                        ▼
                        broadcast.py (WebSocket fan-out) ──► FastAPI ──► React dashboard
```

- **Ingestion** — one daemon thread polls the log directory every 0.5 s, reads only new bytes,
  and persists offsets so a restart resumes exactly where it stopped.
- **Detection** — the model scores `conn` flows; rule detectors run independently and add
  severity, category and evidence. Alerts are de-duplicated per event and rule.
- **Serving** — REST for history and aggregates, WebSocket for live events and per-second
  metrics. Every number shown comes from SQLite.
- **Honesty** — measured inference latency, measured event→database delay, explicit
  `no_new_events` flag, and a replay banner.

---

## Model

| | |
|---|---|
| Artefact | `models/zeek/zeek_model.joblib` (+ metadata JSON) |
| Version | `2026.11.27-37f7a80` |
| Algorithm | HistGradientBoosting, operating threshold 0.95 (5% FPR budget) |
| Training data | CICIDS2017 225,745 · UNSW-NB15 82,332 · NSL-KDD 125,973 |
| Split | train 208,755 / validation 44,733 / test 44,734, stratified by (dataset, label) |
| Test (all) | precision 0.963 · recall 0.983 · F1 0.973 · FPR 0.0356 |
| UNSW-NB15 official test | precision 0.941 · recall 0.937 · F1 0.939 · FPR 0.125 |
| NSL-KDD official test | precision 0.943 · recall 0.492 · F1 0.647 · FPR 0.039 |
| Zero-day probe (trained without NSL-KDD) | recall 0.00 at 0.00 FPR — does not transfer |
| Serving decision | a flow is an attack only when `1 - P(BENIGN) ≥ 0.95`, the tuned threshold stored in the bundle and reported above; the API returns `attack_probability` and `decision_threshold` alongside the label |
| Inference latency | p50 2.23 ms, p95 2.92 ms, 432 flows/s (2,000 flows, measured) |

Retrain:

```bash
PYTHONPATH=$PWD python -m src.realtime.training --output-dir models/zeek
```

Outputs: model + metadata, `reports/zeek_model/evaluation.json`, threshold sweep, sampled
false positives/negatives, and `model_card.md`.

The original batch model (`models/best_model.joblib`, Logistic Regression / Decision Tree /
Random Forest on CICIDS2017) is untouched and is reported separately by `GET /api/model` under
`batch_model`.

---

## Batch pipeline (DVC + MLflow)

The CICIDS2017 pipeline is still orchestrated by DVC and tracked in MLflow:

```bash
python -m dvc repro            # clean -> preprocess -> train -> evaluate -> validate
python -m dvc status
```

Stages (`dvc.yaml`): `ml_pipeline` (the whole batch run) and `validate_preprocessor`
(read-only check that the saved preprocessor and batch model agree). The two stages never
write the same artefact, so `models/preprocessor.joblib` has a single owner.

Artefacts (`data/processed/`, `models/best_model.joblib`, `models/preprocessor.joblib`) are
DVC-tracked and gitignored. The remote is the DagsHub DVC endpoint:

```bash
# one-time, per machine; credentials go to .dvc/config.local (never committed)
python -m dvc remote modify origin --local auth basic
python -m dvc remote modify origin --local user <dagshub-user>
python -m dvc remote modify origin --local password <dagshub-token>

python -m dvc pull      # fetch artefacts on a fresh clone / CI runner
python -m dvc push      # publish artefacts you just reproduced
```

MLflow tracking uses `DAGSHUB_USER_TOKEN` when it is set and otherwise falls back to a local
`sqlite:///mlflow.db` store, so the pipeline runs offline and on CI without credentials.

The `tests/test_feature_contract.py` contract test needs the two model artefacts. It is
skipped when they are absent; set `NDR_REQUIRE_ARTIFACTS=1` to make a missing artefact a hard
failure (CI sets it after a successful `dvc pull`).

---

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | liveness, uptime, DB integrity, ingestion flags |
| GET | `/api/overview` | KPI counters, rolling rates, model and sensor summary |
| GET | `/api/events` | filters: `search`, `proto`, `prediction`, `severity`, `start`, `end`, `malicious_only` |
| GET | `/api/events/export.csv` | same filters, streamed CSV |
| GET | `/api/events/{id}` | full record, prediction, alerts, original Zeek JSON |
| GET | `/api/attacks` | ML attacks + HIGH/CRITICAL rule alerts |
| GET | `/api/analytics` | time series, distributions, top talkers, confidence histogram |
| GET | `/api/model` | live model vs batch model, runtime counters |
| GET | `/api/detections` | rule hit counts and detector catalogue |
| GET | `/api/sensors` | sensor state, ingestion offsets, DB/API/WS status, processing delay |
| POST | `/api/v1/zeek/ingest/records` | authenticated push of Zeek records from a remote sensor (requires `NDR_API_KEY`); the standalone `src.api` app serves the same payload at `/api/ingest/zeek` |
| WS | `/api/ws` | `hello`, `event`, `metrics`, `ping` |

---

## Dashboard (SOC console)

The console signs in with the deployment API key and keeps it server-side: the browser only
receives an HttpOnly session cookie. Every number on every page is a SQL aggregate over
stored records; with no traffic the pages say **"No new network events received."**

| Page | Route | What it shows |
|---|---|---|
| Security overview | `/#/` | events, scored, attacks, benign, unclassified, detection rate, sensors online, dead letters; events-over-time, benign vs malicious, severity, confidence, protocols, top talkers, volume; recent detections |
| Live monitoring | `/#/live` | WebSocket stream (polling fallback) with timestamp, endpoints, ports, proto/state, label, confidence, severity, model; pause/clear; stream health |
| Threat detection | `/#/threats` | attacks only, severity bands with counts, model/label filters, distribution chart, click-through to evidence |
| Detection investigation | `/#/investigate` | search by IP/label/service/sensor, severity/model/status/time filters, pagination, full-record drawer (probabilities + original Zeek JSON), CSV export |
| Network sensors | `/#/sensors` | per-sensor events/scored/unclassified/attacks/duplicates/dead letters, last event, liveness verdict and reason, expected configuration |
| Model monitoring | `/#/models` | CICIDS2017 and Zeek models side by side: estimator, version, schema, classes, counters, last inference, latency policy, explicit "experimental" banner |
| System health | `/#/system` | application status, uptime, database integrity, WebSocket, deployed commit and branch, component list, endpoint map |
| Traffic analytics | `/#/analytics` | 24 h volume, protocols, log types, top sources/destinations, confidence histogram |

---

## Hosted deployment (Render)

`render.yaml` deploys the API, WebSocket and dashboard as one Docker web service
(the Zeek sensor stays on your network and pushes records over HTTPS). The
step-by-step guide — Blueprint import, environment variables, persistent disk,
free-plan caveats, sensor forwarding and verification — is in
[`docs/DEPLOY_RENDER.md`](docs/DEPLOY_RENDER.md).

```bash
# on the sensor host, with the same NDR_API_KEY the service uses
export NDR_URL=https://<service>.onrender.com NDR_API_KEY=...
python scripts/zeek_forward.py --log-dir /opt/zeek/logs/current --follow
```

The forwarder probes the service once at startup and picks the ingest path the
deployment actually serves (`/api/v1/zeek/ingest/records` on the unified app,
`/api/ingest/zeek` on the standalone platform app), then reports per-batch
counts. Run it as a container with `deploy/Dockerfile.forwarder` or under
`docker compose --profile hosted up`.

### The production service (`src.serving`, `/api/v1`)

The service at `https://network-intrusion-detection-advanced.onrender.com` runs
`src.serving.app` and serves the React console plus every API on one URL. Render tracks
the branch `feature/realtime-ndr-platform`; the dashboard bundle is committed, so the
Python-only build command works unchanged. Settings, environment variables, auth and the
troubleshooting table are in [`docs/DEPLOY_SERVING.md`](docs/DEPLOY_SERVING.md).

```bash
curl -X POST "$BASE/api/v1/zeek/ingest/records" \
  -H "X-API-Key: $NDR_API_KEY" -H "Content-Type: application/json" \
  -d '{"records": [<raw Zeek conn.log JSON object>]}'
```

Both apps accept `NDR_API_KEY` **or** `IDS_API_KEY`, so one Render secret
configures both. Data endpoints fail closed: `503 auth_not_configured` when no
key is set, `401 invalid_api_key` on a mismatch, and `/api/v1/health` is public
so a misconfigured deployment is diagnosable instead of opaque.

---

## Repository layout

```
src/api/            FastAPI app, routes, model service
src/realtime/       Zeek parsing, reader, features, model, detectors, store, service, training
src/pipelines/      legacy CICIDS2017 batch pipeline
src/features/       cleaning, preprocessing, transformation, validation
src/models/         batch training and evaluation (LR / DT / RF)
frontend/           React + TypeScript + Vite + Recharts dashboard
models/             zeek/ live model, best_model.joblib batch model
reports/            evaluation reports, threshold sweep, model card
scripts/            run_api.sh, zeek_live.sh, replay_zeek_holdout.py, zeek_forward.py
tests/              85 tests (parser, features, store, reader, detectors, API)
docs/               PROJECT_ARCHITECTURE.md, DEPLOY_RENDER.md, DEPLOY_SERVING.md
render.yaml         Render Blueprint (web service + persistent disk)
```

## Configuration

All runtime settings are environment variables (see `src/realtime/config.py`):
`NDR_ZEEK_LOG_DIR`, `NDR_DB_PATH`, `NDR_MODEL_PATH`, `NDR_SENSOR_ID`, `NDR_SENSOR_MODE`,
`NDR_POLL_INTERVAL`, `NDR_INGEST_ENABLED`, `NDR_CORS_ORIGINS`, `NDR_RETENTION_DAYS`,
`NDR_FRONTEND_DIST`, `NDR_METRICS_WINDOW`, `NDR_WS_METRICS_INTERVAL`, `NDR_MAX_WS_CLIENTS`,
`NDR_WS_QUEUE_SIZE`, `NDR_API_HOST`, `NDR_API_PORT` (or `PORT`, which hosted platforms
inject), `NDR_API_KEY`, `NDR_INGEST_MAX_BATCH`.

`NDR_API_KEY` is the one secret. When set, every data endpoint requires it: machines send
`X-API-Key`, browsers post it once to `POST /api/v1/session` and then carry an HttpOnly
session cookie (no key in the bundle, no key in `localStorage`). The cookie authorises
reads only; ingestion still needs the header. Without a key the data endpoints fail closed
with `503 auth_not_configured`.

## Known limitations

No live sensor validation in this environment; weak cross-dataset transfer; metadata-only
detection (no payload analysis); SQLite single-node storage; authentication fails closed but
is only as strong as the shared key; heuristic detector thresholds that need
per-site tuning; on a Render free instance the SQLite file is ephemeral, so durable event
history needs a paid plan with a disk (see `docs/DEPLOY_RENDER.md`). The full list, with context, is in
[`docs/PROJECT_ARCHITECTURE.md`](docs/PROJECT_ARCHITECTURE.md#12-current-limitations).
