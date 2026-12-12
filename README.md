# Network Intrusion Detection & Advanced MLOps Platform

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Streamlit%20Community%20Cloud-FF4B4B?logo=streamlit&logoColor=white)](#live-demo)
[![CI](https://github.com/PujanCoder/Network-Intrusion-Detection-Advanced-MLOps/actions/workflows/ci.yml/badge.svg)](https://github.com/PujanCoder/Network-Intrusion-Detection-Advanced-MLOps/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-22d3ee)](LICENSE)

A machine-learning platform for network intrusion detection, built on CICIDS2017 and delivered
three ways from one repository:

* a **public Streamlit console** — a SOC-style dashboard that scores single flows and CSV batches
  with the committed model and shows the real evaluation, comparison and drift artefacts;
* the **real-time NDR service** — Zeek ingestion, rule detectors, a FastAPI + WebSocket API and a
  React console, deployed on Render;
* a **packet-level live sensor** — Scapy capture → bidirectional flows → the exact 78 CICIDS
  features → the committed model → SQLite, alerts and a continuously updating Live Monitoring
  page. It can run locally against a real NIC, or in an explicitly labelled demo replay on
  Streamlit Cloud.

All paths load the same trained artefacts and reuse `src/serving/predictor.py`. Nothing in the UI
is simulated: a missing artefact produces an explanation, not a fake prediction.

> **Scope, stated plainly.** This is a machine-learning *demonstration* on a public research
> dataset. It classifies flow features; it does not inspect payloads, and it is not a replacement
> for a production intrusion prevention system. The CICIDS2017 Friday DDoS capture is close to
> separable, so scores above 0.999 describe that capture, not the internet. See
> [Limitations](#limitations).

---

## Table of contents

- [Live demo](#live-demo)
- [Screenshots](#screenshots)
- [Features](#features)
- [Architecture](#architecture)
- [Dataset](#dataset)
- [Models and measured performance](#models-and-measured-performance)
- [MLOps workflow](#mlops-workflow)
- [Quick start](#quick-start)
- [Testing](#testing)
- [Deployment](#deployment)
- [Repository layout](#repository-layout)
- [Real-time NDR service](#real-time-ndr-service)
- [Packet-level live sensor](#packet-level-live-sensor)
- [Configuration](#configuration)
- [Limitations](#limitations)

---

## Live demo

> **Placeholder — not yet published.** Deploying takes about five minutes and needs no paid
> service: see [`DEPLOYMENT.md`](DEPLOYMENT.md). Once Streamlit Community Cloud has built the app,
> replace this paragraph with the public URL:
>
> `https://<your-app-name>.streamlit.app`

What the hosted app needs: this repository, `requirements.txt` (already the slim app set) and the
committed artefacts in `models/`. No MLflow server, DagsHub token, MongoDB instance, AWS
credential or external AI API is contacted at runtime.

---

## Screenshots

| Page | Preview |
|---|---|
| Overview — dataset, class balance, model in service | _add `docs/img/overview.png`_ |
| Model performance — test metrics, confusion matrix | _add `docs/img/performance.png`_ |
| Single flow — scoring with the committed bundle | _add `docs/img/single-flow.png`_ |
| Batch CSV — validation report and CSV export | _add `docs/img/batch.png`_ |
| Data drift — Evidently verdict and per-feature scores | _add `docs/img/drift.png`_ |
| MLOps pipeline — stage-by-stage artefact checks | _add `docs/img/mlops.png`_ |
| Live monitoring — capture status, flows, predictions, alerts | _add `docs/img/live-monitoring.png`_ |

The placeholders are deliberate: publishing screenshots of a UI that has not been deployed would
misrepresent what a visitor will see. Capture them after the first deployment.

---

## Features

**Overview** — dataset totals (8 captures, 2,830,743 rows, 79 columns), the benign/attack split of
the training capture, the selected model, its artefact version hash, plus status pills for the
model, the dataset profile and the drift report.

**Single traffic prediction** — all 78 CICIDS2017 features grouped into six sections, with real
labelled sample flows one click away. Blank fields are scored as `0.0` (the documented serving
substitution) and the page states how many were blank.

**Batch traffic detection** — CSV upload with hard validation: the full 78-feature schema is
required, non-numeric rows are rejected and listed, `±inf` cells are reported, and results are
downloadable as CSV. Uploads are capped at 20 MB / 50,000 rows.

**Model performance** — accuracy, precision, recall, F1 and ROC AUC on the held-out test split,
the confusion matrix, the per-class report and the MLflow provenance of the artefact.

**Model comparison** — Logistic Regression, Decision Tree and Random Forest side by side, read
from `reports/training_results.json`.

**Data drift monitoring** — the Evidently verdict (dataset drift, drifted-column count, share),
per-feature scores, the statistical test used, and the full 7.7 MB HTML report as a download.

**MLOps pipeline** — every stage checked against the artefact it should have produced (DVC lock,
outlier report, preprocessor bundle, drift report, evaluation JSON, model files) with sizes,
timestamps and hashes; a stage is only marked verified when the file is present.

**Live monitoring** (new) — a dedicated page for the packet-level sensor: capture status and
uptime, packets/flows/classification counters, real packet and byte rates, queue and prediction
latency, a continuously refreshed prediction table, benign-vs-malicious and protocol charts,
incident severity, acknowledgement and filters, plus start/stop/restart, interface/filter/timeout
controls and a separate, labelled demo replay. Every number comes from captured or replayed
events; an idle sensor says "No new network events received."

---

## Architecture

```text
                         CICIDS2017 (8 captures, DVC-tracked)
                                      │
                     dvc repro ───────┴────────────────────────────────────┐
                                      │                                    │
        ┌─────────────────────────────┴────────────────┐                   │
        │  src/pipelines/pipeline.py (9 stages)        │                   │
        │  clean → split → IQR clip → Evidently         │                   │
        │  → ColumnTransformer (78→68) → train → eval   │                   │
        └───────────────┬──────────────────────────────┘                   │
                        │                                                  │
        models/best_model.joblib + models/preprocessor.joblib ◄────────────┘
        reports/{training_results,evaluation_results,model_comparison,
                 dataset_profile,data_drift_report}
                        │
        ┌───────────────┴─────────────────┐
        │                                 │
  src/serving/predictor.py ◄──── shared inference contract (78 → 68 → predict_proba)
        │                                 │
  app/streamlit_app.py            src/serving/app.py (FastAPI)
  Streamlit console               React SOC console + /api/v1 + /ws/alerts
  (public demo)                            ▲
                          ┌────────────────┴────────────────┐
                          │ HTTPS push                     │ local files
              scripts/zeek_forward.py ──► Zeek sensor   Zeek logs on this host
                                                          │
                                              src.ingestion.zeek.service
                                              (tail → score → store → WS)
```

The serving app has two supported ingestion modes. In **local Zeek mode** the
app tails `conn.log` (JSON or TSV), scores each record with
`src/serving/zeek_predictor.py`, stores it atomically and broadcasts it over
`/ws/alerts`. In **remote sensor mode** a capture host runs
`scripts/zeek_forward.py` and pushes records with `X-API-Key`. Hosted
deployments keep `NDR_INGEST_ENABLED=false`; local deployments set
`ZEEK_LOG_DIR` and opt in.

The Streamlit console imports `src.serving.predictor` directly — the same module the production
API uses — so there is exactly one implementation of the feature ordering, the `±inf` handling,
the transformer call and the 68-column selection.

The packet-level sensor adds a second, independent path next to Zeek:

```text
NIC / pcap ─► Scapy capture ─► bidirectional flow table ─► 78 CICIDS features
                                                              │
                                          src.serving.predictor (78 → 68)
                                                              │
                     ┌────────────────────────────────────────┴────────┐
                     ▼                                                 ▼
              SQLite event store                                  alert rules
                     │                                                 │
                     └──────────────────┬──────────────────────────────┘
                                        ▼
                         /api/v1/live/* + /ws/live ─► Streamlit Live page
```

Full system documentation, including the Zeek path, the database schema and the API surface:
[`docs/PROJECT_ARCHITECTURE.md`](docs/PROJECT_ARCHITECTURE.md). The packet sensor is documented in
[`docs/REALTIME_ARCHITECTURE.md`](docs/REALTIME_ARCHITECTURE.md).

---

## Dataset

[CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) — 8 labelled capture files, profiled by
`src/data/profile_dataset.py` into `reports/dataset_profile.json`:

| Capture | Rows |
|---|---|
| Monday-WorkingHours | 529,918 |
| Tuesday-WorkingHours | 445,909 |
| Wednesday-workingHours | 692,703 |
| Thursday-WorkingHours-Morning-WebAttacks | 170,366 |
| Thursday-WorkingHours-Afternoon-Infilteration | 288,602 |
| Friday-WorkingHours-Morning | 191,033 |
| Friday-WorkingHours-Afternoon-DDos | 225,745 |
| Friday-WorkingHours-Afternoon-PortScan | 286,467 |
| **Total** | **2,830,743** |

The models in `models/` are trained and evaluated on the **Friday-WorkingHours-Afternoon-DDos**
capture: 225,745 flows, 79 columns, 43.29 % BENIGN and 56.71 % DDoS — a binary problem.

The raw CSVs are DVC-tracked (`data/raw/MachineLearningCSV.dvc`) and fetched from the DagsHub
remote. Only the derived artefacts the app needs are committed.

---

## Models and measured performance

### Selected model — Random Forest

| | |
|---|---|
| Artefact | `models/best_model.joblib` (committed) |
| Preprocessing | `models/preprocessor.joblib` — `ColumnTransformer`: PowerTransformer (39) + StandardScaler (21) + passthrough (18) |
| Input → model features | 78 → 68 (`model.feature_names_in_` matches the recorded subset) |
| Classes | `BENIGN`, `DDoS` |
| Artefact version | SHA-256 prefix of both files (`sha256:dcde0a8b1ddd` at the time of writing) |

Held-out test split (`reports/model_evaluation/evaluation_results.json`):

| Metric | Value |
|---|---|
| Accuracy | 0.999866 |
| Precision (DDoS) | 0.999961 |
| Recall (DDoS) | 0.999805 |
| F1 (DDoS) | 0.999883 |
| ROC AUC | 0.999980 |
| Confusion matrix | `[[19018, 1], [5, 25599]]` — 1 false positive, 5 false negatives out of 44,623 |

### Candidates (validation split, `reports/training_results.json`)

| Algorithm | Accuracy | Precision (DDoS) | Recall (DDoS) | F1 (DDoS) |
|---|---|---|---|---|
| Random Forest | 0.999972 | 1.000000 | 0.999951 | 0.999976 |
| Decision Tree | 0.999860 | 0.999951 | 0.999805 | 0.999878 |
| Logistic Regression | 0.999356 | 0.999756 | 0.999121 | 0.999438 |

Selection used validation F1; the test metrics above are reported after selection.

### Real-time Zeek model (separate artefact)

`models/zeek/zeek_model.joblib` is a 23-feature HistGradientBoosting model used by the live NDR
service, trained on CICIDS2017 + UNSW-NB15 + NSL-KDD. It is **experimental**: F1 0.973
in-distribution, 0.939 on the official UNSW-NB15 test set, 0.647 on NSL-KDD, and 0.00 recall on an
unseen-dataset zero-day probe. It is reported separately in the UI and never mixed with the
CICIDS batch metrics. Details: [`reports/zeek_model/model_card.md`](reports/zeek_model/model_card.md).

---

## MLOps workflow

```text
params.yaml ─┐
             ├─► dvc repro ─► stages ─► artefacts ─► metrics (JSON/CSV) ─► DVC metrics
dvc.yaml   ──┘                              │
                                            ├─► MLflow (local sqlite:///mlflow.db, or DagsHub)
                                            └─► git commit (models, reports)

GitHub Actions: pytest (355 tests) · compile · ruff · docker build · Streamlit app job
```

* **DVC** (`dvc.yaml`, `dvc.lock`) owns the batch pipeline: `ml_pipeline` and
  `validate_preprocessor`. Data and code hashes are recorded, so `dvc repro` is reproducible.
* **MLflow** tracks runs and registers candidate models; it falls back to a local SQLite store, so
  training works offline and on CI without credentials.
* **DagsHub** is the DVC remote (`dvc pull` / `dvc push` only — never needed to run the app).
* **GitHub Actions** runs the full suite, the app suite, and boots the Streamlit app the way
  Streamlit Cloud does.

---

## Quick start

```bash
git clone https://github.com/PujanCoder/Network-Intrusion-Detection-Advanced-MLOps.git
cd Network-Intrusion-Detection-Advanced-MLOps

python -m pip install -r requirements.txt      # app runtime only
streamlit run app/streamlit_app.py             # http://localhost:8501
```

That is the whole setup for the demo console: the model artefacts are committed, so no DVC pull,
MLflow server, database or API key is required.

For the pipeline, the API and the full test suite:

```bash
python -m pip install -r requirements-pipeline.txt   # adds MLflow, DVC, Evidently, FastAPI…
PYTHONPATH=$PWD python -m pytest tests/ -q
```

Re-train (needs the dataset from the DagsHub remote):

```bash
python -m dvc pull
python -m dvc repro
```

Run the real-time service instead of the console:

```bash
NDR_API_KEY=dev-key PYTHONPATH=$PWD python -m uvicorn src.serving.app:app --host 0.0.0.0 --port 8000
# open http://localhost:8000 and sign in with dev-key
```

---

## Testing

| Suite | Command | Result |
|---|---|---|
| Everything | `python -m pytest tests/ -q` | **355 passed, 1 skipped** (the skip needs the `dvc` binary) |
| Streamlit console | `python -m pytest tests/test_streamlit_app.py -q` | **43 passed** |
| Compile | `python -m compileall -q src app tests scripts train.py sensor.py` | clean |
| Lint (errors only) | `python -m ruff check --select E9,F63,F7,F82 src tests app scripts` | clean |

`tests/test_streamlit_app.py` covers artefact availability, the 78 → 68 contract, single and batch
predictions against real labelled rows, every validation failure mode (missing columns,
non-numeric rows, empty file, oversized upload, too many rows), metrics and drift parsing, a real
`streamlit.testing` run of every page, and a click-through of "load sample → classify".

---

## Deployment

* **Streamlit Community Cloud** (public demo): [`DEPLOYMENT.md`](DEPLOYMENT.md) — free, no
  secrets, no paid database.
* **Render** (real-time NDR service): [`docs/DEPLOY_RENDER.md`](docs/DEPLOY_RENDER.md) and
  [`docs/DEPLOY_SERVING.md`](docs/DEPLOY_SERVING.md).
* **Docker**: `deploy/Dockerfile.serving` builds the FastAPI + dashboard image;
  `deploy/docker-compose.yml` adds the Zeek sensor container.

The audit that preceded this work — blockers found, dependency conflicts, security review — is in
[`DEPLOYMENT_AUDIT.md`](DEPLOYMENT_AUDIT.md).

---

## Repository layout

```text
app/                    Streamlit console
  streamlit_app.py      entry point (st.navigation, 8 pages)
  services/             model_loader, prediction_service, data_service,
                        metrics_service, drift_service, config
  views/                overview, performance, comparison, drift,
                        single, batch, mlops, live
  components/           dark SOC theme + Plotly chart helpers
  data/sample_flows.csv 20 real labelled rows for the single-flow demo
  data/demo_flows.csv   600 real labelled CICIDS rows for live demo replay
src/serving/            FastAPI app + shared Predictor (78 → 68 inference contract)
src/live/               packet capture, flows, CICIDS features, SQLite, alerts, engine, API, demo
src/realtime/           Zeek parsing, incremental reader, features, model, detectors, store
src/ingestion/zeek/     sensor-side ingestion
src/pipelines/          CICIDS2017 batch pipeline (DVC stage `ml_pipeline`)
src/features/           cleaning, preprocessing, transformation, validation
src/models/             batch training, evaluation, MLflow tracking
frontend/               React + TypeScript SOC console
models/                 best_model.joblib, preprocessor.joblib, zeek/ (committed)
reports/                evaluation, comparison, dataset profile, drift report, model card
scripts/                fetch_models.py, live_sensor.py, live_benchmark.py, zeek_forward.py,
                        zeek_live.sh, replay_zeek_holdout.py
tests/                  355 tests (pipeline contract, API, realtime, live sensor, Streamlit)
docs/                   architecture, deployment and ingestion runbooks
.streamlit/config.toml  dark theme + upload limits
requirements.txt        app runtime (Streamlit Cloud)
requirements-pipeline.txt  full MLOps/API/test stack (superset)
```

---

## Real-time NDR service (preserved)

The Zeek-driven platform that predates the Streamlit console still works and is still tested:

| Capability | State |
|---|---|
| Zeek `conn.log` ingestion (TSV and JSON), incremental with rotation handling | Implemented, tested |
| Local tailer in the serving app (`ZEEK_LOG_DIR`/`ZEEK_CONN_LOG_PATH`) | Implemented, tested, run against real Zeek 9.0.2 `conn.log` |
| SQLite persistence with duplicate protection and dead letters | Implemented, tested |
| 23-feature extractor shared by training and inference | Implemented, tested |
| 10 rule-based behavioural detectors | Implemented, tested |
| FastAPI REST + WebSocket API, `X-API-Key` auth, sensor heartbeat | Implemented, tested, run end-to-end |
| React SOC console (8 pages, cookie-authenticated live updates) | Built, run in a browser |
| Authenticated remote ingestion (`POST /api/v1/zeek/ingest/records`) | Implemented, tested, run end-to-end |
| Live Zeek capture on a real interface | Verified with Zeek 9.0.2 on this container's `eth0`; install Zeek on your sensor host for your own traffic |

Key endpoints: `/api/v1/health`, `/api/v1/zeek/ingest/records`, `/api/v1/zeek/sensors/heartbeat`,
`/api/v1/zeek/ingest/status`, `/ws/alerts`. The legacy `POST /api/ingest/zeek` answers **410
`endpoint_moved`** with the replacement calls.

Sensor runbook (heartbeats, byte offsets, rotation, `--self-test`):
[`docs/INGESTION.md`](docs/INGESTION.md). The previous, NDR-first README is archived at
[`docs/README_NDR_PLATFORM.md`](docs/README_NDR_PLATFORM.md).

### Local Zeek mode — no forwarding process

Run the platform and Zeek on the same host. `ZEEK_LOG_DIR` is an explicit local
opt-in; hosted deployments must keep `NDR_INGEST_ENABLED=false`.

Linux/macOS:

```bash
export NDR_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export ZEEK_LOG_DIR=/opt/zeek/logs/current
export NDR_INGEST_ENABLED=true
PYTHONPATH=$PWD python -m uvicorn src.serving.app:app --host 127.0.0.1 --port 8000
```

Windows PowerShell:

```powershell
$env:NDR_API_KEY = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 48 | % {[char]$_})
$env:ZEEK_LOG_DIR = "C:\Program Files\Zeek\logs\current"
$env:NDR_INGEST_ENABLED = "true"
$env:PYTHONPATH = (Get-Location).Path
python -m uvicorn src.serving.app:app --host 127.0.0.1 --port 8000
```

Then open `http://127.0.0.1:8000`, sign in with `NDR_API_KEY`, and use
`/#/live` and `/#/sensors`. The API exposes the same state:

```bash
curl -s -H "X-API-Key: $NDR_API_KEY" http://127.0.0.1:8000/api/v1/zeek/status | jq
curl -s -H "X-API-Key: $NDR_API_KEY" http://127.0.0.1:8000/api/v1/sensors | jq
```

`src.ingestion.zeek.service` reads JSON and TSV, persists a byte offset per
inode, survives partial writes and handles rotation plus gzip archives. Each
new `conn` record is normalised, scored by `src/serving/zeek_predictor.py`, and
stored with its detection in one SQLite transaction before the WebSocket
broadcast.

---

## Packet-level live sensor

> **What it really does.** Capture → bidirectional flows → the 78 features the committed model
> expects → the existing `Predictor` → SQLite → alerts → the Live Monitoring page. It does not
> fabricate traffic, does not generate random predictions and does not claim an attack is proven.
> The model supports **BENIGN** and **DDoS** only.

### 1. Local capture (Linux or Windows)

```bash
# Linux: install libpcap and grant capture capability to the venv interpreter
sudo apt-get install -y libpcap0.8
sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"
python scripts/live_sensor.py --list-interfaces
NDR_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')" \
  python scripts/live_sensor.py --interface eth0 --filter "tcp or udp" --port 8010
```

```powershell
# Windows: install Npcap (WinPcap-compatible mode), then use the exact Scapy interface name
winget install --id Npcap.Npcap -e
python scripts/live_sensor.py --list-interfaces
$env:NDR_API_KEY = "replace-with-a-long-random-value"
python scripts/live_sensor.py --interface "\Device\NPF_{...}" --filter "tcp or udp" --port 8010
```

On Windows, run the sensor as Administrator only if Npcap is installed with the admin-only
restriction. The sensor binds to `127.0.0.1` by default; see
[`docs/REALTIME_DEPLOYMENT.md`](docs/REALTIME_DEPLOYMENT.md) for TLS/tunnel options.

### 2. Dashboard

```bash
python -m streamlit run app/streamlit_app.py
# Live page → Local sensor (in-process) or Remote sensor (http://127.0.0.1:8010 + NDR_SENSOR_KEY)
```

```bash
# Remote mode, separate sensor process
export NDR_SENSOR_URL="http://127.0.0.1:8010"
export NDR_SENSOR_KEY="replace-with-a-long-random-value"
python -m streamlit run app/streamlit_app.py
```

The page refreshes every two seconds with `st.fragment`; no manual refresh is needed. It never
auto-starts capture.

### 3. Demonstration mode (public Streamlit Cloud)

```bash
python -m streamlit run app/streamlit_app.py
# Live page → Start demo
```

Demo mode replays 600 real, labelled CICIDS2017 rows (300 BENIGN / 300 DDoS) at a configurable rate,
with pause/resume/restart/stop. Every row is stored with `source=demo`; the page shows a red
DEMONSTRATION MODE banner and filters live and demo history separately. It needs no Npcap,
libpcap, admin rights or cloud API. Offline pcap files use `source=pcap` and a third, clearly
labelled view.

### 4. Verify and test

```bash
python scripts/live_sensor.py --demo --self-test 10     # full pipeline without a NIC
python scripts/live_sensor.py --probe --interface eth0  # driver/permission check
python -m pytest tests/test_live_*.py -q                # 80 live tests
python scripts/live_benchmark.py --rows 100 --batch-size 32  # measure this host
```

A real loopback capture in the development container produced 288 packets, 12 bidirectional TCP
flows and 12 BENIGN predictions with 0 parse errors; the full measurement table and its caveats are
in [`docs/REALTIME_DEPLOYMENT.md`](docs/REALTIME_DEPLOYMENT.md#measured-behaviour-not-a-production-promise).
Feature-level fidelity (exact, derived, heuristic, approximate) is listed for all 78 features in
[`docs/REALTIME_FEATURE_COMPATIBILITY.md`](docs/REALTIME_FEATURE_COMPATIBILITY.md).

Installation: [`docs/REALTIME_INSTALLATION.md`](docs/REALTIME_INSTALLATION.md). Troubleshooting:
[`docs/REALTIME_TROUBLESHOOTING.md`](docs/REALTIME_TROUBLESHOOTING.md).

---

## Configuration

The Streamlit app needs **no configuration**. `IDS_MODEL_PATH` / `IDS_PREPROCESSOR_PATH` can point
at alternative artefacts; upload limits live in `.streamlit/config.toml` (`maxUploadSize = 25`) and
`app/services/config.py`.

The NDR service takes environment variables only (see `src/realtime/config.py` and
`src/serving/config.py`): `NDR_ZEEK_LOG_DIR`, `NDR_DB_PATH`, `NDR_MODEL_PATH`, `NDR_SENSOR_ID`,
`NDR_SENSOR_MODE`, `NDR_POLL_INTERVAL`, `NDR_INGEST_ENABLED`, `NDR_CORS_ORIGINS`,
`NDR_RETENTION_DAYS`, `NDR_FRONTEND_DIST`, `NDR_METRICS_WINDOW`, `NDR_WS_METRICS_INTERVAL`,
`NDR_MAX_WS_CLIENTS`, `NDR_API_HOST`, `NDR_API_PORT` (or `PORT`), `NDR_API_KEY`,
`NDR_INGEST_MAX_BATCH`. `IDS_*` names are accepted as aliases. Local Zeek mode
additionally accepts `ZEEK_LOG_DIR`, `ZEEK_CONN_LOG_PATH`, `ZEEK_LOG_TYPES`,
`ZEEK_SENSOR_ID` and `ZEEK_POLL_INTERVAL`; `ZEEK_LOG_DIR` plus
`NDR_INGEST_ENABLED=true` is the explicit local opt-in.

`NDR_API_KEY` is the only secret. Without it the data endpoints fail closed (`503
auth_not_configured`); with it, machines send `X-API-Key` and browsers exchange it once for an
HttpOnly session cookie. No secret belongs in this repository.

The packet sensor adds `NDR_LIVE_*` tuning variables (`DB_PATH`, `INTERFACE`, `FILTER`,
`IDLE_TIMEOUT`, `FLOW_TIMEOUT`, `MAX_FLOWS`, `QUEUE_SIZE`, `BATCH_SIZE`, `RETENTION_DAYS`,
`SWEEP_INTERVAL`, `METRICS_INTERVAL`, `DEMO_CSV`, `DEMO_RATE`, `DEMO_LOOP`, `SENSOR_ID`,
`PROMISC`) and, for a hosted dashboard, `NDR_SENSOR_URL`, `NDR_SENSOR_KEY`,
`NDR_SENSOR_ALLOW_INSECURE`. Defaults are in
`src/live/config.py`; the UI exposes interface, filter, timeouts, rate and clear-events controls.

---

## Limitations

* **The demo classifies one dataset.** Binary BENIGN/DDoS on a near-separable capture; the 0.999
  scores do not transfer to unseen traffic (the Zeek model scores 0.00 recall on an unseen-dataset
  probe).
* **Flow metadata only.** No payload inspection, no TLS inspection, no host telemetry.
* **Local Zeek mode needs Zeek.** It tails Zeek's JSON/TSV logs; it does not capture packets itself.
  On Windows run Zeek in WSL2, a Linux VM, or a dedicated Linux host. The packet-level sensor is the
  no-Zeek alternative and needs Npcap on Windows.
* **Artefact/runtime version skew.** The committed artefacts were pickled with scikit-learn 1.8.0
  and load under the pinned 1.9.1, which emits an `InconsistentVersionWarning`. Predictions are
  verified against labelled rows in the test suite; `dvc repro` regenerates the artefacts with the
  pinned version.
* **Blank features are zero.** For a partial single-flow payload, unset features enter the
  transformer as `0.0` — documented serving behaviour, not a measurement.
* **No auth on the public demo.** The Streamlit app is read-only and stateless, but anyone with the
  URL can use it.
* **The real-time platform** has weak cross-dataset transfer, SQLite single-node storage and needs
  a paid Render disk for durable event history; see
  [`docs/PROJECT_ARCHITECTURE.md`](docs/PROJECT_ARCHITECTURE.md#12-current-limitations).
* **Live capture needs privileges and visibility.** Linux needs CAP_NET_RAW/CAP_NET_ADMIN (or
  root); Windows needs Npcap. A switched LAN only exposes traffic to/from the host unless a
  mirror/SPAN port or tap is used. Streamlit Community Cloud cannot capture at all.
* **Live features are close to, not identical to, CICFlowMeter.** `Destination Port` can be
  heuristic mid-stream; bulk, subflow and `min_seg_size_forward` are approximate; zero-duration
  rates use `0.0` instead of `inf`. IP fragments are counted but not reassembled, TCP payload is
  never reconstructed, and IPv6 extension headers are not followed for transport ports. The
  compatibility document lists all 78 statuses. Live capture also produces no ground-truth label,
  so the demo's `actual_label` is shown for demo rows only.
* **No fake production metrics.** Throughput and latency are whatever the status counters report on
  the host that ran them; the container measurement is not a capacity guarantee.

---

## License

MIT — see [LICENSE](LICENSE). CICIDS2017 is distributed by the Canadian Institute for
Cybersecurity under its own terms; the raw data is not redistributed here.
