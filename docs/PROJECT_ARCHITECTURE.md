# Project Architecture — Advanced Real-Time Network Detection and Response (NDR) Platform

This document describes what the repository contains today, how the parts fit together,
and what has actually been verified. It supersedes the original CICIDS2017-only
description while keeping that pipeline documented, because it is still present and
still runs.

Status of the statements in this document:

- **Implemented and executed** — exercised in this workspace, with the observed output quoted.
- **Implemented, not executed here** — code and tests exist, but the environment (for example a
  live Zeek sensor) was not available, so it is not claimed as verified.

Nothing in this repository fabricates network events or predictions.

---

## 1. Project history in one paragraph

The project started as a batch machine-learning pipeline over the CICIDS2017 CSV dataset:
clean, split, transform, train Logistic Regression / Decision Tree / Random Forest, pick the
best model, and track the run in MLflow/DagsHub with DVC for data versioning. A second stage
added a real-time path: Zeek writes JSON logs, a Python reader tails them, events are normalised
and persisted in SQLite, a Zeek-compatible model scores each flow, and FastAPI plus a web
dashboard present the result. This repository is the third stage: the real-time path was rebuilt
into an NDR platform (multi-dataset model, rule-based detectors, six dashboard pages, full test
suite, honest sensor telemetry) while the original batch pipeline was left intact.

---

## 2. Original CICIDS2017 architecture (still present)

```
data/raw/MachineLearningCSV/*.csv
        │
        ▼
src/pipelines/pipeline.py                    9 sequential stages
  1 DATA INGESTION          src/features/data_cleaning.load_dataset
  2 DATA CLEANING           src/features/data_cleaning.clean_dataset
  3 DATA SPLITTING          src/features/data_preprocessing.split_data
  4 OUTLIER HANDLING        src/features/feature_transformation
  5 DRIFT VALIDATION        src/features/transformation_validation (Evidently)
  6 FEATURE TRANSFORMATION  scaling / encoding -> data/processed/transformed
  7 TRANSFORMATION CHECK    schema + distribution assertions
  8 MODEL TRAINING          src/models/train_model.py  (LR / DT / RF)
  9 MODEL EVALUATION        src/models/evaluate_model.py
        │
        ├── models/best_model.joblib            best batch classifier
        ├── reports/training_results.json       metrics for all candidates
        ├── reports/model_evaluation/*          comparison table + results
        ├── reports/data_drift_report.html      Evidently drift report
        └── MLflow / DagsHub run (params.yaml -> experiment_name)
```

Versioning and automation around the batch pipeline:

| Component | File | Role |
|---|---|---|
| DVC pipeline | `dvc.yaml`, `dvc.lock` | `ml_pipeline` stage: data → processed artefacts → `models/best_model.joblib` |
| DVC model stage | `dvc.yaml` | `model_training` stage: `src/models/train_model.py` from `params.yaml` |
| Parameters | `params.yaml` | dataset paths, test size, per-algorithm hyper-parameters, MLflow names |
| Experiment tracking | `src/models/train_model.py` | MLflow runs, optional DagsHub remote |
| CI | `.github/workflows/ci.yml` | dependency install, compile check, pytest |
| CD | `.github/workflows/cd.yml` | `dvc pull` of the raw dataset, then full pipeline |
| MongoDB ingestion (legacy) | `src/database/mongodb.py`, `src/ingestion/ingest_to_mongodb.py` | earlier CSV → MongoDB loader, superseded by SQLite for the real-time path but kept |

The batch model is **not** used by the live dashboard. It is exposed read-only through
`GET /api/model` under `batch_model` so the two model families stay clearly separated.

---

## 3. Real-time NDR architecture (current)

```
   ┌───────────────────────────────┐
   │ Network traffic (live or PCAP)│
   └───────────────┬───────────────┘
                   ▼
   ┌───────────────────────────────┐
   │ Zeek sensor                   │  scripts/zeek_live.sh
   │ conn.log (TSV or JSON)        │  Zeek 6+ / 7.x, tab-separated or @fields JSON
   └───────────────┬───────────────┘
                   ▼  append-only log file
   ┌───────────────────────────────┐
   │ src/realtime/reader.py        │  byte-offset tail, inode watch,
   │ incremental log reader        │  partial-line buffering, rotation + truncation
   └───────────────┬───────────────┘
                   ▼
   ┌───────────────────────────────┐
   │ src/realtime/zeek_parser.py   │  TSV header parsing, JSON records,
   │ normalisation                 │  Zeek type coercion, stable event UID
   └───────────────┬───────────────┘
                   ▼
   ┌───────────────────────────────┐
   │ src/realtime/features.py      │  23 flow features shared by
   │ feature extraction            │  training and inference
   └──────┬────────────────┬───────┘
          ▼                ▼
 ┌─────────────────┐  ┌──────────────────────────┐
 │ model.py        │  │ detectors.py             │
 │ HistGradient-   │  │ 10 behavioural rules     │
 │ Boosting        │  │ (scan, flood, brute      │
 │ classifier      │  │  force, beacon, exfil…)  │
 └────────┬────────┘  └───────────┬──────────────┘
          └───────────┬───────────┘
                      ▼
   ┌───────────────────────────────┐
   │ src/realtime/store.py         │  SQLite (WAL): events, predictions,
   │ persistence                   │  alerts, ingestion_state, dead_letters
   └───────────────┬───────────────┘
                   ▼
   ┌───────────────────────────────┐
   │ src/realtime/broadcast.py     │  asyncio fan-out, bounded queues,
   │ WebSocket hub                 │  thread-safe publish from the reader thread
   └───────────────┬───────────────┘
                   ▼
   ┌───────────────────────────────┐
   │ FastAPI (src/serving/app.py)  │  /api/v1/* + /ws/alerts + frontend/dist
   │ one process, one URL          │  session-cookie auth for browsers
   └───────────────┬───────────────┘
                   ▼
   ┌───────────────────────────────┐
   │ React SOC console (frontend/) │  Overview, Live, Threats, Investigation,
   │ 7 sections + analytics        │  Sensors, Models, System, Analytics
   └───────────────────────────────┘
```

### 3.2 Hosted topology

The deployed service is a **single** FastAPI process (`src.serving.app`) on Render.
It serves the committed React bundle at `/`, the dashboard API under `/api/v1`,
the authenticated alert stream at `/ws/alerts`, the CICIDS endpoint
(`/api/v1/ingest/cic`) and Zeek ingestion (`/api/v1/zeek/*`). `src.api.app` still
exists as the local/dev variant built on `src.realtime`; it is not deployed and the
dashboard no longer calls it. Details: `docs/DEPLOY_SERVING.md`.

### 3.3 Remote sensor path (how a hosted deployment receives events)

A hosted deployment cannot see your network, so the sensor runs where Zeek runs and
pushes records over HTTPS. Both halves are tested (`tests/test_ingest_pipeline.py`).

```
 Zeek (sensor host, LogAscii::use_json = T)
   conn.log ── append-only ──► scripts/zeek_forward.py
                                 │  byte offset + inode per file (rotation/truncation aware)
                                 │  heartbeat every 30 s
                                 ▼
        POST /api/v1/zeek/sensors/heartbeat     ─► sensor_registry (last_heartbeat_at)
        POST /api/v1/zeek/ingest/records        ─► normalise_record → zeek_events
                                                       │  (dedupe on event_id/uid)
                                                       ▼
                                             predict_zeek_event → zeek_detections
                                                       │
                                                       ▼
                                        broadcast_detection → /ws/alerts → dashboard
```

Two independent clocks decide sensor health, and the API never guesses:

| State | Meaning | Evidence |
|---|---|---|
| `online` | events are landing | `last_ingested_at` within `NDR_SENSOR_STALE_AFTER_S` (default 300 s) |
| `degraded` | agent alive, no traffic | heartbeat within the threshold, no recent event |
| `offline` | agent silent | neither timestamp recent |
| `registered: false` | never contacted us | no heartbeat row and no event row |

Ingestion properties that make this safe to operate:

* **Auth before validation** — `require_key_dependency` runs as a router dependency, so
  a bad key returns `401 invalid_api_key` regardless of the payload shape, and every
  rejection is logged (`auth rejected: ...`) and surfaced on the Network sensors page.
* **Per-record isolation** — one malformed record is rejected (and written to
  `zeek_dead_letters` with its reason) instead of failing the batch.
* **Idempotence** — re-sending a batch inserts nothing new (`duplicate` count), so an
  agent restart cannot double-count.
* **Dry run** — `dry_run: true` normalises and scores without storing, which is what
  `zeek_forward.py --self-test` uses to prove a deployment before any traffic exists.
* **Threshold gate at inference** — `predict_zeek_event` applies the bundle's tuned
  operating threshold (`malicious_score = 1 - P(BENIGN) >= threshold`, the same rule as
  `src.realtime.training.apply_threshold`). Below it the record is BENIGN with the raw
  argmax preserved in `raw_label`; without this gate every low-confidence argmax was
  reported as an attack.

### 3.1 Threading model

`IngestionService` owns a daemon thread that polls the log directory every
`NDR_POLL_INTERVAL` seconds (default 0.5 s). For each new line it:

1. parses and normalises the record,
2. computes the feature vector,
3. asks the detector engine for rule hits,
4. asks the model for a prediction (skipped when the log type is not `conn`),
5. writes event → prediction → alerts inside one SQLite transaction,
6. publishes `{"type": "event", ...}` through the WebSocket hub.

The hub is bound to the uvicorn event loop, so `publish_threadsafe` schedules the broadcast
on that loop. A slow or disconnected client is dropped after `NDR_WS_QUEUE_SIZE` backlog
messages rather than blocking ingestion.

A separate asyncio task (`_metrics_ticker`) pushes `{"type": "metrics", ...}` once per
second, derived from SQLite aggregates — the dashboard never invents numbers.

---

## 4. Directory structure

```
Network-Intrusion-Detection-Advanced-MLOps/
├── app/                           Streamlit console (public demo)
│   ├── streamlit_app.py           entry point: st.navigation, 8 pages, sidebar status
│   ├── services/
│   │   ├── config.py              paths (repo root, artefacts, upload guards)
│   │   ├── model_loader.py        cached Predictor + serving-validation report
│   │   ├── prediction_service.py  single/batch scoring, upload validation, CSV export
│   │   ├── data_service.py        dataset profile + real labelled sample rows
│   │   ├── metrics_service.py     training/evaluation/comparison JSON readers
│   │   └── drift_service.py       parses the embedded payload of the Evidently report
│   ├── views/                     overview, performance, comparison, drift, single,
│   │                              batch, mlops
│   ├── components/                ui.py (theme, hero, KPI, pills), charts.py
│   ├── data/sample_flows.csv      20 labelled CICIDS2017 rows shipped with the app
│   └── assets/logo.svg
├── src/
│   ├── api/
│   │   ├── app.py                 FastAPI factory, lifespan, WS hub, metrics ticker
│   │   ├── routes.py              REST endpoints, CSV export, /api/ws
│   │   └── predictor.py           ModelService: loads the Zeek model, wraps prediction
│   ├── realtime/
│   │   ├── config.py              Settings dataclass, NDR_* environment variables
│   │   ├── zeek_parser.py         TSV/JSON parsing + NormalizedEvent
│   │   ├── reader.py              incremental tail of Zeek logs
│   │   ├── features.py            23-feature extractor (shared train/inference)
│   │   ├── model.py               FlowClassifier: scoring + explanations
│   │   ├── detectors.py           DetectorEngine with 10 behavioural rules
│   │   ├── store.py               SQLite schema, queries, aggregates
│   │   ├── service.py             ingestion loop, counters, sensor status
│   │   ├── broadcast.py           ConnectionManager (WebSocket fan-out)
│   │   ├── datasets.py            CICIDS2017 / UNSW-NB15 / NSL-KDD loaders
│   │   └── training.py            training, threshold tuning, evaluation, model card
│   ├── serving/                   production FastAPI app + shared Predictor (78 → 68)
│   ├── live/                      packet capture → flows → 78 features → Predictor → SQLite/API
│   ├── pipelines/pipeline.py      legacy CICIDS2017 batch pipeline (9 stages)
│   ├── features/                  cleaning, preprocessing, transformation, validation
│   ├── models/                    train_model.py, evaluate_model.py (LR/DT/RF)
│   ├── data/profile_dataset.py    dataset profiling
│   ├── database/, ingestion/      legacy MongoDB path
│   └── __init__.py
├── frontend/                      React + TypeScript + Vite + Recharts dashboard
│   ├── src/pages/                 Overview, Stream, Analytics, Attacks, Model,
│   │                              Explorer, Sensors
│   ├── src/components/            Layout, EventTable, EventDrawer, Charts, ui
│   ├── src/hooks/useLiveStream.ts REST bootstrap + WebSocket subscription
│   └── dist/                      production build served by FastAPI
├── models/
│   ├── best_model.joblib          batch CICIDS2017 model (legacy pipeline output)
│   ├── preprocessor.joblib        ColumnTransformer bundle (committed)
│   └── zeek/                      zeek_model.joblib + metadata JSON (live model)
├── data/
│   ├── raw/                       CICIDS2017 CSV
│   ├── external/                  unsw-nb15/, nsl-kdd/
│   ├── processed/, interim/       batch pipeline artefacts
│   ├── zeek_logs/                 Zeek conn.log (sensor output)
│   ├── realtime/ndr.db            SQLite database
│   └── live/live.db               live sensor SQLite (git-ignored)
├── reports/
│   ├── zeek_model/                evaluation.json, threshold_analysis.csv,
│   │                              false_positives.csv, false_negatives.csv,
│   │                              model_card.md
│   ├── training_results.json      batch metrics
│   └── model_evaluation/          batch comparison
├── scripts/
│   ├── run_api.sh                 uvicorn + built dashboard
│   ├── zeek_live.sh               Zeek on an interface → data/zeek_logs/conn.log
│   └── replay_zeek_holdout.py     replay held-out flows into conn.log
├── tests/                         347 tests (pipeline, API, WebSocket, live sensor, Streamlit app)
├── DEPLOYMENT.md                  public demo deployment guide (Streamlit Cloud)
├── DEPLOYMENT_AUDIT.md            audit of artefacts, dependencies, security
├── docs/PROJECT_ARCHITECTURE.md   this file
├── dvc.yaml / dvc.lock            batch pipeline stages
├── params.yaml                    batch hyper-parameters
├── requirements.txt               app runtime (Streamlit Cloud installs this)
├── requirements-pipeline.txt      full MLOps/API/test stack (superset)
├── runtime.txt                    Python 3.13 pin for Streamlit Cloud
├── .streamlit/config.toml         dark theme, upload limit, XSRF
└── .github/workflows/             ci.yml, cd.yml
```

---

## 5. Module reference

### 5.1 `src/realtime/config.py`

Frozen dataclass `Settings` plus `get_settings()` (cached). Every field has an environment
variable, so containers and CI need no code changes.

| Variable | Default | Meaning |
|---|---|---|
| `NDR_ZEEK_LOG_DIR` | `data/zeek_logs` | directory watched for `conn.log`, `dns.log`, … |
| `NDR_DB_PATH` | `data/realtime/ndr.db` | SQLite file |
| `NDR_MODEL_PATH` | `models/zeek/zeek_model.joblib` | live classifier |
| `NDR_SENSOR_ID` | `zeek-sensor-01` | sensor identity stored on each event |
| `NDR_SENSOR_MODE` | `live` | `live` / `replay` / `pcap` label |
| `NDR_POLL_INTERVAL` | `0.5` | log poll interval, seconds |
| `NDR_INGEST_ENABLED` | `true` | start the reader thread |
| `NDR_CORS_ORIGINS` | `http://localhost:5173,…` | dev-server origins |
| `NDR_RETENTION_DAYS` | `7` | pruning horizon for old rows |
| `NDR_FRONTEND_DIST` | `frontend/dist` | static dashboard root |
| `NDR_METRICS_WINDOW` | `300` | rolling window for rates |
| `NDR_WS_METRICS_INTERVAL` | `1.0` | metrics push interval |
| `NDR_MAX_WS_CLIENTS`, `NDR_WS_QUEUE_SIZE` | `200`, `500` | hub limits |
| `NDR_API_HOST`, `NDR_API_PORT` | `0.0.0.0`, `8000` | bind address |

### 5.2 `src/realtime/zeek_parser.py`

Accepts both Zeek output flavours:

- **TSV** with a `#separator \x09` / `#fields …` header block (Zeek default), and
- **JSON** one-object-per-line (`ZeekJsonLog` / `json-streaming` writer).

`NormalizedEvent` carries the flow tuple (addresses, ports, proto, service, conn_state),
volumetrics (duration, bytes, packets), the raw record, and a stable `event_uid` of the form
`<sensor>:<log_type>:<zeek_uid>` (falling back to a content hash when Zeek supplies no `uid`).
Because the UID is derived from Zeek's own flow identifier and not from the file offset,
re-reading the same line after a restart cannot create a duplicate.

### 5.3 `src/realtime/reader.py`

Tails each file in the log directory using persisted byte offsets (`ingestion_state` table):

- new data → read from the stored offset;
- incomplete trailing line → kept in memory, offset advanced only in memory so a restart
  re-reads the tail instead of dropping or duplicating it;
- inode change → treated as rotation, offset reset to 0;
- file shorter than the stored offset → truncation, offset reset to 0.

Counters (`rotations`, `truncations`, `unparsed_lines`) are exposed in the sensor page.

### 5.4 `src/realtime/features.py`

One extractor (`features_from_zeek`) is used for both training and inference; there is no
second, divergent implementation. 23 features:

```
dst_port_class, duration_s, orig_bytes, resp_bytes, orig_pkts, resp_pkts,
orig_ip_bytes, resp_ip_bytes, fwd_pkt_len_mean, bwd_pkt_len_mean,
flow_bytes_per_s, flow_packets_per_s, down_up_ratio, avg_packet_size,
bytes_ratio, syn_flag, ack_flag, fin_flag, rst_flag, psh_flag, urg_flag,
conn_state_code, proto_code
```

`dst_port_class` groups the destination port into service classes (web, dns, mail, ssh, rdp,
database, high ephemeral, …) instead of using the raw port number. The raw port is
dataset-specific and would let a model memorise which ephemeral ports a particular capture
used; the class generalises across CICIDS2017, UNSW-NB15 and NSL-KDD and maps directly onto
fields Zeek always emits.

Derived rates use `duration` with a floor so a zero-duration flow does not produce infinity.

### 5.5 `src/realtime/model.py`

`FlowClassifier` loads the joblib artefact plus its metadata and exposes:

- `predict(features)` → label, malicious flag, confidence, malicious score, threshold,
  severity, explanation, latency in milliseconds;
- `info()` → everything the model page shows (schema, metrics, top features, environment);
- graceful degradation: when the artefact is missing the API still starts and reports
  `loaded: false` with the load error, and events are stored as unclassified.

Explanations are generated from the flow itself (byte counts, duration, packet rate, port
class, connection state) together with the global permutation importance of the features that
drove the score. They are descriptive, not SHAP attributions.

### 5.6 `src/realtime/detectors.py`

Rule engine evaluated on every `conn` event, independent of the ML model, so a signature-style
detection still fires when the model is unavailable:

| Rule | Intent |
|---|---|
| `port_scan_sweep` | one source hitting many destination ports on one host |
| `host_sweep` | one source touching many distinct hosts |
| `syn_flood` | SYN-heavy burst against a single service |
| `auth_brute_force` | repeated rejected connections to SSH/RDP/FTP/SMB |
| `c2_beaconing` | regular-interval connections to one destination |
| `outbound_exfiltration` | large outbound volume to an external address |
| `large_outbound_flow` | single very large upload |
| `connection_failure_ratio` | mostly-failed connection set from one source |
| `exposed_high_risk_service` | inbound traffic to Telnet/SMB/RDP/database ports |
| `dns_tunneling` | long, high-entropy DNS query names |

Each hit carries rule name, category, severity, confidence, human explanation and an evidence
dictionary. Alerts are de-duplicated per event and rule through a unique `dedupe_key`.

### 5.7 `src/realtime/store.py`

SQLite with WAL journaling, one connection per thread, `PRAGMA quick_check` for the health
endpoint. Tables:

| Table | Purpose | Key columns |
|---|---|---|
| `events` | normalised flow records | `event_uid UNIQUE`, `ts`, endpoints, proto, service, conn_state, volumes, `raw_json`, `ingested_at` |
| `predictions` | one row per scored event | `event_id`, `label`, `is_malicious`, `confidence`, `malicious_score`, `threshold`, `severity`, `explanation`, `latency_ms`, `error` |
| `alerts` | rule hits | `event_id`, `rule`, `category`, `severity`, `confidence`, `evidence_json`, `dedupe_key UNIQUE` |
| `ingestion_state` | reader offsets | `source_file`, `inode`, `offset`, `size`, `updated_at` |
| `dead_letters` | records that failed processing | `source_file`, `line_offset`, `payload`, `error` |
| `service_state` | last sensor status snapshot | key/value JSON |

Indexes cover `events.ts`, `events.src_ip`, `events.dst_ip`, `predictions.label`,
`predictions.created_at`, `alerts.severity`, `alerts.created_at`.

Duplicate protection is threefold: `events.event_uid UNIQUE` with `INSERT OR IGNORE`,
`predictions.event_id` uniqueness, and `alerts.dedupe_key UNIQUE`.

### 5.8 `src/realtime/service.py`

The ingestion loop and its telemetry. Counters: `lines_processed`, `events_inserted`,
`duplicates_skipped`, `predictions`, `unclassified`, `alerts`, `errors`, `replay_records`.
Failures never stop the loop: the record goes to `dead_letters`, the error is counted, and
processing continues.

### 5.9 `src/realtime/datasets.py` + `training.py`

Loaders for the three public datasets and the training/evaluation procedure (section 8).

### 5.10 `src/serving/` (production) and `src/api/` (dev variant)

`src/serving/` is the deployed application:

- `app.py` — `create_app()`: warms both models, binds the WebSocket hub to the loop,
  starts Zeek ingestion when enabled, mounts the React bundle and applies cache headers.
- `soc_store.py` — read-only SQL over `zeek_events`/`zeek_detections`/`detections`:
  filters, pagination, series, distributions, sensor liveness, per-model counters.
- `soc.py` — composition: overview payload, model cards, sensors, system status, and
  `broadcast_detection()` which pushes a stored detection to every dashboard.
- `routes/soc.py` — `/api/v1/metrics/*`, `/api/v1/detections*`, `/api/v1/sensors`,
  `/api/v1/models/status`, `/api/v1/system/status`, `WS /ws/alerts`.
- `routes/auth_routes.py` — `/api/v1/session` (login/logout/state) with throttling.
- `security.py` — API-key check, HMAC session tokens, cookie policy, 401/503 contracts.
- `ws.py` — bounded fan-out hub; `publish_threadsafe()` for worker threads.
- `status.py`, `predictor.py`, `zeek_predictor.py`, `zeek_store.py`, `db.py` — health
  composition and the two scoring paths.

`src/api/` remains the alternative stack (own SQLite schema in `src/realtime/store.py`,
detector rules, `/api/ws`). Useful for local experimentation; not the deployment.

### 5.11 `frontend/`

React 19 + TypeScript + Vite + Recharts, hash routing, dark SOC-style theme.

| Page | Route | Content |
|---|---|---|
| Security overview | `/` | totals, rates, model/sensor status, 7 charts, recent detections |
| Live monitoring | `/live` | WebSocket stream with polling fallback, pause/clear, connection facts |
| Threat detection | `/threats` | attacks only, severity bands, model/label filters, distribution |
| Detection investigation | `/investigate` | search, severity/model/status/time filters, pagination, CSV export |
| Network sensors | `/sensors` | per-sensor counters, timestamp-based liveness, expected config |
| Model monitoring | `/models` | both models side by side, schemas, runtime counters, severity policy |
| System health | `/system` | components, database, build commit, WebSocket, endpoints |
| Traffic analytics | `/analytics` | 24 h volume, protocols, top talkers, confidence histogram |
| Traffic analytics | `/analytics` | rates, volume, benign/suspicious mix, attack distribution, protocol mix, severity, top sources/destinations, confidence histogram |
| Attack monitoring | `/attacks` | ML attacks plus HIGH/CRITICAL rule alerts, severity filter, evidence panel |
| Model monitoring | `/model` | live model card, evaluation table, confusion matrix, feature schema, permutation importance, runtime behaviour |
| Event explorer | `/explorer` | search, protocol/prediction/severity filters, time range, pagination, JSON drawer, CSV export |
| Sensor health | `/sensors` | Zeek capture state, counters, event→DB delay, database/API/WebSocket status, detector list |

`useLiveStream` bootstraps from REST (`/api/overview`, `/api/sensors`, `/api/model`) and then
applies WebSocket `event` and `metrics` messages. When the socket drops it retries with
backoff and shows `reconnecting`; the header badge reflects the real socket state.

---

## 6. Data flow: from packet to pixel

1. **Capture** — Zeek writes a record to `conn.log` when a flow closes (or after its
   `Conn::default_extract` timeout). Fields used: `ts`, `uid`, `id.orig_h`, `id.orig_p`,
   `id.resp_h`, `id.resp_p`, `proto`, `service`, `duration`, `orig_bytes`, `resp_bytes`,
   `orig_pkts`, `resp_pkts`, `conn_state`, `history`.
2. **Read** — `ZeekLogReader` detects appended bytes, splits on newlines, keeps partial lines.
3. **Normalise** — `ZeekLogParser` converts Zeek's `-` placeholders to `None`, casts types and
   builds `NormalizedEvent` with a stable UID.
4. **Features** — `features_from_zeek` builds the 23-value vector.
5. **Detect** — `DetectorEngine.observe` returns rule hits with severity and evidence.
6. **Score** — `FlowClassifier.predict` returns label, malicious score, threshold, severity,
   explanation and the measured inference latency.
7. **Persist** — `Store` writes event, prediction and alerts; `ingested_at` records the write
   time, which is what the dashboard reports as event→database delay.
8. **Broadcast** — the hub queues `{"type": "event", "event": {...}}` for every client.
9. **Render** — the dashboard prepends the row, highlights malicious/suspicious flows, and
   refreshes KPI tiles from the per-second `metrics` message.

Latency is measured, not estimated: `latency_ms` is the wall time of the model call, and
`processing_delay()` reports `ingested_at - ts` over the last 200 events.

---

## 7. API architecture

Base path `/api/v1` on the deployed app (`src.serving`). JSON everywhere except the CSV
export. Health endpoints are public; every data endpoint requires an API key or a
dashboard session (section 7.2).

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/health` | components, build commit, DB integrity, both models, auth state |
| GET | `/api/v1/ready` | readiness for the deployed mode (503 with reasons otherwise) |
| GET | `/api/v1/metrics/overview` | totals, detection rate, rates, series, distributions, sensors, models, recent |
| GET | `/api/v1/metrics/live` | recent detections + explicit `no_new_events` verdict |
| GET | `/api/v1/detections` | filters (`source/label/severity/status/sensor/model/q/start/end`), `limit` 1–200, `offset`, `sort` |
| GET | `/api/v1/detections/export` | same filters, streamed CSV (24 columns) |
| GET | `/api/v1/detections/{id}` | `zeek:12` / `cicids:7`, full record, probabilities, original JSON |
| GET | `/api/v1/sensors` | per-sensor counters and liveness from `last_ingested_at` |
| GET | `/api/v1/models/status` | both models: schema, classes, runtime counts, latency policy |
| GET | `/api/v1/system/status` | composed health + database + WebSocket + build + endpoints |
| GET/POST/DELETE | `/api/v1/session` | session state, login (sets cookie), logout |
| WS | `/ws/alerts` | `hello` with the overview, then one `event` per stored detection |
| POST | `/api/v1/zeek/sensors/heartbeat` | sensor liveness only (registers the agent, stores no events) |
| POST | `/api/v1/zeek/ingest/records`, `/api/v1/zeek/ingest/events` | sensor push (normalise → dedupe → score → broadcast); `dry_run` validates + scores without storing |
| GET | `/api/v1/zeek/ingest/status` | ingestion diagnostics: counts, registry, sensors, recent batches, auth failures, model, actionable hints |
| GET | `/api/v1/zeek/status`, `/api/v1/zeek/sensors` | store counts and sensor registry |
| POST | `/api/v1/zeek/ingest/dir` | one-shot directory ingest (local deployments; restricted to configured roots) |
| POST | `/api/v1/ingest/cic` | CICIDS flow scoring (header auth only) |

### 7.1 Detection record

Every row the dashboard renders, from either model, has one shape:

```jsonc
{"id": "zeek:12", "source": "zeek", "ts": "2026-11-28T13:19:24+00:00",
 "sensor_id": "e2e-sensor", "src_ip": "...", "src_port": 51515,
 "dst_ip": "...", "dst_port": 22, "proto": "tcp", "service": "ssh", "conn_state": "SF",
 "label": "Other", "is_attack": true, "confidence": 0.85, "status": "scored",
 "severity": "HIGH", "severity_source": "rule:confidence-band-v1",
 "model": {"name": "zeek-conn-v1", "schema": "zeek_conn_v1", "experimental": true},
 "explanation": "zeek-conn-v1 scored this conn record as Other; confidence 0.850"}
```

Two fields were added for honest reporting: `replay` (the record carries Zeek's
`_replay` marker, i.e. it came from a replayed capture, not a live interface) and
`threshold_gated` (the argmax was suppressed by the operating threshold; the raw label
stays available in the model explanation). `severity` is the only derived field: a documented band over confidence
(`CRITICAL ≥ 0.90`, `HIGH ≥ 0.75`, `MEDIUM ≥ 0.50`, else `LOW`; scored non-attacks are
`INFO`; unscored records stay `UNKNOWN`). `severity_source` travels with every record so
nobody mistakes the rule for model output.

### 7.2 Authentication

- `X-API-Key` for machines (sensors, curl, CI).
- `POST /api/v1/session` exchanges the key for `ndr_session`, an HMAC-signed token in an
  `HttpOnly`, `SameSite=Lax` cookie; browsers never hold the key. Session tokens are
  signed with `NDR_SESSION_SECRET` or a key derived from the API key, and expire.
- Cookies authorise reads only; ingestion is header-authenticated, which removes the
  CSRF surface for writes.
- `/ws/alerts` accepts the cookie (same-origin handshake) or `?api_key=` for scripts;
  anything else closes with code `1008`.
- No configured key ⇒ data endpoints return `503 auth_not_configured` with remediation.

---

## 8. Model architecture

### 8.1 Training data

| Dataset | Rows used | Role |
|---|---|---|
| CICIDS2017 (MachineLearningCSV) | 225,745 | primary flow-level source |
| UNSW-NB15 | 82,332 | second source, different capture tooling |
| NSL-KDD | 125,973 | third source, plus official `KDDTest+` partition |

Total 298,222 rows → stratified split **train 208,755 / validation 44,733 / test 44,734**.
The split is stratified by `(dataset, label)` so every class and every dataset appears in all
three partitions.

Leakage controls:

- one extractor for training and inference (no train-time-only transforms);
- no raw destination port, no timestamps, no dataset identifier, no file names;
- threshold tuned on the validation partition only;
- the test partition is scored once, after model selection;
- official test partitions of UNSW-NB15 and NSL-KDD are scored separately and never trained on;
- a cross-dataset probe retrains without NSL-KDD and evaluates on `KDDTest+` to quantify
  generalisation to an unseen dataset.

### 8.2 Algorithm and selection

Candidates: Logistic Regression, Decision Tree, Random Forest, HistGradientBoosting. Selection
is by validation macro-F1; `hist_gradient_boosting` won (0.568 validation macro-F1 versus
0.9994/0.9998/1.0000 *binary* accuracy of the batch-pipeline candidates on the much easier
single-dataset problem — the two numbers are not comparable and are displayed separately).

Operating threshold: **0.95**, chosen to meet a **5% false-positive budget** on validation.

### 8.3 Measured performance (current artefact `2026.11.27-37f7a80`)

| Partition | Rows | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|
| validation (all) | 44,733 | 0.9642 | 0.9806 | 0.9723 | 0.0343 |
| test (all) | 44,734 | 0.9629 | 0.9831 | 0.9729 | 0.0356 |
| UNSW-NB15 official test | 175,341 | 0.9410 | 0.9369 | 0.9390 | 0.1252 |
| NSL-KDD official test (`KDDTest+`) | 22,544 | 0.9431 | 0.4920 | 0.6467 | 0.0392 |
| per-dataset test — CICIDS2017 | — | 1.000 | 0.998 | 0.999 | — |
| per-dataset test — UNSW-NB15 | — | 0.721 | 0.873 | 0.790 | 0.187 |
| per-dataset test — NSL-KDD | — | 0.906 | — | 0.906 | — |

Zero-day probe (model retrained without NSL-KDD, scored on `KDDTest+`): recall 0.00% at
0.00% FPR with the threshold tuned on its own validation set. That is the honest answer: the
classifier does not transfer to a dataset it has never seen. It is displayed on the model page
with that explanation instead of being hidden.

### 8.4 Artefacts

- `models/zeek/zeek_model.joblib` — sklearn pipeline (scaler + classifier) plus metadata.
- `models/zeek/zeek_model_metadata.json` — schema, classes, threshold, all metrics, candidate
  scores, latency, environment, notes.
- `reports/zeek_model/evaluation.json` — full report of the last training run.
- `reports/zeek_model/threshold_analysis.csv` — precision/recall/FPR across thresholds.
- `reports/zeek_model/false_positives.csv`, `false_negatives.csv` — sampled errors for review.
- `reports/zeek_model/model_card.md` — human-readable model card with limitations.

---

## 9. MLOps workflow

```
params.yaml ─┐
             ├─► dvc.yaml : ml_pipeline        ─► data/processed, models/best_model.joblib,
raw CSV ─────┘                                    reports/training_results.json
             └─► dvc.yaml : model_training     ─► MLflow run (params + metrics + model)

python -m src.realtime.training                ─► models/zeek/*, reports/zeek_model/*
                                                  (multi-dataset live classifier)

GitHub Actions
  ci.yml : install → compile → pytest (85 tests) → frontend typecheck/build → docker build
  cd.yml : dvc pull → full batch pipeline
```

Reproducing the live model:

```bash
PYTHONPATH=$PWD python -m src.realtime.training --output-dir models/zeek
```

The command prints test precision/recall/F1 and the chosen threshold, and writes the metadata,
model card and error samples described above.

---

## 10. Running the platform

### 10.1 Backend + dashboard (single process)

```bash
python -m pip install -r requirements.txt
cd frontend && npm ci && npm run build && cd ..
NDR_API_KEY=dev-key PYTHONPATH=$PWD python -m uvicorn src.serving.app:app --host 0.0.0.0 --port 8000
```

Open <http://localhost:8000>, sign in with `dev-key`. The React console is served from
`frontend/dist` and the API lives under `/api/v1`. The dev variant
(`PYTHONPATH=$PWD python -m uvicorn src.api.app:app`) still runs on `/api` with its own
database and is useful for experimenting with the detector rules.

### 10.2 Frontend development

```bash
cd frontend && npm install && npm run dev   # http://localhost:5173, proxied to :8000
```

### 10.3 Live Zeek capture

```bash
sudo ./scripts/zeek_live.sh -i eth0          # writes data/zeek_logs/conn.log
```

The script prints a warning if Zeek is not installed and exits non-zero rather than silently
pretending to capture.

### 10.4 Replay without a sensor

```bash
NDR_SENSOR_MODE=replay PYTHONPATH=$PWD python scripts/replay_zeek_holdout.py --rate 2 --loop
```

Replayed records carry `"_replay": true` in their raw JSON. The service counts them, the API
reports `sensor.mode = "replay"`, and both the overview and sensor pages display a
**Replay data detected** banner so a replay run can never be mistaken for live traffic.

### 10.5 Tests

```bash
PYTHONPATH=$PWD python -m pytest tests/ -q     # 75 passed
cd frontend && npx tsc --noEmit && npm run build
```

Test coverage: Zeek parsing (TSV + JSON + UID stability), feature extraction, SQLite store
(idempotency, filters, aggregates, alert de-duplication), log reader (partial lines, rotation,
truncation, duplicate UID), detectors (each rule plus cooldown suppression), and the API
(endpoints, filters, CSV export, WebSocket hello + event broadcast).

---

## 11. Verified end-to-end run in this workspace

Produced while validating this document: API on port 12000, dashboard built and opened in a
browser, replay harness writing `data/zeek_logs/conn.log` at ~2 records/s.

```
GET /api/health    -> status ok, sensor_mode replay, model_loaded true,
                      database integrity ok, journal_mode wal
GET /api/overview  -> total_events 1,780 · total_predictions 1,780 · attacks 916 ·
                      benign 864 · suspicious 0 · unclassified 0 ·
                      critical_detections 916 · avg_prediction_latency_ms 3.92 ·
                      events_per_second_live 2.0 · no_new_events false
GET /api/sensors   -> ingestion_running true · poll 0.5 s · rotations 0 · truncations 0 ·
                      unparsed_lines 0 · dead_letters 0 · duplicates_skipped 0 ·
                      errors 0 · counters.replay_records 1,804 ·
                      event->DB delay 1.34 s avg / 14.56 s max over 200 samples
GET /api/model     -> live zeek-flow-classifier 2026.11.27-37f7a80 · threshold 0.95 ·
                      predictions 1,804 · unclassified 0 · model_errors 0 ·
                      p50 2.97 ms · p95 ~10 ms
WebSocket          -> hello on connect, then event + metrics messages while ingesting
Dashboard          -> all six pages rendered live data with no visible failures
```

Idle behaviour was verified separately: with the replay stopped, `/api/overview` reported
`events_per_second_live 0.0`, `no_new_events true`, `seconds_since_last_event 20.0`, and the
Overview page displayed "No new network events received." The 5-minute average
(`events_per_second 1.87`) keeps decaying but is shown as a secondary figure so an idle sensor
is never presented as busy.

Earlier prototype figures (44 events, 29 predictions, 15 unclassified, 24 attacks) came from a
300-record synthetic model and are superseded by the run above. Both are recorded here because
the prototype numbers are still quoted in older notes.

## 12. Current limitations

1. **No live interface in this development container.** Zeek and tcpdump are not installed here,
   so ingestion is validated with Zeek-generated `conn.log` records replayed through the real
   agent, HTTP API, model and dashboard, plus a growing-file test of the tailer. Capturing on a
   real interface is a one-command step on the sensor host
   (`python scripts/zeek_forward.py --log-dir /opt/zeek/logs/current --follow`); live-interface
   behaviour on *your* network is not claimed until you run it there.
2. **Model transfer is weak.** `KDDTest+` recall is 49% and UNSW-NB15 FPR is 18.7% in-dataset;
   the zero-day probe scores 0% recall. The classifier is decision support, not a detector you
   can leave unattended.
3. **Feature approximation.** Zeek provides flow-level counters, not CICIDS2017's
   inter-arrival statistics; 23 features are the honest intersection, not a full mapping.
4. **Replay distribution is narrow.** The bundled replay file is attack-heavy (≈51% attacks,
   mostly DoS), so dashboard ratios from a replay run do not represent a real network.
5. **Single-node storage.** SQLite with WAL is fine for one sensor and tens of events/second;
   it is not a clustered store.
6. **Authentication is a single shared key.** `NDR_API_KEY` protects every data route; the
   browser exchanges it for an HttpOnly session cookie, but there are no per-user accounts,
   roles or audit trail yet (OIDC is on the roadmap).
7. **Detector thresholds are heuristics.** Rules are tuned on synthetic and public traffic;
   they need per-site tuning and will produce false positives on unusual but benign behaviour.
8. **No packet payload analysis.** Detection is metadata-only (no DPI, no TLS fingerprinting,
   no file extraction).
9. **Retention is time-based only.** `NDR_RETENTION_DAYS` (default 7) triggers
   `purge_older_than` inside the ingestion loop, so old rows are deleted by age. There is no
   size cap, no archival tier and no compaction job.
10. **Frontend bundle size.** ~770 kB minified (Recharts). Acceptable for an internal tool,
    not optimised for slow links.

---

## 13. Roadmap

Near term

- Install Zeek in the deployment image and validate against a mirrored interface (SPAN port)
  with `tcpdump`-captured PCAPs as a control.
- Add PCAP → Zeek → pipeline regression tests so capture changes are caught in CI.
- Extend the feature set with Zeek `ssl.log`, `dns.log`, `http.log` and `notice.log` enrichment.
- Replace the heuristic beaconing/exfiltration thresholds with per-asset baselines.

Medium term

- Serve the model behind an inference queue so multiple sensors can share one scorer.
- Add authentication (OIDC) and role separation (viewer, analyst, admin).
- Add alert acknowledgement, suppression rules and per-asset allow-lists to cut false positives.
- Add retention jobs and database compaction.
- Add drift monitoring on the live feature distribution (Evidently is already a dependency).

Long term

- Stream processing (Kafka/Redpanda) instead of file tailing, with Zeek in cluster mode.
- Graph-based lateral-movement detection over the asset inventory.
- Analyst feedback loop that turns confirmed/false alerts into labelled data for retraining.
- Multi-tenant sensor fleet with central model registry and staged rollouts.

---

## 14. Streamlit demonstration console (`app/`)

The repository ships a second, self-contained surface: a Streamlit app that demonstrates the
batch model and the MLOps artefacts on a public URL. It exists because the React console needs the
real-time service (SQLite disk, API key, inbound sensor), which is too much machinery for a link
you send to a reviewer.

### 14.1 Why it is a separate surface, not a rewrite

| Concern | React console (`frontend/` + `src/serving/`) | Streamlit console (`app/`) |
|---|---|---|
| Data source | live SQLite written by Zeek ingestion | committed artefacts in `models/` and `reports/` |
| State | server-side database | stateless; nothing is written |
| Auth | `X-API-Key` exchanged for a session cookie | none (read-only demo) |
| Audience | operators watching a sensor | reviewers checking the ML and the MLOps story |
| Host | Render (Docker, persistent disk) | Streamlit Community Cloud (free) |

Both call `src.serving.predictor.load_predictor()`. That is deliberate: a second copy of the
78 → 68 preprocessing would drift from the production path and silently produce different
predictions.

### 14.2 Module reference

| Module | Responsibility |
|---|---|
| `app/streamlit_app.py` | `st.set_page_config`, sidebar (model status, drift status, selected model, test F1), `st.navigation` with three groups: Monitor, Detect, Platform |
| `app/services/config.py` | repository-relative paths, upload guards (20 MB / 50,000 rows), `sys.path` bootstrap so `src.*` imports work under Streamlit |
| `app/services/model_loader.py` | `st.cache_resource` wrapper around the shared `Predictor`; returns `(predictor, error)` instead of raising, so the UI can explain a missing artefact |
| `app/services/prediction_service.py` | `read_upload` (name, size, emptiness, row count, schema), `predict_batch` (per-row numeric validation, `±inf` substitution, rejection listing), `summary_counts`, `results_csv`, `rejections_frame`; `FEATURE_GROUPS` (six UI sections covering all 78 columns) |
| `app/services/data_service.py` | reads `reports/dataset_profile.json` (totals, per-file rows/columns/schema), `reports/dataset_summary.csv`, and ships 20 real labelled rows in `app/data/sample_flows.csv` |
| `app/services/metrics_service.py` | reads `reports/training_results.json`, `reports/model_evaluation/evaluation_results.json`, `model_comparison.csv`, `serving_validation.json`; builds the algorithm table and the classification-report frame (including sklearn averages) |
| `app/services/drift_service.py` | extracts the `evidently_ui` JSON payload embedded in `reports/data_drift_report.html`, exposing dataset drift, drifted columns, share, per-feature score/test, and the raw HTML for download |
| `app/views/*.py` | one `render()` per page; no business logic beyond presentation |
| `app/components/ui.py` | CSS theme (dark SOC palette, cards, KPI tiles, pills, hero, section headers, footer), inline SVG logo, estimator display names |
| `app/components/charts.py` | Plotly helpers (donut, bar, histogram, horizontal bar) with a shared dark template |

### 14.3 Data flow

```
user action ──► app/views/*.py ──► app/services/*  ──► models/*.joblib + reports/*
                                        │
                                        └──► src/serving/predictor.py
                                             (feature_order → ±inf → ColumnTransformer
                                              → model_features → predict_proba)
```

The app never trains, never writes and never calls the network. Every displayed number is either a
field from a committed report or a fresh prediction from the committed bundle.

### 14.4 Design decisions worth knowing

* **Degrade instead of crash.** `model_loader` returns an error string; pages call
  `ui.require_model()` which shows the failure and `st.stop()`s only that page. A deployment with
  a missing `.joblib` still renders the rest of the console.
* **Upload validation is explicit.** Missing columns are reported by name (the error lists *which*
  of the 78 are absent), non-numeric rows are excluded rather than coerced, and `±inf` /
  `NaN` cells are counted and disclosed before scoring. Silent coercion would turn a malformed
  CSV into a confident-looking lie.
* **No fake activity.** There is no "live" tab in the demo app. Fabricating events to animate a
  dashboard is the failure mode this project is explicitly built to avoid.
* **Self-contained styling.** No external font CDN and no emoji glyphs in the chrome: system font
  stacks and CSS-drawn pills render identically on locked-down corporate browsers.
* **One dependency set per surface.** `requirements.txt` is the app (Streamlit Cloud installs it);
  `requirements-pipeline.txt` is the superset for DVC/MLflow/Evidently/FastAPI and the full test
  suite. CI installs the app set in its own job to prove the deployment set is complete.

### 14.5 Verified behaviour

`tests/test_streamlit_app.py` (43 tests) asserts: the artefacts exist and load; `feature_order`
(78) and `model_features` (68) match the estimator's `feature_names_in_`; single and batch
predictions reproduce the labels of the real sample rows (20/20); every rejection path (wrong
extension, empty file, header-only file, oversized payload, too many rows, missing columns,
non-numeric rows, no scorable rows) raises a typed error; metrics and drift parse from the real
reports; and every page renders without an exception under `streamlit.testing.v1.AppTest`,
including a scripted "load DDoS sample → classify → expect DDoS".
