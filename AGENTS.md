# AGENTS.md

Repository notes for automated agents and contributors.

## Environment

- Python 3.13 at `/usr/local/bin/python`; run everything from the repository root.
- `requirements.txt` is UTF-8 (the old UTF-16 note was wrong; the BOM was removed).
- Two dependency sets, on purpose: `requirements.txt` is the Streamlit app runtime (Streamlit
  Community Cloud installs exactly this) and `requirements-pipeline.txt` is the superset
  (`-r requirements.txt` + MLflow, DVC, Evidently, FastAPI, Scapy, pytest). Installing the pipeline set
  pins `plotly==5.24.1` because `evidently==0.7.23` requires `plotly<6`; do not bump plotly in
  `requirements.txt` without re-checking `pip install -r requirements-pipeline.txt`.
- Frontend: Node 22+ / npm, Vite, React 19, TypeScript, Recharts.

## Commands

```bash
# full suite (355 passed, 1 skipped)
PYTHONPATH=$PWD python -m pytest tests/ -q

# Streamlit demo console (43 tests) and the app-only environment
python -m pip install -r requirements.txt
python -m pytest tests/test_streamlit_app.py -q
streamlit run app/streamlit_app.py          # http://localhost:8501

# remote-ingestion smoke test against a running API
NDR_API_KEY=dev-key PYTHONPATH=$PWD python scripts/zeek_forward.py \
    --url http://127.0.0.1:8000 --log /tmp/conn.log --insecure

# backend + built dashboard (production app, sign in with the key)
cd frontend && npm run build && cd ..
NDR_API_KEY=dev-key PYTHONPATH=$PWD python -m uvicorn src.serving.app:app --host 0.0.0.0 --port 8000

# frontend type-check / build
cd frontend && npx tsc --noEmit && npm run build

# synthetic traffic without a sensor
NDR_SENSOR_MODE=replay PYTHONPATH=$PWD python scripts/replay_zeek_holdout.py --rate 2 --loop

# retrain the live model (writes models/zeek + reports/zeek_model)
PYTHONPATH=$PWD python -m src.realtime.training --output-dir models/zeek
```

## Deployment

- `render.yaml` is the single hosted-service definition (Docker, health check
  `/api/v1/health`, disk at `/var/data`). `docs/DEPLOY_RENDER.md` is the operator guide,
  `docs/DEPLOY_SERVING.md` the production one.
- The service at `network-intrusion-detection-advanced.onrender.com` runs the **older**
  `src.serving` app (HTML dashboard, `/api/v1/*`), not `src.api`. It is documented in
  `docs/DEPLOY_SERVING.md` with the blueprint `deploy/render.serving.yaml`. Both apps accept
  `NDR_API_KEY` or `IDS_API_KEY`; data endpoints fail closed (`503 auth_not_configured` /
  `401 invalid_api_key`) and `/api/v1/health` is public on purpose.
- The hosted service sets `NDR_INGEST_ENABLED=false` (no Zeek in the container) and relies on
  `POST /api/v1/zeek/ingest/records`, which **fails closed (401/503) without `X-API-Key`**. Sensors
  push with `scripts/zeek_forward.py`, which keeps a byte offset so restarts do not re-send.
- Local Zeek mode is the same serving app with `ZEEK_LOG_DIR` (or `ZEEK_CONN_LOG_PATH`) and
  `NDR_INGEST_ENABLED=true`; `src.ingestion.zeek.service` tails JSON/TSV, handles partial writes,
  rotation and gzip, writes event+detection atomically, then broadcasts through `/ws/alerts`.
  `ZEEK_*` names are accepted directly; hosted deployments must keep `NDR_INGEST_ENABLED=false`.
  `scripts/run_api.sh` starts `src.serving.app`, not the older `src.api.app`.
- `deploy/Dockerfile.serving` binds `$PORT` and trusts proxy headers; Render terminates TLS in
  front of the container. `NDR_API_KEY` is a dashboard secret, never a `VITE_*` variable.
- `.github/workflows/deploy-render.yml` needs the `RENDER_DEPLOY_HOOK_URL` secret and the
  `RENDER_HEALTH_URL` variable; without them it prints a notice and skips. It uses
  `workflow_run`, so GitHub only registers it once the file is on `main`.
- Render disks require a paid plan. On the free plan SQLite is ephemeral (see the guide).

## Conventions and gotchas

- `src/realtime/store.py` owns all SQL. Writes go through `Store.transaction()` when several
  statements must be atomic (event + prediction + alerts); `_cursor()` only commits at depth 0.
- Never fabricate events or predictions. The dashboard must show "No new network events
  received." when the sensor is idle; `events_per_second_live` is a 10-second arrival rate,
  `events_per_second` is the 5-minute average.
- Replayed records carry `"_replay": true` in `raw_json`; `Store.replay_event_count()` drives
  the replay banner and `sensor.mode`.
- Both serving artefacts are git-tracked: `models/zeek/zeek_model.joblib` and the CICIDS
  pair (`models/best_model.joblib`, `models/preprocessor.joblib`), so a Render build loads
  them from the clone and needs no DVC access. `dvc.lock` is kept in step with the committed
  bytes, and the same objects are also pushed to the DagsHub remote as a fallback.
  `tests/test_committed_artifacts.py` guards the contract (78 features in, 68 to the
  estimator, classes BENIGN/DDoS) using two real CICIDS2017 flows as fixtures.
- **`frontend/dist` is committed** (`.gitignore` explains why): the Render build command
  cannot run Node, so the service serves the bundle straight from the clone. After any
  frontend change run `cd frontend && npm run build` and commit the regenerated `dist` —
  the build is deterministic, so no diff means nothing changed. `frontend/node_modules` is
  still ignored.
- The production app is `src.serving.app` and it serves everything: `/` (React), `/api/v1/*`,
  `/ws/alerts`, `/api/v1/ingest/cic`, `/api/v1/zeek/*`. `src.api.app` is the dev variant on
  `/api`; the dashboard no longer calls it. Don't reintroduce a second deployment.
- Browser auth is a session cookie, never a key in the bundle: `POST /api/v1/session`
  verifies `NDR_API_KEY` and returns `ndr_session` (HMAC-signed, HttpOnly, SameSite=Lax,
  TTL `IDS_SESSION_TTL_S`). Cookies authorise **reads only**; ingestion requires
  `X-API-Key`, which is what keeps writes out of CSRF reach. `src/serving/security.py`
  owns this; `tests/test_soc_api.py` pins the contract (401/503/1008, tamper, expiry,
  throttle).
- The dashboard is 8 pages (`/#/`, `#/live`, `#/threats`, `#/investigate`, `#/sensors`,
  `#/models`, `#/system`, `#/analytics`). All numbers come from `/api/v1/*` SQL; the only
  derived value is `severity`, and every record carries `severity_source` to say so.
- `.gitignore` has a Python-oriented `lib/` rule. `frontend/src/lib/` (the dashboard's shared
  API/types/format modules) is force-tracked at the bottom of `.gitignore`; if those modules
  ever go missing from a checkout, check that rule first.
- The live Render service `network-intrusion-detection-advanced` tracks the branch
  `feature/realtime-ndr-platform`, not `main`; `/api/v1/health` reports the commit it is
  running under `build`. Deploying main means fast-forwarding that branch to the merge
  commit and POSTing `RENDER_DEPLOY_HOOK_URL` (the hook rebuilds whatever the branch holds).
- `/api/v1/detections` accepts `X-API-Key` or the dashboard session; the React page itself
  is a static asset, but every datum behind it is authenticated. `detection_id` values are
  `zeek:<rowid>` / `cicids:<rowid>`.
- The delivered serving app is `src.serving` (`render.serving.yaml`), not `src.api`:
  Render only clones git, so its CICIDS artefacts must be fetched during the build with
  `python scripts/fetch_models.py` (DVC + `DAGSHUB_USER_TOKEN`, or `MODEL_ARTIFACTS_URL`).
  The script is non-fatal by design; `--strict` fails a build instead. `dvc push` in
  `.github/workflows/publish-artifacts.yml` is what puts the artefacts in the remote.
- The DagsHub remote is the HTTPS `.dvc` endpoint, so it uses basic auth (`auth`/`user`/
  `password`). S3 options in `.dvc/config.local` make DVC refuse to start with
  `extra keys not allowed`; `scripts/dvc_remote.py --fix` strips them and
  `scripts/fetch_models.py` runs that repair before every pull.
- Publishing is `python scripts/dvc_publish.py`: it repairs the config, verifies both
  artefacts through `src.serving.predictor`, locks them (commit or surgical relock),
  pushes and verifies with `dvc status -c` + an authenticated HEAD per object.
  It re-locks `dvc.lock` when the local artefacts differ from the recorded hashes;
  that change must be committed and pushed or the deploy resolves old objects.
- Run `python scripts/check_dvc_deps.py` before any `dvc commit`/`dvc push`: DVC aborts on the
  first declared dependency that is absent, which is usually a stale or partial checkout, not a
  missing feature. The checker sorts deps into missing *source* (blocking: `git pull`),
  not-yet-built *output*, and DVC-tracked *input* (`dvc pull`).
- The raw dataset stays DVC-tracked (DagsHub HTTP remote, 8 CICIDS2017 CSVs); only the
  serving artefacts are committed. `tests/test_feature_contract.py` skips when
  `models/best_model.joblib` / `models/preprocessor.joblib` are absent; set
  `NDR_REQUIRE_ARTIFACTS=1` to turn that into a failure.
- Serving sanitises before transforming: real captures carry `inf` in rate features when
  duration is 0, and the training pipeline replaced those with the column median. The bundle
  does not carry the medians, so `Predictor._sanitise` coerces to numeric and fills the gaps
  with 0.0 — without it, a legitimate flow raises `ValueError` inside PowerTransformer.
- Detection results are decision support: in-distribution F1 ≈ 0.97, but cross-dataset
  transfer is weak and the zero-day probe scores 0 recall. Do not describe the model as
  production-ready.

## Ingestion pipeline (Phase 2)

- The hosted service never sees your network: events arrive because
  `scripts/zeek_forward.py` runs on the Zeek host and posts raw records to
  `POST /api/v1/zeek/ingest/records` (plus `POST /api/v1/zeek/sensors/heartbeat`
  every 30 s). Both need `X-API-Key`; a browser session cookie cannot write.
- `POST /api/ingest/zeek` (the v1 docs path) is gone; it now answers `410 endpoint_moved`
  with the replacement calls. Any agent or script that still posts there delivers nothing.
  Runbook and symptom table: `docs/INGESTION.md`.
- Sensor liveness is timestamp arithmetic, never row existence
  (`src/serving/soc_store.py::sensors`): `online` = event inside
  `NDR_SENSOR_STALE_AFTER_S`, `degraded` = heartbeat only, `offline` = both stale.
  Heartbeats/staleness come from `src/serving/sensor_registry.py` (`zeek_sensors`,
  `zeek_ingest_batches`), which is separate from `zeek_ingestion_status` (event counts).
- Render sets `NDR_DB_PATH`, `NDR_ZEEK_LOG_DIR`, `NDR_INGEST_ENABLED`, `NDR_SENSOR_STALE_AFTER_S`.
  `Settings` uses `env_prefix="IDS_"`, so every one of those names needs an explicit
  `AliasChoices(..., "NDR_...")` — without it they are silently ignored and the SQLite file
  lands in the ephemeral container filesystem instead of the mounted disk.
- Serving applies the bundle's tuned operating threshold
  (`malicious_score = 1 - P(BENIGN) >= 0.95`, same rule as
  `src.realtime.training.apply_threshold`), not the raw argmax. Below it the record is
  BENIGN with `raw_label`/`threshold_gated`/`reason` preserved. The synthetic Zeek model
  scores ordinary traffic as `Exploit` at 0.67-0.91, so without the gate most benign flows
  were reported as attacks. `IDS_ZEEK_THRESHOLD` overrides it for experiments.
- Ingest auth is `Depends(require_key_dependency)` on the router, so a bad key returns
  `401 invalid_api_key` before Pydantic body validation (a 422 would leak the schema and
  confuse a misconfigured sensor). Rejections are logged and exposed on the Network sensors
  page (`recent_auth_failures`), never including the presented key.
- Per-record isolation: a malformed record is dead-lettered with its reason and the batch
  still returns 200 with `rejected`/`errors[]`. Batch-level type validation would otherwise
  turn one bad line into a 422 for the whole batch.
- `dry_run: true` normalises and scores but writes nothing; `zeek_forward.py --self-test`
  uses it to prove a deployment (`heartbeat` + one record) before traffic exists.
- `frontend/dist` is committed, so any dashboard change needs `cd frontend && npm run build`
  committed alongside the source, otherwise the deployed bundle keeps the old UI.


## Streamlit demo console (`app/`)

- Entry point `app/streamlit_app.py` (Streamlit Cloud "main file path"). It imports
  `src.serving.predictor`; never re-implement the 78 → 68 preprocessing in `app/`, or the demo
  and the production API will disagree.
- All paths live in `app/services/config.py` and resolve from the repository root, which is also
  inserted into `sys.path` (Streamlit does not add the cwd).
- `models/best_model.joblib`, `models/preprocessor.joblib` and `reports/*` are **committed to git**
  (the app must load without `dvc pull`). `data/processed/` and the raw CSVs stay DVC-only.
- Artefacts were pickled with scikit-learn 1.8.0 and load under 1.9.1, which raises
  `InconsistentVersionWarning`; tests assert predictions on real labelled rows, so the warning is
  cosmetic. `dvc repro` re-pickles with the pinned version.
- Upload limits: `.streamlit/config.toml` (`maxUploadSize = 25`) is Streamlit's own cap;
  `app/services/config.py` (`MAX_UPLOAD_BYTES` 20 MB, `MAX_BATCH_ROWS` 50,000) is the stricter
  app-level check that the tests exercise.
- No external font CDN and no emoji in the chrome: locked-down browsers render the text of an icon
  font (or tofu) instead of the glyph. Use CSS pills (`ui.pill`) and system font stacks.
- `st.navigation` renders its menu at the top of the sidebar, so brand/status blocks written before
  `navigation.run()` appear underneath it; `st.logo()` is the only thing that renders above.
- Deploying: `DEPLOYMENT.md` (Streamlit Cloud, verification commands, troubleshooting table).
  Pre-deployment audit: `DEPLOYMENT_AUDIT.md`.

## Packet-level live sensor (`src/live/`)

- This is a **second** ingestion path, not a replacement for `src/realtime/` (Zeek). Both reuse
  `src/serving/predictor.py`; never add a second prediction implementation.
- Pipeline: `packets.py` → `flows.py` (bidirectional, bounded) → `features.py` (78 CICIDS names) →
  `engine.py` (bounded queue + batched `Predictor.predict_frame`) → `store.py` + `alerts.py` →
  `api.py` → `app/views/live.py`.
- `features.py::FEATURE_ORDER` is asserted equal to `Predictor.feature_order` by
  `tests/test_live_features.py`. A model/preprocessor change must update that test, not the order
  silently.
- `src/live/flows.py` stores only fixed-size statistics, never packet payloads. IAT values are
  microseconds. Zero-duration rates are 0.0, not inf. ICMP is counted but not scored. The flow
  table is bounded and swept under the engine lock; pcap replay sweeps on packet time.
- `data/live/` is ignored. SQLite schema is v3 (session/rollup migration, the
  `live_predictions(is_attack, ts)` index, and `pcap` as a source distinct from live/demo).
- Ops: `python scripts/live_sensor.py --list-interfaces|--probe|--demo|--pcap|--self-test`.
  Live capture needs Npcap (Windows) or CAP_NET_RAW/CAP_NET_ADMIN (Linux). Streamlit Cloud cannot
  capture; it uses demo replay or a remote sensor URL/key from env/`st.secrets`.
- If Scapy has no libpcap (`conf.use_pcap == False`), `capture.py` compiles the common BPF subset
  (`tcp`, `udp`, `ip`, `host`, `port`, `and/or/not`) into a userspace predicate. Do not silently
  capture everything when the expression is unsupported; `FilterParseError` becomes a clear 503.
- Demo rows live in `app/data/demo_flows.csv` (600 real CICIDS rows, 300/300) and are always
  `source=demo`; live and demo views are filtered separately. Never present demo rows as live.
- Commands: `PYTHONPATH=$PWD python -m pytest tests/test_live_*.py -q` (80 tests);
  `PYTHONPATH=$PWD python scripts/live_sensor.py --demo --self-test 10`.
- Docs: `docs/REALTIME_ARCHITECTURE.md`, `..._INSTALLATION.md`, `..._FEATURE_COMPATIBILITY.md`,
  `..._DEPLOYMENT.md`, `..._TROUBLESHOOTING.md`.
