# Zeek Ingestion Runbook (local sensor or remote sensor → platform)

This is the operational guide for getting **real network events** into the
platform. Read the symptom table first if something is already broken.

## Two supported modes

**Mode A — local platform + local Zeek (no forwarding).** Run the platform on
the same machine as Zeek and point it at the live log directory. The platform
tails the logs itself, scores each record, stores it in SQLite and broadcasts
it over the existing WebSocket:

```
Zeek ──conn.log / dns.log / ...──► src.ingestion.zeek.service
        └─► normalise ─► SQLite ─► Zeek model ─► WebSocket ─► dashboard
```

This is the mode to use for a private home/lab network. Nothing leaves the
machine. Start it with:

```bash
export NDR_API_KEY=...                 # required for dashboard login
export ZEEK_LOG_DIR=/opt/zeek/logs/current
export NDR_INGEST_ENABLED=true         # explicit local opt-in
python -m uvicorn src.serving.app:app --host 127.0.0.1 --port 8000
```

`ZEEK_CONN_LOG_PATH` can point at one exact file instead of a directory. The
tailer accepts JSON and TSV, handles partial writes, rotation (including
gzip archives) and restart offsets. If `ZEEK_LOG_DIR` is set and
`NDR_INGEST_ENABLED` is not explicitly false, the local tailer starts
automatically. Hosted deployments must keep `NDR_INGEST_ENABLED=false`.

**Mode B — remote sensor → hosted platform.** The hosted service (Render, or
any container you deploy) has **no access to your network** and no Zeek
process, so a small agent on the capture host posts the logs over HTTPS.

```
Zeek (sensor host) ──conn.log (JSON)──► scripts/zeek_forward.py ──HTTPS──►
  POST /api/v1/zeek/sensors/heartbeat
  POST /api/v1/zeek/ingest/records
        └─► normalise ─► SQLite ─► Zeek model ─► WebSocket ─► dashboard
```

The server does the normalisation, feature extraction, scoring and storage. The
agent only tails logs and posts them, so a bad deployment of the agent cannot
corrupt the pipeline.

## 1. Make Zeek write JSON

`conn.log` is read either as JSON or as TSV, but JSON is the supported path:

```bash
echo 'redef LogAscii::use_json = T;' >> /opt/zeek/share/zeek/site/local.zeek
zeekctl deploy
```

Only `conn.log` carries the 23 flow features the Zeek model needs. Other log
types (`dns`, `http`, `ssl`, `files`, `notice`) are stored and marked
`unclassified` on purpose — they are evidence, not model input.

## 2. Configure the agent

Environment variables (never commit the key):

| Variable | Meaning |
| --- | --- |
| `NDR_API_KEY` | Same value as the service's `NDR_API_KEY` / `IDS_API_KEY` |
| `NDR_SENSOR_ID` | Optional; defaults to the hostname |

## 3. Prove the path before tailing (`--self-test`)

```bash
export NDR_API_KEY=...            # the key the deployment uses
python scripts/zeek_forward.py \
  --url https://YOUR-SERVICE.onrender.com \
  --log-dir /opt/zeek/logs/current \
  --self-test
```

`--self-test` does two things and exits:

1. `POST /api/v1/zeek/sensors/heartbeat` — registers the sensor and prints the
   server's stale threshold.
2. `POST /api/v1/zeek/ingest/records` with `dry_run: true` — the server
   normalises and **scores** one real record without storing anything.

Expected output:

```
INFO heartbeat accepted: sensor=edge-01 heartbeats=1 server_stale_after=300s
INFO validation: received=1 inserted=0 scored=1 unclassified=0 rejected=0
INFO self-test PASSED: the deployment accepts, normalises and scores your Zeek records
```

If step 2 reports `rejected=1`, the payload is wrong for this deployment — the
error text says which field failed. Nothing was stored.

## 4. Run it for real

```bash
python scripts/zeek_forward.py \
  --url https://YOUR-SERVICE.onrender.com \
  --log-dir /opt/zeek/logs/current \
  --log-types conn,dns,http,ssl,files,notice \
  --follow --interval 2 --heartbeat 30
```

Behaviour worth knowing:

* **Offsets are persisted** (`~/.ndr-forward-state.json`, `--state`), including
  the file inode, so a restart resumes mid-file and **Zeek log rotation**
  (new inode) restarts that file from its beginning instead of skipping it.
* **Heartbeats every 30 s** prove the agent is alive even when the network is
  quiet; that is what turns a sensor from `offline` into `degraded`
  ("agent alive, no traffic yet") instead of looking dead.
* **Retries** cover 429/5xx and network errors with exponential backoff; 400/401/
  403/404/422 are fatal and stop the loop with an explanatory message.
* **HTTPS is required** for non-loopback URLs (`--insecure` is for labs only; it
  also accepts plain HTTP).

### systemd unit

```ini
[Unit]
Description=NDR Zeek forwarder
After=network-online.target zeek.service

[Service]
EnvironmentFile=/etc/ndr/sensor.env      # NDR_API_KEY=...
ExecStart=/opt/ndr/.venv/bin/python /opt/ndr/scripts/zeek_forward.py \
  --url https://YOUR-SERVICE.onrender.com \
  --log-dir /opt/zeek/logs/current \
  --log-types conn,dns,http,ssl,files,notice \
  --follow
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

## 5. Verify from the API

```bash
curl -s -H "X-API-Key: $NDR_API_KEY" \
  https://YOUR-SERVICE.onrender.com/api/v1/zeek/ingest/status | jq
```

That endpoint returns measurements, not assumptions:

| Field | Meaning |
| --- | --- |
| `counts.total` / `counts.scored` | Stored events / events the model scored |
| `registry.sensors` | Agents that ever heartbeated or pushed |
| `registry.rejected` | Records rejected (sum across sensors) |
| `sensors[].status` | `online` (events landing), `degraded` (heartbeat only), `offline` (silent past the threshold) |
| `batches[]` | Last 10 batches with insert/duplicate/scored/rejected and duration |
| `auth_failures[]` | Recent rejected API keys (never the key itself) |
| `hints[]` | Actionable next step, derived from the fields above |

## Endpoints

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| POST | `/api/v1/zeek/sensors/heartbeat` | `X-API-Key` | Register/refresh a sensor |
| POST | `/api/v1/zeek/ingest/records` | `X-API-Key` | Raw Zeek records (`dry_run` validates + scores only) |
| POST | `/api/v1/zeek/ingest/events` | `X-API-Key` | Pre-normalised envelopes (`dry_run` supported) |
| POST | `/api/v1/zeek/ingest/dir` | `X-API-Key` | One-shot directory ingest (local deployments only) |
| GET | `/api/v1/zeek/ingest/status` | `X-API-Key` | Diagnostics above |
| GET | `/api/v1/zeek/status` | `X-API-Key` | Store counts, registry totals, model state |
| GET | `/api/v1/sensors` | session cookie | What the Network sensors page reads |

The old prototype path `POST /api/ingest/zeek` **no longer exists**; agents and
scripts that still use it get `410 endpoint_moved` with the replacement calls.

Authentication is a dependency, so it runs **before** body validation:
an unauthenticated request gets `401 invalid_api_key` even if the payload is
malformed, and the rejection appears in the Sensors page under "Authentication
failures" and in the hosting log (`auth rejected: ...`).

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Local dashboard stays empty, `zeek_ingestion.running=false` | No `ZEEK_LOG_DIR`/`ZEEK_CONN_LOG_PATH`, or `NDR_INGEST_ENABLED=false` | Restart the app with `ZEEK_LOG_DIR` set and `NDR_INGEST_ENABLED=true` |
| Local tailer running but `log_file_count=0` | Zeek writes somewhere else, or uses non-JSON names | Point `ZEEK_LOG_DIR` at the live log directory; verify with `ls "$ZEEK_LOG_DIR"/conn*.log*` |
| Local tailer reads the file but `inserted=0` | Checkpoint is already at EOF, or records are duplicates | Check `duplicates_skipped`; rotate/replace the log or delete the checkpoint row intentionally |
| `parser` says `json+tsv` but records are dead-lettered | Mixed/partial write or a non-Zeek line | Check `/api/v1/zeek/status` → `ingestion.recent_errors`; the raw line is stored in dead letters |
| Dashboard: "No sensor has ever contacted this deployment" | No agent has heartbeated | Start the agent (step 4); run `--self-test` first |
| Sensor shows `degraded` forever | Agent alive, no records sent | Check Zeek writes JSON, `--log-dir` points at the *live* logs, and `--log-types` includes `conn` |
| Agent exits with `401 invalid_api_key` | Key mismatch | Compare `NDR_API_KEY` in Render with the agent's environment |
| Agent exits with `404` | Wrong URL or old endpoint | Use the service root URL; the agent appends the `/api/v1/...` paths |
| `422` with `log_dir not allowed` | `/ingest/dir` used from a remote host | Use `/ingest/records`; `/ingest/dir` only reads allowed local roots |
| Events stored, `scored=0` | Non-`conn` log types only | Expected: `dns/http/ssl/files/notice` are unclassified evidence |
| `0/0` sensors everywhere right after deploy | Fresh SQLite (no disk) or a new disk | Free Render instances lose the DB on restart; attach a disk and set `NDR_DB_PATH` |
| Every event is an "attack" | Old behaviour: raw argmax was treated as an attack | Fixed — the bundle's tuned threshold (0.95) is applied; below it the flow is BENIGN with the raw label kept |

## The model is experimental

`models/zeek/zeek_model.joblib` was trained on a small synthetic dataset. Its
labels are not trustworthy enough for blocking decisions. The dashboard marks it
`ZEEK EXP` and the Attacks page shows the model banner. Publishing a model
trained on UNSW-NB15/CICIDS-derived Zeek flows replaces the artefact without code
changes (see `docs/MODEL_MONITORING.md`).
