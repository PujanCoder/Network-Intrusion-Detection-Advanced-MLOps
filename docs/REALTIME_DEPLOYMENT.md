# Real-time deployment: local sensor, public dashboard, demo

The system deliberately has two deployment modes because Streamlit Community Cloud cannot see a
visitor's network interface.

## Mode A — local live sensor

Run on the machine that can see the traffic (Windows with Npcap, Linux with CAP_NET_RAW, a mirror
port, or a pcap file).

```bash
# Linux
export NDR_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python scripts/live_sensor.py --interface eth0 --filter "tcp or udp" --host 127.0.0.1 --port 8010
```

```powershell
# Windows PowerShell
$env:NDR_API_KEY = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 48 | % {[char]$_})
python scripts/live_sensor.py --interface "\Device\NPF_{...}" --filter "ip" --host 127.0.0.1 --port 8010
```

The sensor process owns:

* the capture socket;
* the bidirectional flow table and timeouts;
* feature extraction;
* the existing model (`src.serving.predictor`);
* SQLite at `data/live/live.db` (override with `--db` or `NDR_LIVE_DB_PATH`);
* the API at `http://127.0.0.1:8010` by default.

It writes only after a flow is complete. On `Ctrl+C` it stops the source, drains the queue, flushes
the flow table, marks the session stopped and closes SQLite.

### Mode A2 — Zeek local ingestion in the same app

If Zeek is already capturing on the host, the serving app can tail its logs
directly; no separate sensor process or forwarding agent is needed:

```bash
export NDR_API_KEY=...
export ZEEK_LOG_DIR=/opt/zeek/logs/current
export NDR_INGEST_ENABLED=true
PYTHONPATH=$PWD python -m uvicorn src.serving.app:app --host 127.0.0.1 --port 8000
```

```powershell
$env:NDR_API_KEY = "..."
$env:ZEEK_LOG_DIR = "C:\Program Files\Zeek\logs\current"
$env:NDR_INGEST_ENABLED = "true"
$env:PYTHONPATH = (Get-Location).Path
python -m uvicorn src.serving.app:app --host 127.0.0.1 --port 8000
```

Use `ZEEK_CONN_LOG_PATH` to target one exact file. The app accepts JSON or
TSV, starts at the last committed byte offset, ignores partial lines, and
handles rotation plus gzip archives. It stores the event and its prediction in
one transaction, then broadcasts to `/ws/alerts`. Hosted deployments must keep
`NDR_INGEST_ENABLED=false`; `ZEEK_LOG_DIR` alone is enough to auto-start a
local tailer only when the explicit opt-in is not false.

### API authentication

All data and control endpoints require `X-API-Key: <NDR_API_KEY>`. Health is public:

```bash
curl http://127.0.0.1:8010/api/v1/live/health
curl -H "X-API-Key: $NDR_API_KEY" http://127.0.0.1:8010/api/v1/live/status
curl -H "X-API-Key: $NDR_API_KEY" "http://127.0.0.1:8010/api/v1/live/events?limit=20"
```

Without `NDR_API_KEY`, data endpoints fail closed with `503 auth_not_configured`; a wrong key gets
`401 invalid_api_key`. The sensor never logs the presented key.

### API surface

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/live/health` | Public liveness/mode/auth-configured. |
| GET | `/api/v1/live/status` | Counters, rates, queue, predictor, interfaces, platform notes. |
| GET | `/api/v1/live/interfaces` | Interface list for the UI. |
| GET | `/api/v1/live/events` | Paginated events (`source`, `only_attacks`, `label`, `start`, `end`, `q`). |
| GET | `/api/v1/live/events/{flow_uid}` | One flow, including features. |
| GET | `/api/v1/live/alerts` | Paginated incidents (`severity`, `acknowledged`, `source`). |
| POST | `/api/v1/live/alerts/{id}/ack` | Acknowledge/unacknowledge. |
| GET | `/api/v1/live/summary` | Attacks/benign, protocols, top sources/destinations. |
| GET | `/api/v1/live/metrics` | Bucketed flows/attacks plus derived packet/byte rates. |
| GET | `/api/v1/live/sessions` | Capture session history. |
| POST | `/api/v1/live/events/clear` | Delete the displayed source's rows. |
| POST | `/api/v1/live/config` | Update idle/absolute flow timeouts. |
| POST | `/api/v1/live/capture/start` | Start live capture on an interface. |
| POST | `/api/v1/live/capture/stop` | Stop and finalise. |
| POST | `/api/v1/live/capture/restart` | Stop + start with the current interface/filter. |
| POST | `/api/v1/live/demo/start` | Start demo replay. |
| POST | `/api/v1/live/demo/{pause,resume,restart,stop}` | Demo controls. |
| POST | `/api/v1/live/ingest` | Per-record push from another sensor (HTTPS + key). |
| WS | `/ws/live?api_key=...` | Snapshot + live events. |

## Mode B — public dashboard

The public Streamlit app must not require packet capture. It has three safe options:

1. **Demo replay** — real CICIDS2017 rows, labelled DEMONSTRATION MODE.
2. **Remote sensor** — reads an HTTPS sensor API with `NDR_SENSOR_URL` and `NDR_SENSOR_KEY`.
3. **Historical only** — model evaluation, comparison, drift and MLOps pages continue to work from
   the committed artefacts.

### Streamlit Community Cloud secrets

In the app settings:

```toml
NDR_SENSOR_URL = "https://sensor.example.com"
NDR_SENSOR_KEY = "replace-with-a-long-random-value"
```

`app/services/live_service.py` reads the environment first, then `st.secrets`. The key is used by
the Streamlit server and never appears in the browser bundle. The React app is not used for this
path.

### Do not expose the sensor directly

The default bind is `127.0.0.1`. To let a remote dashboard reach it, use one of:

**SSH tunnel** (no public port, good for a laptop):

```bash
ssh -N -L 8010:127.0.0.1:8010 user@sensor-host
# dashboard: NDR_SENSOR_URL=http://127.0.0.1:8010
```

**Caddy with automatic TLS** (small VM with a DNS name):

```caddyfile
sensor.example.com {
    reverse_proxy 127.0.0.1:8010
}
```

**Nginx**:

```nginx
server {
    listen 443 ssl;
    server_name sensor.example.com;
    ssl_certificate     /etc/letsencrypt/live/sensor.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sensor.example.com/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:8010;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 65s;
    }
}
```

The API key is still required. Add IP allow-listing or a VPN if the endpoint is internet-facing.
`RemoteSensorClient` refuses plain HTTP to a non-loopback host unless
`NDR_SENSOR_ALLOW_INSECURE=1` is set explicitly for a lab.

### Push instead of pull

If the sensor is behind NAT and cannot accept a connection, the sensor can POST per-record events
to a hosted deployment of the same API:

```bash
curl -X POST https://dashboard.example.com/api/v1/live/ingest \
  -H "X-API-Key: $NDR_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"sensor_id":"home","events":[{...}]}'
```

`/api/v1/live/ingest` validates each record, stores it once (`UNIQUE flow_uid`), and returns
`inserted`/`duplicates`/`rejected`/`errors[]`. A hosted Streamlit app can then read that database
through its own sensor API. The endpoint is disabled with `allow_ingest=False` if an operator wants
a read-only deployment.

## Demonstration mode

```bash
# sensor API
python scripts/live_sensor.py --demo --demo-rate 4 --host 127.0.0.1 --port 8010

# local Streamlit
python -m streamlit run app/streamlit_app.py
# Live page → Start demo
```

Demo files are real CICIDS2017 rows. `app/data/demo_flows.csv` is a balanced 600-row sample (300
BENIGN / 300 DDoS) taken from `notebooks/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`.
Every row is stored with `source=demo`, `demo=1`, `meta.dataset=CICIDS2017` and
`meta.ip_available=false`, and the page shows
a red DEMONSTRATION MODE banner. Live and demo tables, summaries and charts are filtered separately
so replayed traffic is never presented as your network.

## Offline / fully local

No paid API, cloud service or external AI service is involved:

```bash
python -m streamlit run app/streamlit_app.py       # local dashboard, in-process engine
python scripts/live_sensor.py --pcap file.pcap     # offline pcap, local API
python scripts/live_sensor.py --demo --self-test 20
```

Model files, the demo CSV and all reports are committed, so no DVC pull is needed for the sensor or
the dashboard.

## Measured behaviour (not a production promise)

These numbers were measured in the development container (Linux, Python 3.13, 8 vCPU class, no
libpcap, real loopback capture under root) with the committed RandomForest:

| Measurement | Result | Method |
|---|---|---|
| Real capture on `lo` | 288 packets parsed, 12 TCP flows, 12 BENIGN predictions, 0 parse errors | `LiveEngine.start_capture("lo", "tcp port 18080")` + local HTTP requests |
| Local Zeek ingestion (real capture) | 187 events, 171 scored, 16 unclassified, 0 dead letters, 0 errors | Zeek 9.0.2 on `eth0` in this container, serving app tailing its JSON logs |
| Local Zeek ingestion (benchmark) | 300 records in 4.26 s (~70.5 records/s), 300 scored, 0 errors, ~203 MB RSS | `ZeekIngestionService.ingest_once()` against a temp JSON `conn.log`; includes model inference and SQLite writes |
| Model time per flow | ~6.6 ms average in the loopback run | `summary.avg_latency_ms` after capture |
| Demo benchmark | 117 flows in 1.49 s (~78 flows/s), 0 errors, 0 drops | `python scripts/live_benchmark.py --rows 100 --batch-size 32` |
| Batch model latency | ~3.9 ms/flow mean at batch 32 (max 103 ms first-call warm-up) | `latency.mean_ms` |
| Process memory | ~260 MB RSS with the model and the benchmark DB | benchmark `rss_mb` |
| Single-flow predictor | ~78 ms (`predict` + `predict_proba`) | 50 repetitions on a real flow |
| End-to-end latency | ~80-90 ms at batch 32 | `end_to_end_ms` (queue + inference) |

Re-measure on your hardware:

```bash
python scripts/live_benchmark.py --rows 100 --batch-size 32
python -m pytest tests/test_live_engine.py -q
curl -H "X-API-Key: $NDR_API_KEY" http://127.0.0.1:8010/api/v1/live/status
curl -H "X-API-Key: $NDR_API_KEY" "http://127.0.0.1:8010/api/v1/live/metrics?window_s=900"
```

The status response contains packet/flow counters, queue depth, CPU/RSS (when `psutil` is
installed), prediction latency, and `dropped_packets=null` with an explanation that kernel drop
counters are not observable through portable Scapy. Do not publish a capacity number without
running this on the target host.

## Security checklist

* Bind the sensor to loopback unless a TLS reverse proxy is in front.
* Keep `NDR_API_KEY` in the environment or Streamlit secrets; never commit it.
* Use HTTPS for any non-loopback sensor URL; the client enforces this by default.
* Do not add firewall/IPS actions: the system is passive by design.
* Do not upload captured private traffic to a public dashboard; demo mode uses public research data.
* SQLite is local and excluded from git (`data/live/`).
