# Real-time packet-level NIDS architecture

This document describes the packet-level sensor added to the repository. It is a **second,
independent ingestion path** next to the existing Zeek path. Nothing in `src/realtime/`,
`src/serving/`, `app/` or the React dashboard was replaced.

## Scope

The sensor captures Ethernet/IP packets, assembles bidirectional transport flows, reconstructs
the CICIDS2017 78-feature vector, calls the **already committed** model through
`src.serving.predictor.Predictor`, stores each result in SQLite and serves it to the dashboard.

It does **not** inspect payloads, block traffic, modify firewall rules, or claim that a model
score proves an attack. Detection is passive.

## Three ingestion paths

```text
 remote Zeek path (unchanged)              local Zeek path                     packet-level path
 ───────────────────────────               ─────────────────                   ─────────────────────────────────
 Zeek conn.log                             Zeek conn.log / other logs          NIC / pcap file
      │                                          │                                    │  Scapy AsyncSniffer or PcapReader
      ▼                                          ▼                                    ▼
 scripts/zeek_forward.py               src/ingestion/zeek/service.py         src/live/packets.py  (PacketInfo)
      │  HTTPS + X-API-Key                       │ tail + checkpoints                  │
      ▼                                          ▼                                    ▼
 src/serving/zeek_predictor.py          src/serving/zeek_store.py             src/live/flows.py  (bidirectional FlowRecord)
      │                                          │ event + detection atomically        │
      ▼                                          ▼                                    ▼
 src/realtime/ + src/serving/soc_store.py   src.serving.app (FastAPI + React)    src/live/features.py  (78 CICIDS features)
      │                                          │                                    │
      ▼                                          │                                    ▼
 src.serving.app (FastAPI + React)                │                              src.serving.predictor.Predictor (78 → 68)
                                                 │                                    │
                                                 │                                    ▼
                                                 │                              src/live/engine.py (bounded queue, batch inference)
                                                 │                                    │
                                                 │                ┌───────────────────┴───────────────────┐
                                                 │                ▼                                       ▼
                                                 │       src/live/store.py (SQLite)              src/live/alerts.py
                                                 │                │                                       │
                                                 │                └───────────────────┬───────────────────┘
                                                 │                                    ▼
                                                 │                         src/live/api.py (HTTP + /ws/live)
                                                 │                                    │
                                                 │                                    ▼
                                                 │                         app/views/live.py (Streamlit SOC page)
                                                 │
                                                 └─ /ws/alerts → React SOC console (Live + Sensors pages)
```

## Module map

| Module | Responsibility |
|---|---|
| `src/ingestion/zeek/service.py` | Local Zeek tailer: JSON/TSV parsing, partial writes, rotation/gzip, atomic event+detection writes, WebSocket publisher, live counters. |
| `src/live/config.py` | Runtime tuning with `NDR_LIVE_*` overrides and safe defaults. |
| `src/live/packets.py` | Scapy packet → `PacketInfo`; interface discovery; capture probe; BPF safety and a userspace filter fallback when libpcap is absent. |
| `src/live/flows.py` | Bidirectional flow key, direction inference, packet/byte/IAT/flag statistics, active-idle, subflow, bulk, timeouts, bounded table. |
| `src/live/features.py` | Exact 78-feature order, formulas, finite-value policy, validation, compatibility report. |
| `src/live/store.py` | SQLite schema, sessions, flows, predictions, alerts, metrics, retention, pagination, thread-safe transactions. |
| `src/live/alerts.py` | Deterministic severity rules and the "decision support, not proof" message. |
| `src/live/capture.py` | `ScapyLiveCapture` and `PcapFileCapture`; failure propagation, no false "running" state. |
| `src/live/demo.py` | Replay of real CICIDS rows through the same event path, labelled `source=demo`. |
| `src/live/engine.py` | Threads, bounded queues, batch inference, counters, sweeper, metrics, graceful shutdown. |
| `src/live/api.py` | `/api/v1/live/*`, `/ws/live`, API-key auth, read-only mode, per-record ingest. |
| `src/live/remote.py` | HTTPS client used by a hosted dashboard to read a sensor. |
| `app/services/live_service.py` | Streamlit bridge and local/remote backend adapters. |
| `app/views/live.py` | Live Monitoring page: status, tables, charts, alerts, controls, demo. |
| `scripts/live_sensor.py` | Start capture, pcap replay or demo, plus the API. |

## Thread model and backpressure

```text
 capture thread ── packet ──► FlowTable (bounded deque + dict)
                                   │ finalised flow
                                   ▼
                         queue.Queue(maxsize=NDR_LIVE_QUEUE_SIZE)
                                   │
                                   ▼
                         live-inference thread (batch of N)
                                   │ predictor.predict_frame
                                   ▼
                         SQLite + in-memory recent deque + subscriber queues
```

* The capture callback only parses and updates the flow table. Model inference never runs on the
  capture thread.
* The inference queue is bounded. When full, the flow is dropped, `dropped_flows` grows and the
  reason is recorded; capture is never blocked.
* Inference is batched (`NDR_LIVE_BATCH_SIZE`, default 16). `latency_ms` is the batch time divided
  by the batch size (model time per flow); `end_to_end_ms` is measured from enqueue to event.
  If the batch call fails, each flow is retried individually so one bad row cannot fail a batch.
* The sweeper finalises idle, closed and over-age flows. Live capture sweeps on a timer; pcap
  replay sweeps every 200 packets using packet time, so offline runs do not depend on wall-clock
  timing.
* The metrics thread writes a counter snapshot every `NDR_LIVE_METRICS_INTERVAL`.
* `stop()` stops the source, drains the queue, joins the threads, flushes the flow table, marks the
  session stopped and closes the store. It does not hold the main lock while joining, so workers
  can publish their final events.

## Flow identity and direction

Key: canonical (`client_ip`, `server_ip`, `client_port`, `server_port`, `protocol`), so packets in
both directions land in one record regardless of arrival order.

* TCP: a SYN without ACK marks the sender as the client; a SYN-ACK marks the sender as the server.
  If capture starts mid-stream, the lower service port wins; otherwise the first packet is the
  client and `Destination Port` is the server port.
* UDP: the lower port is treated as the service port. This matches common client/server traffic but
  is a heuristic for peer-to-peer traffic.
* IPv4 and IPv6 are supported. ICMP is counted as an unsupported transport and is not sent to the
  model, because the model was trained on TCP/UDP flows only.

## Feature reconstruction

`src/live/features.py` owns the 78-name order. `tests/test_live_features.py` asserts it is identical
to `Predictor.feature_order` from the committed `preprocessor.joblib`. The encoder still performs
the existing 78 → 68 transformation; the sensor never re-implements it.

* IAT values are microseconds, matching CICIDS.
* Packet lengths are the IP total length (header + payload), not the Ethernet frame.
* `Flow Bytes/s` and `Flow Packets/s` use 0.0 for zero-duration flows instead of `inf`; the
  predictor's own sanitiser also replaces non-finite values.
* Active/idle periods use a 5 s activity timeout; subflows split at 1 s; bulk transfers use the 1 s
  threshold. These reproduce CICFlowMeter's defaults but are marked **approximate** where
  CICFlowMeter's internal state (especially bulk and subflow counters) cannot be identical.
* See [REALTIME_FEATURE_COMPATIBILITY.md](REALTIME_FEATURE_COMPATIBILITY.md) for every status.

## Event and persistence model

Each finalised flow produces one event with:

`flow_id`, timestamp, source (`live`/`demo`/`pcap`), sensor id, 5-tuple, protocol, packet/byte
counts, duration, features, label, confidence, attack probability, status, error, model
name/version, `latency_ms`, `end_to_end_ms`, severity and alert id where applicable.

SQLite tables:

* `live_sessions` — capture sessions, mode, start/stop, counters.
* `live_flows` — one row per completed flow (5-tuple, counts, duration, features JSON).
* `live_predictions` — one row per prediction (`UNIQUE flow_uid`, so duplicate events cannot be
  inserted twice).
* `live_alerts` — one alert per malicious flow (`UNIQUE alert_uid`), acknowledgement state.
* `live_metrics` — periodic counter snapshots used for the charts.

The schema version is stored in SQLite's `PRAGMA user_version`; an older database is upgraded in
place and a newer one is refused rather than opened unsafely.

Indexes cover time, source, label, attack flag, severity and acknowledgement. Retention is
configurable (`NDR_LIVE_RETENTION_DAYS`, default 7). Connections use WAL, a busy timeout and a
process lock; writes that must be atomic use `transaction()`.

## Alerts

`src/live/alerts.py` maps a scored attack to **CRITICAL** (confidence ≥ 0.90), **HIGH** (≥ 0.75),
**MEDIUM** (≥ 0.50) or **LOW** (otherwise). The alert message always says the classification is decision
support, not proof of an attack, and that no blocking action was taken. There is no firewall or
IDS/IPS response.

## Dashboard and deployment modes

* **Local sensor**: `scripts/live_sensor.py` runs capture, inference, SQLite and the API in one
  process.
* **Local dashboard**: `streamlit run app/streamlit_app.py`; the Live page uses the in-process
  engine (or a remote sensor if configured).
* **Public dashboard**: Streamlit Community Cloud cannot see a visitor's NIC. It runs demo replay,
  or it reads a sensor API over HTTPS (`NDR_SENSOR_URL`, `NDR_SENSOR_KEY`). The key is server-side.
* **Demo**: real CICIDS2017 rows, replayed at a configurable rate, stored with `source=demo` and
  labelled DEMONSTRATION MODE.
* **PCAP replay**: an offline capture file goes through the same parser/flows/features/model and is
  stored with `source=pcap`, separate from both live and demo.
* Live, demo and pcap views are filtered separately and are never mixed.

## Measured behaviour

See `docs/REALTIME_DEPLOYMENT.md` for the measurement method. The repository does not claim a
production throughput figure; the counters on the page are the measurement.

## Known limitations

* Scapy sees only traffic the host can observe (local NIC, mirror/SPAN port, or loopback).
* Encrypted or switched traffic is not visible without a tap; the model uses flow metadata only.
* ICMP and non-TCP/UDP protocols are not scored.
* `Destination Port`, subflow and bulk features are heuristic/approximate; see the compatibility
  document.
* The committed model supports BENIGN and DDoS only, and cross-dataset transfer is weak.
* Kernel/libpcap drop counters are not exposed through portable Scapy; the sensor reports its own
  parse/queue drops instead.
* Two NICs or VLAN-tagged frames may produce separate flow records; there is no flow stitching
  across capture points.
