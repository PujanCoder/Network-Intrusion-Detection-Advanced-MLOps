# Real-time sensor troubleshooting

Every failure path below produces a typed error and a log line; the UI does not silently show a
working capture when the socket failed. Start with:

```bash
python scripts/live_sensor.py --list-interfaces
python scripts/live_sensor.py --probe --interface <name>
python scripts/live_sensor.py --demo --self-test 5
curl http://127.0.0.1:8010/api/v1/live/health
```

## Symptom table

| Symptom | Likely cause | Check / fix |
|---|---|---|
| Local Zeek mode shows no events | App started before `ZEEK_LOG_DIR` was set, or `NDR_INGEST_ENABLED=false`. | Restart with `ZEEK_LOG_DIR` and `NDR_INGEST_ENABLED=true`; check `/api/v1/health` → `components.zeek_ingestion.running`. |
| `zeek_ingestion.log_file_count=0` | Wrong directory or Zeek writes TSV with unexpected names. | `ls "$ZEEK_LOG_DIR"/conn*.log*`; set `ZEEK_CONN_LOG_PATH` to the exact file if needed. |
| `inserted=0` but `log_file_count>0` | Checkpoint is already at EOF or records are duplicates. | Check `duplicates_skipped`; rotate the file or delete the checkpoint row intentionally. |
| `dead_letters` grows | Partial write, mixed formats, or a non-Zeek line. | Read `ingestion.recent_errors` and the dead-letter rows; the tailer retries the file on the next poll. |
| `permission denied opening <iface>` | Linux lacks CAP_NET_RAW, or Windows Npcap is admin-only. | `sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"` or run the sensor with `sudo`. On Windows, install Npcap without the admin-only restriction or run the sensor as Administrator. |
| `scapy is not installed` | Sensor dependencies not installed. | `python -m pip install -r requirements-pipeline.txt` (includes `scapy==2.6.1`). |
| `interface '...' is not present` | Wrong Scapy name (Windows GUID) or interface down. | Copy the exact `name` from `--list-interfaces`; bring the interface up on Linux. |
| Probe says available but no packets | Filter excludes the traffic, wrong interface, switched network, or capture started after the flow. | Try `--filter "ip"`, generate traffic to this host, and check `packets_captured` in `/api/v1/live/status`. |
| `filter ... needs libpcap` | Scapy is using a raw socket and the expression is outside the userspace subset. | Install libpcap (`sudo apt-get install libpcap0.8`) or use the supported subset: `ip`, `ip6`, `tcp`, `udp`, `icmp`, `arp`, `port N`, `src/dst port N`, `host IP`, `src/dst host IP`, `and`, `or`, `not`. |
| `libpcap is unavailable; applying ... as a userspace filter` | Informational, not an error. | The common subset is evaluated in Python. Install libpcap for kernel BPF and better high-rate performance. |
| Dashboard says "No new network events received." | No completed flows yet, sensor stopped, or the event source filter is the other source. | Check the mode badge and the **Event source** radio. Idle sensors legitimately show this message. |
| Live page says "local live engine could not start" | Streamlit Cloud/read-only environment, missing model, or SQLite path not writable. | Use **Demo replay** or **Remote sensor**. Locally, check `NDR_LIVE_DB_PATH` permissions. |
| Streamlit Cloud shows no capture controls working | Cloud containers cannot see your NIC. | Expected. Use demo, or a local sensor and Remote sensor mode. |
| `503 auth_not_configured` | `NDR_API_KEY`/`IDS_API_KEY` is not set on the sensor. | Set the key before starting the sensor; data endpoints fail closed by design. |
| `401 invalid_api_key` | Wrong key or key not sent. | Send `X-API-Key`; the WebSocket uses `?api_key=`. |
| Remote client refuses `http://` | Non-loopback plain HTTP is blocked. | Use HTTPS, an SSH tunnel, or `NDR_SENSOR_ALLOW_INSECURE=1` for a lab only. |
| Remote sensor unreachable | Wrong URL/port, TLS failure, firewall, sensor not running. | `curl` the health endpoint from the dashboard host; check the reverse proxy and certificate. |
| `database is locked` | Another process holds the SQLite file or a long transaction. | One sensor per DB; use WAL (already enabled), close other tools, and avoid long read transactions. |
| `database schema version ... is newer` | The code is older than the DB. | Update the checkout; do not delete a production DB without exporting it. |
| `demo CSV missing` | Wrong `--demo-csv` or the committed file is absent. | Use `app/data/demo_flows.csv` or set `NDR_LIVE_DEMO_CSV` to a 78-feature CSV with a `Label`/`actual_label` column. |
| Demo starts but no attacks | The model is confident on this sample or the CSV is mostly benign. | Check `summary.labels`; the committed demo is 300/300. |
| Queue fills / `dropped_flows` grows | Inference cannot keep up with capture. | Raise `NDR_LIVE_BATCH_SIZE`, lower the BPF scope (e.g. one subnet/port), increase `NDR_LIVE_QUEUE_SIZE`, or use a faster host. Drops are counted, not hidden. |
| High `end_to_end_ms` | Batch waits for more rows or the model is slow. | Lower `NDR_LIVE_BATCH_SIZE` for latency, raise it for throughput; measure with `/api/v1/live/metrics`. |
| CPU or memory climbs | Flow table or event tables unbounded. | Flow table is bounded by `NDR_LIVE_MAX_FLOWS`; retention is `NDR_LIVE_RETENTION_DAYS`; run `store.cleanup()`. |
| Events show `status=error` | Feature validation or model failure. | Read the `error` column; a contract failure means the artifact/order changed. Run `pytest tests/test_live_features.py`. |
| `InconsistentVersionWarning` | Artefacts pickled with scikit-learn 1.8.0, running 1.9.1. | Cosmetic; tests assert real predictions. Re-pickle with the pinned version only if you intend to retrain. |
| Port 8010 already in use | Another sensor/process. | `--port 8011` or stop the old process by PID. |
| Windows interface names look like GUIDs | Npcap naming. | Use the exact `\Device\NPF_{...}` string from `--list-interfaces`. |
| Npcap asks to reboot | Driver installation. | Reboot, then reopen PowerShell and rerun `--probe`. |

## Diagnose in three commands

```bash
# 1. Is the environment capable?
python scripts/live_sensor.py --probe --interface <iface>

# 2. Does the whole pipeline work without a NIC?
python scripts/live_sensor.py --demo --self-test 5

# 3. Is the API alive and authorised?
curl http://127.0.0.1:8010/api/v1/live/health
curl -H "X-API-Key: $NDR_API_KEY" http://127.0.0.1:8010/api/v1/live/status
```

If (1) fails, the message is the platform remediation. If (1) succeeds but (2) fails, inspect the
traceback; the demo path needs no privileges. If (3) returns 401/503, the key is the problem.

## Log locations

* Sensor: stdout/stderr from `scripts/live_sensor.py` (`--log-level DEBUG` for packet-level detail).
* Streamlit: the terminal running `streamlit run app/streamlit_app.py`.
* SQLite: `data/live/live.db` (ignored by git); inspect with
  `sqlite3 data/live/live.db "select flow_uid,label,confidence,ts from live_flows join live_predictions using(flow_uid) order by ts desc limit 5;"`.
* System health: `GET /api/v1/live/status` includes `store`, `queue`, `predictor`, `platform`,
  `dropped_packets_note`, `errors`.

## What is intentionally not supported

* Firewall blocking, IPS actions, packet injection.
* Payload inspection or malware detection.
* ICMP/ARP scoring (they are counted but not sent to the CICIDS model).
* Capturing another machine's traffic without a mirror/SPAN port or a tap.
* Claiming kernel packet drops when portable Scapy cannot read them.
