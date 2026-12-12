# Real-time sensor installation

Two pieces can run separately:

1. **sensor** — packet capture, flow assembly, features, model, SQLite, API.
2. **dashboard** — Streamlit console; it uses the in-process sensor locally or reads a remote
   sensor over HTTPS.

The demo replay and the public Streamlit deployment need **no capture permission**. Only the sensor
on a real interface needs it.

---

## 1. Common Python setup

Python 3.13 is what the repository is tested with. From the repository root:

```bash
python -m venv .venv
```

Linux/macOS:

```bash
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-pipeline.txt
```

Windows PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-pipeline.txt
```

`requirements-pipeline.txt` includes `requirements.txt` and adds FastAPI, Uvicorn, Scapy,
pydantic-settings, pytest and the MLOps stack. On Streamlit Community Cloud only
`requirements.txt` is installed; that is enough for demo mode, not for capture.

Verify the model contract before starting capture:

```bash
python -c "from src.serving.predictor import load_predictor; p,e=load_predictor(); print(p and (p.estimator, p.classes, p.feature_order[:3]))"
```

Expected classes: `['BENIGN', 'DDoS']`. The `InconsistentVersionWarning` from scikit-learn is
cosmetic: the artefacts were pickled with 1.8.0 and load under 1.9.1; tests assert real predictions.

### 1.1 Local Zeek ingestion (recommended when Zeek is already running)

This path needs no Scapy and no Npcap: Zeek does the capture and the serving
app tails its logs. It is the simplest private deployment.

Linux:

```bash
export NDR_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export ZEEK_LOG_DIR=/opt/zeek/logs/current
export NDR_INGEST_ENABLED=true
PYTHONPATH=$PWD python -m uvicorn src.serving.app:app --host 127.0.0.1 --port 8000
```

Windows PowerShell (run Zeek in WSL2, a Linux VM, or a dedicated Linux box;
native Windows Zeek builds are not the supported path):

```powershell
$env:NDR_API_KEY = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 48 | % {[char]$_})
$env:ZEEK_LOG_DIR = "\\wsl$\Ubuntu\opt\zeek\logs\current"
$env:NDR_INGEST_ENABLED = "true"
$env:PYTHONPATH = (Get-Location).Path
python -m uvicorn src.serving.app:app --host 127.0.0.1 --port 8000
```

If Zeek writes one exact file, set `ZEEK_CONN_LOG_PATH` instead. The tailer
supports JSON and TSV, partial lines, rotation and gzip archives, and resumes
from a committed byte offset. Do not point it at a directory that contains
unrelated files; only `conn`, `dns`, `http`, `ssl`/`tls`, `files` and `notice`
names are selected.

---

## 2. Windows

### 2.1 Npcap

Scapy uses Npcap on Windows. Install it once from <https://npcap.com/> (installer) or:

```powershell
winget install --id Npcap.Npcap -e
```

During setup:

* enable **Install Npcap in WinPcap API-compatible Mode** (required by Scapy);
* if you want a non-elevated sensor, leave the "Restrict Npcap driver's access to Administrators
  only" option unchecked; otherwise run the sensor from an elevated PowerShell;
* no reboot is normally needed, but close and reopen the shell after installation.

### 2.2 Find the interface

```powershell
python scripts/live_sensor.py --list-interfaces
python scripts/live_benchmark.py --rows 100 --batch-size 32   # optional: measure this host
```

Scapy usually reports Windows interfaces as `\Device\NPF_{GUID}` plus a friendly description.
Use the **exact** `name` value, for example:

```powershell
python scripts/live_sensor.py --probe --interface "\Device\NPF_{...}"
```

`"available": true` means the capture socket opened. A false value includes the exact remediation.

### 2.3 Start the sensor

Choose a long random key and keep it only in the environment/secret store:

```powershell
$env:NDR_API_KEY = "replace-with-a-long-random-value"
python scripts/live_sensor.py --interface "\Device\NPF_{...}" --filter "tcp or udp" --host 127.0.0.1 --port 8010
```

The API binds to loopback by default; no Windows Firewall rule is created. Do not expose this port
to the internet directly. If you need remote access, put it behind a TLS tunnel or reverse proxy
(see `docs/REALTIME_DEPLOYMENT.md`).

### 2.4 Start the dashboard

Local in-process mode (the sensor must be able to capture in the same shell; run as Administrator
only if Npcap is restricted):

```powershell
$env:NDR_API_KEY = "replace-with-a-long-random-value"
python -m streamlit run app/streamlit_app.py
```

Point the dashboard at the separate sensor process instead:

```powershell
$env:NDR_SENSOR_URL = "http://127.0.0.1:8010"
$env:NDR_SENSOR_KEY = "replace-with-a-long-random-value"
python -m streamlit run app/streamlit_app.py
```

Then open the **Live** page, choose **Remote sensor**, and use the connection panel.

### 2.5 Demo on Windows (no Npcap needed)

```powershell
python scripts/live_sensor.py --demo --demo-rate 4 --host 127.0.0.1 --port 8010
```

Or start the dashboard and press **Start demo** on the Live page.

---

## 3. Linux

### 3.1 libpcap and permissions

```bash
sudo apt-get update
sudo apt-get install -y libpcap0.8
```

Capture needs `CAP_NET_RAW` (and `CAP_NET_ADMIN` for promiscuous mode). Prefer a capability on the
virtualenv interpreter over running the whole dashboard as root:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"
```

If `setcap` is not available or not permitted, run only the sensor with `sudo`:

```bash
sudo -E env PATH="$PATH" PYTHONPATH="$PWD" .venv/bin/python scripts/live_sensor.py ...
```

Be aware that `setcap` gives that interpreter broad packet privileges; keep the venv dedicated to
this project. Do not set the capability on a system-wide Python used for unrelated work.

### 3.2 Find the interface and probe

```bash
ip link show
python scripts/live_sensor.py --list-interfaces
python scripts/live_sensor.py --probe --interface eth0
```

### 3.3 Start the sensor

```bash
export NDR_API_KEY="replace-with-a-long-random-value"
python scripts/live_sensor.py --interface eth0 --filter "tcp or udp" --host 127.0.0.1 --port 8010
```

If libpcap is present, the BPF filter runs in the kernel. If it is absent, the sensor compiles the
common subset (`tcp`, `udp`, `ip`, `host`, `port`, `and`, `or`, `not`) into a userspace predicate.
An unsupported expression is rejected rather than silently capturing everything.

### 3.4 Start the dashboard

In another shell:

```bash
export NDR_SENSOR_URL="http://127.0.0.1:8010"
export NDR_SENSOR_KEY="replace-with-a-long-random-value"
python -m streamlit run app/streamlit_app.py
```

Or use the in-process local engine without the API:

```bash
python -m streamlit run app/streamlit_app.py
```

### 3.5 Demo on Linux

```bash
python scripts/live_sensor.py --demo --demo-rate 4 --host 127.0.0.1 --port 8010
```

---

## 4. Streamlit Community Cloud

The cloud container cannot see your NIC. Deploy with `requirements.txt` and:

* use **Demo replay** on the Live page; it reads the committed `app/data/demo_flows.csv`;
* or configure a sensor URL/key in Streamlit secrets and use **Remote sensor**.

`requirements.txt` intentionally does not install Scapy. The Live page detects the missing capture
dependency and says so; it does not pretend capture works.

Secrets (Streamlit Cloud → App → Settings → Secrets):

```toml
NDR_SENSOR_URL = "https://sensor.example.com"
NDR_SENSOR_KEY = "replace-with-a-long-random-value"
```

`app/services/live_service.py` reads the environment first, then `st.secrets`. The key is used by
the Streamlit server only and never written into the browser bundle.

---

## 5. Offline / pcap mode

No capture permission is needed to replay a pcap through the same parser, flows, features and model:

```bash
python scripts/live_sensor.py --pcap capture.pcap --no-api
```

or write results to SQLite while the API runs:

```bash
NDR_API_KEY=dev-key python scripts/live_sensor.py --pcap capture.pcap --port 8010
```

---

## 6. Verification checklist

```bash
# 1. interfaces
python scripts/live_sensor.py --list-interfaces

# 2. permission / driver
python scripts/live_sensor.py --probe --interface eth0          # Linux
python scripts/live_sensor.py --probe --interface "\Device\NPF_{...}"  # Windows

# 3. end-to-end without a live network (real CICIDS rows)
python scripts/live_sensor.py --demo --demo-rate 20 --self-test 10

# 4. API health (public, no key)
curl http://127.0.0.1:8010/api/v1/live/health

# 5. authenticated status
curl -H "X-API-Key: $NDR_API_KEY" http://127.0.0.1:8010/api/v1/live/status

# 6. authenticated events
curl -H "X-API-Key: $NDR_API_KEY" "http://127.0.0.1:8010/api/v1/live/events?limit=5"
```

`--self-test` exits after the requested number of classified flows and prints the counters and
summary. It is the quickest proof that packet → flow → features → model → SQLite works.
