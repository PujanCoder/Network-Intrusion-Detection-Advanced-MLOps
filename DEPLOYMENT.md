# Deploying the public demo (Streamlit Community Cloud)

This guide takes the repository from `git clone` to a public HTTPS URL that anyone can open. It
covers what the app needs, how to verify it locally before deploying, how to deploy on Streamlit
Community Cloud, the alternatives if you prefer another host, and the troubleshooting table for the
failures that actually happen.

The demo app is `app/streamlit_app.py`. It needs `requirements.txt`, the committed artefacts in
`models/` and `reports/`, and nothing else.

---

## 1. What the deployment must satisfy

| Requirement | How it is satisfied | Verification |
|---|---|---|
| Public HTTPS URL | Streamlit Community Cloud gives `<app>.streamlit.app` | open it in a private window |
| Small dependency set | `requirements.txt` only (Streamlit, Plotly, pandas, numpy, scikit-learn, joblib, PyYAML) | `python -m pip check` in CI |
| Model available at build time | `models/best_model.joblib` and `models/preprocessor.joblib` are committed to git | `git ls-files models` |
| Reports available | `reports/*.json`, `reports/*.csv`, `reports/*.html` are committed | the Overview, Drift and MLOps pages read them |
| No secrets | the app contacts no external API and reads no credential | `grep -r "api_key\|token" app/` |
| No database | the app is stateless; the NDR service owns SQLite | n/a |
| Upload limits | 20 MB / 50,000 rows enforced in `app/services/config.py` | unit tests |
| Reproducible runtime | `runtime.txt` pins Python 3.13; `requirements.txt` pins every package | CI app job |

Nothing in the app writes to disk, so no persistent volume is needed. The only network calls are the
user's own browser loading the page.

---

## 2. Verify locally first

Always run these before pointing a hosting platform at the repository; every failure below is one
you do not want to debug through a build log.

```bash
python -m venv .venv && . .venv/bin/activate
python -m pip install -r requirements.txt

# 1. dependencies are self-consistent
python -m pip check

# 2. artefacts load and the contract holds
python -c "
from src.serving.predictor import load_predictor
p, err = load_predictor()
assert p is not None, err
print(p.estimator, len(p.feature_order), len(p.model_features), p.classes)
"

# 3. app tests (43 tests: artefacts, inference, validation, every page)
python -m pytest tests/test_streamlit_app.py -q

# 4. boot it exactly as the platform will
streamlit run app/streamlit_app.py --server.headless true --server.port 8501
curl -fsS http://127.0.0.1:8501/_stcore/health   # prints: ok
```

Then open <http://localhost:8501> and click through all seven pages. If a page raises, the
`Exception` element shows the traceback and the terminal prints it too.

---

## 3. Streamlit Community Cloud

### 3.1 Prerequisites

* a GitHub account with access to `PujanCoder/Network-Intrusion-Detection-Advanced-MLOps`;
* the repository pushed with `app/`, `models/`, `reports/`, `src/`, `requirements.txt`,
  `runtime.txt` and `.streamlit/config.toml` in the **branch you deploy**;
* no secrets to configure - the app needs none.

### 3.2 Deploy

1. Sign in at <https://share.streamlit.io> with GitHub and authorise the Streamlit app.
2. **Create app** → **Deploy a public app from GitHub**.
3. Fill the form:
   * Repository: `PujanCoder/Network-Intrusion-Detection-Advanced-MLOps`
   * Branch: `main` (or the branch you want to demonstrate)
   * Main file path: `app/streamlit_app.py`
   * Advanced settings → Python version: **3.13** (must match `runtime.txt`)
4. **Deploy**. The first build installs `requirements.txt` (a few minutes), then the app starts.
5. Copy the public URL (`https://<app-name>.streamlit.app`) into the README
   [Live demo](../README.md#live-demo) section.

### 3.3 What "done" looks like

* The Overview page shows `model online · Random Forest`, `dataset profile · 8 files`,
  `drift · not detected`.
* Single flow → **Load DDoS sample** → **Classify flow** returns `DDoS` with confidence 1.0000.
* Batch CSV → upload `app/data/sample_flows.csv` → 20 rows scored, 10 BENIGN / 10 DDoS, accuracy
  100 % on the labelled sample, CSV download works.
* With no user interaction the app makes no outbound request except loading the page.

### 3.4 Updating the deployment

Streamlit Cloud redeploys on every push to the connected branch, so the app is only ever as new as
the branch. To ship a change: merge to that branch, watch the **Manage app** log until it says the
app is running, then reload the URL. If the build fails, the previous version keeps serving - the
platform only swaps in a successful build.

---

## 4. Alternative hosts

| Host | Command / config | Notes |
|---|---|---|
| Local network | `streamlit run app/streamlit_app.py --server.address 0.0.0.0` | fine for a demo, not public |
| Docker | see the block below | any container platform (Cloud Run, Fly, ECS…) |
| Hugging Face Spaces | create a *Streamlit* Space, push the repo, set the app file to `app/streamlit_app.py` | reads `requirements.txt` automatically |
| Render (static web service) | start command `streamlit run app/streamlit_app.py --server.port $PORT --server.address 0.0.0.0` | Render injects `$PORT`; the existing `render.yaml` is for the NDR API, not this app |

Container recipe, if you prefer to control the base image:

```dockerfile
FROM python:3.13-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ ./app/
COPY src/ ./src/
COPY models/ ./models/
COPY reports/ ./reports/
COPY .streamlit/ ./.streamlit/
EXPOSE 8501
CMD ["streamlit", "run", "app/streamlit_app.py", "--server.port", "8501", "--server.address", "0.0.0.0"]
```

---

## 5. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: No module named 'src'` | app started outside the repository root | run from the repo root; `streamlit run app/streamlit_app.py` (the app adds the root to `sys.path` itself) |
| `ModuleNotFoundError: streamlit` / `plotly` | `requirements.txt` not installed by the host | check the host reads `requirements.txt` (Streamlit Cloud does by default) |
| Page shows "model artefacts not found" | `models/*.joblib` missing from the deployed branch | `git ls-files models` - they must be committed, not DVC-only |
| Every metric shows "—" | `reports/*.json` missing | same check for `reports/` |
| `InconsistentVersionWarning` in the log | artefacts pickled with scikit-learn 1.8.0, loaded with 1.9.1 | expected; predictions are tested against labelled rows. Re-run `dvc repro` to re-pickle |
| `ResolutionImpossible: evidently … plotly<6` | someone installed `requirements-pipeline.txt` with plotly 7 | keep `plotly==5.24.1`; the pipeline stack requires `plotly<6` |
| Build succeeds, app shows a blank page | browser cache or the app crashed on first run | hard reload; check **Manage app → logs** |
| Upload rejected: "expects the 78-feature CICIDS2017 schema" | CSV has the wrong header | use `app/data/sample_flows.csv` as the template |
| Upload rejected: "the limit is" | file over 20 MB | split the CSV; the limit is in `app/services/config.py` |
| App sleeps after inactivity | free tier behaviour | open the URL; it wakes in ~30 s |

---

## 6. What is deliberately not deployed

* **The real-time NDR service.** `src.serving` needs a persistent SQLite disk, an `NDR_API_KEY`
  secret and an inbound Zeek forwarder; it lives on Render
  ([`docs/DEPLOY_RENDER.md`](docs/DEPLOY_RENDER.md), [`docs/DEPLOY_SERVING.md`](docs/DEPLOY_SERVING.md)).
* **MLflow and DagsHub.** Tracking requires credentials and a server; the app only reads the
  artefacts and reports those systems produced.
* **MongoDB.** The legacy ingestion path is archived, not deployed.
* **Any live capture.** The container has no network interface to sniff, so the demo never claims
  live traffic.
