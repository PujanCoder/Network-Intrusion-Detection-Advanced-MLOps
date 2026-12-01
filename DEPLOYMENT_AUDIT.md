# Deployment Audit — Streamlit Community Cloud

Written after reading the repository at commit `abc9437`. Every statement below was
checked against the files, not assumed. Where something could not be verified, it says so.

## 1. What the repository actually contains

| Area | Reality |
| --- | --- |
| Batch pipeline | `src/pipelines/pipeline.py`, orchestrated by DVC (`dvc.yaml`, stage `ml_pipeline`): ingest → clean → split → IQR outliers → Evidently drift snapshot → transform → drop constant features → train → evaluate |
| Feature code | `src/features/data_cleaning.py`, `data_preprocessing.py`, `feature_transformation.py`, `transformation_validation.py` |
| Training | `src/models/train_model.py` (Logistic Regression, Decision Tree, Random Forest), `evaluate_model.py`, `tracking.py` (MLflow) |
| Raw data | `data/raw/MachineLearningCSV.dvc` only. The 8 CICIDS2017 CSVs are **not** in the working tree (DVC/DagsHub remote, ~67 MB) |
| Notebook copy | `notebooks/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` — 77 MB, 225 745 rows, 79 columns, real CICIDS2017 DDoS file, git-tracked |
| Models | `models/best_model.joblib` (2.7 MB) and `models/preprocessor.joblib` (11 KB) — **committed to git**, not DVC pointers |
| Reports | `reports/training_results.json`, `reports/model_evaluation/{evaluation_results.json,model_comparison.csv}`, `reports/dataset_profile.json`, `reports/dataset_summary.csv`, `reports/outlier_report.csv`, `reports/data_drift_report.html` (8.1 MB), `reports/serving_validation.json` |
| Real-time platform | `src/realtime/`, `src/serving/` (FastAPI + React, deployed on Render), `src/ingestion/zeek/`, `frontend/` |
| CI | `.github/workflows/ci.yml` (pytest, compile, ruff, docker), `cd.yml`, `deploy-render.yml`, `publish-artifacts.yml` |

Existing tests: 224 passing, 1 skipped (`dvc` binary absent) as of this commit.

## 2. The inference contract (the part that must not be re-implemented)

`models/preprocessor.joblib` is a dict, not a bare transformer:

```text
feature_order   78 names, exact training order      <- the input schema
output_order    78 names after transform             <- column order of transform output
model_features  68 names                             <- subset the estimator was fitted on
preprocessor    ColumnTransformer(power=39, scaler=21, remainder=18)
```

`models/best_model.joblib` is a `RandomForestClassifier` with classes `['BENIGN', 'DDoS']`
(see `reports/training_results.json`: best model Random Forest, validation F1 0.99997).

The correct scoring sequence is therefore:

1. build a frame with exactly the 78 `feature_order` columns,
2. coerce to numeric, replace `±inf` with `NaN`, fill `NaN` with `0.0`
   (`Predictor._sanitise` — the training pipeline used column medians, the bundle does not
   carry them, so this is the documented serving substitute),
3. `preprocessor.transform(...)`,
4. select the 68 `model_features` columns,
5. `model.predict` / `predict_proba`.

**This is already implemented and tested** in `src/serving/predictor.py` (`Predictor`,
`load_predictor`, `predict_flow`), with an artefact smoke test, per-file error reporting and
version hashing. `reports/serving_validation.json` confirms the 78 → 68 contract is
self-consistent. The Streamlit app reuses this module instead of duplicating any of it.

## 3. Deployment blockers found

| # | Blocker | Evidence | Resolution in this work |
| --- | --- | --- | --- |
| 1 | `requirements.txt` is the whole MLOps stack: `mlflow`, `dagshub`, `dvc[s3]`, `evidently`, `matplotlib`, `seaborn`, plus FastAPI/uvicorn. Streamlit Cloud would install ~1.5 GB and is likely to time out or OOM on the free tier | `requirements.txt` | Split: root `requirements.txt` becomes the app runtime; `requirements-pipeline.txt` keeps the full stack and is what Docker/CI install |
| 2 | No Streamlit app, no theme config, no runtime pin | `ls app` → absent | New `app/` package, `.streamlit/config.toml`, `runtime.txt` |
| 3 | Raw dataset absent from the checkout, so nothing may read `data/raw/**` at runtime | `data/raw` holds only `MachineLearningCSV.dvc` | App reads committed report JSON/CSV only; sample flows extracted once from the git-tracked notebook CSV into `app/data/sample_flows.csv` |
| 4 | `reports/data_drift_report.html` is 8.1 MB with embedded Plotly JSON | `ls -la reports` | Parse a compact summary at load time (cached); offer the full HTML as a download rather than inlining 8 MB into the page |
| 5 | Artefacts were pickled with scikit-learn **1.8.0**, `requirements.txt` pins **1.9.1** | `InconsistentVersionWarning` on load | Keep 1.9.1 (matches Docker/CI), verify predictions on real labelled rows, and surface the warning in the UI footer instead of hiding it |
| 6 | `Predictor.predict()` scores one row at a time; batch upload would loop in Python | `predictor.py` | Added `Predictor.predict_frame()` (single transform for the whole frame) used by both the API and the app |
| 7 | Imports must work from the repository root; `src` is not a package installed in `site-packages` | `src/__init__.py`, CI sets `PYTHONPATH` | The app resolves the repo root from `__file__` and inserts it on `sys.path`, and Streamlit Cloud runs from the repo root anyway |
| 8 | Windows assumptions | None found — the code is `pathlib`-based and Linux-only CI (`ubuntu-latest`) | Nothing to change; kept `pathlib` everywhere in the new code |
| 9 | The dependency sets were mutually unsatisfiable: `evidently==0.7.23` requires `plotly<6`, and the app needed a current Plotly | `pip install -r requirements.txt` → `ResolutionImpossible` once both were in one environment | Pinned `plotly==5.24.1` (5.x still supports every chart used); verified with a clean venv install of `requirements-pipeline.txt` |

## 4. Runtime errors to expect (and how they are handled)

* **Artefacts missing or corrupt** — `load_predictor()` returns `(None, reason)`; the app shows
  the reason and a remediation hint instead of crashing (`PredictorUnavailable`).
* **`inf` / `NaN` in uploads** — CICIDS rate columns are infinite when `Flow Duration == 0`.
  The sanitiser already handles this; the app reports how many cells were substituted.
* **Wrong columns** — the app refuses to guess: missing feature columns raise a validation
  error listing them; extra columns are ignored unless named `Label`.
* **Non-numeric cells** — rows that cannot be coerced are reported as invalid and excluded
  from scoring; they are never silently zero-filled in batch mode.
* **Empty CSV / empty file / oversized upload** — explicit errors; uploads are capped at
  20 MB and 50 000 rows.
* **Drift report missing** — the page says so; it never fabricates a drift result.

## 5. Security review

| Concern | Status |
| --- | --- |
| Secrets in repo | None found for the app path. MLflow/DagsHub are only used by training and read tokens from the environment; the app never imports them |
| Unsafe deserialisation | Only the two committed artefacts under `models/` are unpickled (trusted, versioned). **No** user upload is ever deserialised |
| Arbitrary file access | Uploads are parsed from memory (`pandas.read_csv(BytesIO)`); no path taken from user input |
| Resource exhaustion | Upload size, row count and column count are capped before parsing |
| XSS via uploaded content | Uploaded values are rendered through Streamlit widgets and escaped `st.dataframe`/`st.markdown(..., unsafe_allow_html=False)` |
| Credentials for hosting | Streamlit Community Cloud needs none: the repo is public and the artefacts are committed |

## 6. Changes required (implemented in this branch)

1. `app/` — services (`model_loader`, `prediction_service`, `data_service`, `metrics_service`,
   `drift_service`), views (7 sections), shared UI components, dark SOC theme.
2. `Predictor.predict_frame()` in `src/serving/predictor.py` — vectorised scoring, no behaviour
   change for `predict()`.
3. `requirements.txt` (app) + `requirements-pipeline.txt` (full stack), `.streamlit/config.toml`
   (committed; `secrets.toml` was already gitignored), `runtime.txt`.
4. `tests/test_streamlit_app.py` — imports, artefact availability, feature ordering, single and
   batch predictions on real labelled rows, invalid uploads, metrics, drift parsing, and a real
   `streamlit.testing` startup test.
5. `.github/workflows/ci.yml` — new `streamlit` job (install app deps only, `pip check`, run the
   43 app tests, boot the app and poll `/_stcore/health`); existing jobs switched to
   `requirements-pipeline.txt`. `deploy/Dockerfile.serving` follows the same rename.
6. `DEPLOYMENT.md`, README rewrite, `docs/` cross-links.

## 7. Preserved, untouched

`dvc.yaml`, `dvc.lock`, `.dvc/`, `src/pipelines/**`, `src/features/**`, `src/models/**`,
`src/realtime/**`, `src/serving/**` (except the additive `predict_frame`), `src/ingestion/**`,
`frontend/**`, `render.yaml`, `deploy/Dockerfile.serving` (only the requirements filename),
`notebooks/**`, `models/**`, `reports/**`.

## 8. Outcome

| Item | Before | After |
| --- | --- | --- |
| Runnable public surface | none without Docker + API key + sensor | `streamlit run app/streamlit_app.py` |
| App dependency set | n/a | `requirements.txt` installs in a clean venv; 43 app tests pass with it |
| App tests | 0 | 43 |
| Total tests | 224 | 267 passed, 1 skipped |
| CI jobs | 3 | 4 (the new one boots the app) |
| Deployment docs | Render only | `DEPLOYMENT.md` for the free public demo, Render docs unchanged |
