"""Paths and small shared helpers for the Streamlit demo app.

Everything resolves from the repository root so the app behaves the same when it
runs locally (``streamlit run app/streamlit_app.py``) and on Streamlit Community
Cloud (process cwd == repository root).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

for entry in (str(ROOT),):
    if entry not in sys.path:
        sys.path.insert(0, entry)

MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "reports"
APP_DATA_DIR = ROOT / "app" / "data"

BEST_MODEL_PATH = MODELS_DIR / "best_model.joblib"
PREPROCESSOR_PATH = MODELS_DIR / "preprocessor.joblib"
SAMPLE_FLOWS_PATH = APP_DATA_DIR / "sample_flows.csv"
DEMO_FLOWS_PATH = APP_DATA_DIR / "demo_flows.csv"
LIVE_DB_PATH = ROOT / "data" / "live" / "live.db"

TRAINING_RESULTS_PATH = REPORTS_DIR / "training_results.json"
EVALUATION_RESULTS_PATH = REPORTS_DIR / "model_evaluation" / "evaluation_results.json"
MODEL_COMPARISON_PATH = REPORTS_DIR / "model_evaluation" / "model_comparison.csv"
DATASET_PROFILE_PATH = REPORTS_DIR / "dataset_profile.json"
DATASET_SUMMARY_PATH = REPORTS_DIR / "dataset_summary.csv"
DRIFT_REPORT_PATH = REPORTS_DIR / "data_drift_report.html"
SERVING_VALIDATION_PATH = REPORTS_DIR / "serving_validation.json"

TARGET_COLUMN = "Label"

# Upload guards. Streamlit's own limit is configured in .streamlit/config.toml
# (server.maxUploadSize = 25); these are the app-level, stricter checks.
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_BATCH_ROWS = 50_000
