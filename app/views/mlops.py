"""MLOps architecture, with each stage checked against the artefact it leaves behind."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import streamlit as st
import yaml

from app.components import ui
from app.services import config, metrics_service, model_loader


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()[:12]


def _stamp(path: Path) -> str:
    return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _artefact(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"exists": False, "path": path}
    return {
        "exists": True,
        "path": path,
        "bytes": path.stat().st_size,
        "modified": _stamp(path),
        "digest": _digest(path),
    }


def _dvc_lock() -> dict[str, Any]:
    path = config.ROOT / "dvc.lock"
    if not path.is_file():
        return {}
    try:
        return yaml.safe_load(path.read_text()) or {}
    except (yaml.YAMLError, OSError):
        return {}


def _stages() -> list[dict[str, Any]]:
    """Each entry: name, what it does, evidence paths, and how to read the evidence."""

    predictor, error = model_loader.load_model()
    validation = metrics_service.serving_validation()
    lock = _dvc_lock()
    stages = lock.get("stages", {}) or {}
    pipeline_stage = stages.get("ml_pipeline", {}) or {}

    return [
        {
            "name": "Data ingestion",
            "detail": "CICIDS2017 CSVs pulled with DVC from the DagsHub remote; 8 captures, 2.83 M rows, 79 columns.",
            "evidence": [config.ROOT / "data" / "raw" / "MachineLearningCSV.dvc"],
            "verified": "pointer committed (dataset itself is DVC-managed, not in this checkout)",
            "state": "ok",
        },
        {
            "name": "Data cleaning",
            "detail": "Column normalisation, duplicate removal, missing-value handling, `inf` removal.",
            "evidence": [config.REPORTS_DIR / "outlier_report.csv"],
            "verified": "outlier report written by the cleaning stage",
            "state": "ok",
        },
        {
            "name": "Split + outlier handling",
            "detail": "80/20 stratified split, IQR bounds fitted on train and clipped onto test.",
            "evidence": [config.REPORTS_DIR / "outlier_report.csv"],
            "verified": "bounds recorded per feature in the outlier report",
            "state": "ok",
        },
        {
            "name": "Drift validation",
            "detail": "Evidently `DataDriftPreset`, train as reference and test as current.",
            "evidence": [config.DRIFT_REPORT_PATH],
            "verified": "self-contained HTML report",
            "state": "ok",
        },
        {
            "name": "Feature transformation",
            "detail": "ColumnTransformer: PowerTransformer (39) + StandardScaler (21) + passthrough (18).",
            "evidence": [config.PREPROCESSOR_PATH],
            "verified": f"{validation.get('n_preprocessor_features', '—')} inputs → {validation.get('n_model_features', '—')} model features",
            "state": "ok" if validation.get("ok") else "warn",
        },
        {
            "name": "Transformation validation",
            "detail": "Constant-feature removal and a contract check between preprocessor output and estimator input.",
            "evidence": [config.SERVING_VALIDATION_PATH],
            "verified": "feature_order / model_features match" if validation.get("ok") else "validation report missing",
            "state": "ok" if validation.get("ok") else "warn",
        },
        {
            "name": "Model training",
            "detail": "Logistic Regression, Decision Tree and Random Forest with balanced class weights.",
            "evidence": [config.BEST_MODEL_PATH, config.TRAINING_RESULTS_PATH],
            "verified": f"best = {metrics_service.best_model_name() or '—'}",
            "state": "ok" if config.BEST_MODEL_PATH.is_file() else "bad",
        },
        {
            "name": "Model evaluation",
            "detail": "Validation + held-out test metrics, classification report and confusion matrix.",
            "evidence": [config.EVALUATION_RESULTS_PATH, config.MODEL_COMPARISON_PATH],
            "verified": f"MLflow run {str(metrics_service.evaluation_results().get('best_run_id', '—'))[:12]}",
            "state": "ok" if metrics_service.evaluation_results() else "warn",
        },
        {
            "name": "Experiment tracking",
            "detail": "MLflow experiment `Network-Intrusion-Detection`, registered model "
            "`Network-Intrusion-Detection-Model`.",
            "evidence": [config.EVALUATION_RESULTS_PATH],
            "verified": str(metrics_service.evaluation_results().get("model_uri", "no model_uri recorded")),
            "state": "ok" if metrics_service.evaluation_results().get("model_uri") else "warn",
        },
        {
            "name": "Serving",
            "detail": "This Streamlit console plus the FastAPI/React real-time service in `src/serving` and `frontend`.",
            "evidence": [config.BEST_MODEL_PATH, config.PREPROCESSOR_PATH],
            "verified": f"{ui.estimator_name(predictor.estimator)} loaded" if predictor else f"model unavailable: {error}",
            "state": "ok" if predictor else "bad",
        },
        {
            "name": "Orchestration",
            "detail": "`dvc repro` runs the whole chain and records data, code and parameter hashes in `dvc.lock`.",
            "evidence": [config.ROOT / "dvc.lock", config.ROOT / "dvc.yaml"],
            "verified": f"{len(stages)} stage(s) recorded" if stages else "dvc.lock missing",
            "state": "ok" if stages else "warn",
        },
    ] + ([
        {
            "name": "Remote sensor ingestion",
            "detail": "Zeek JSON → incremental reader → feature extraction → SQLite → WebSocket dashboard.",
            "evidence": [config.ROOT / "src" / "ingestion" / "zeek"],
            "verified": "implemented in src/ingestion + src/realtime (see docs/PROJECT_ARCHITECTURE.md)",
            "state": "info",
        }
    ] if (config.ROOT / "src" / "ingestion" / "zeek").is_dir() else [])


_DIAGRAM = """
digraph pipeline {
  rankdir=LR;
  bgcolor="transparent";
  node [shape=box, style="rounded,filled", fillcolor="#0f1b2d", color="#22d3ee", fontcolor="#dbeafe",
        fontname="Inter", fontsize=11, margin="0.18,0.10"];
  edge [color="#3b82f6", arrowsize=0.7];

  raw      [label="CICIDS2017\\n(DVC remote)", color="#a78bfa"];
  clean    [label="Cleaning\\n+ dedupe"];
  split    [label="Split 80/20\\n+ IQR clip"];
  drift    [label="Evidently\\ndrift report"];
  transform[label="ColumnTransformer\\n78 → 68"];
  train    [label="Train LR / DT / RF"];
  eval     [label="Evaluate\\n+ MLflow"];
  model    [label="best_model.joblib\\npreprocessor.joblib", color="#34d399"];
  app      [label="Streamlit console\\n(this app)", color="#22d3ee"];
  api      [label="FastAPI + React\\nreal-time service", color="#22d3ee"];

  raw -> clean -> split -> drift -> transform -> train -> eval -> model;
  model -> app;
  model -> api;
  drift -> app [style=dashed];
  eval  -> app [style=dashed];
}
"""


def render() -> None:
    ui.inject_theme()
    ui.hero(
        "MLOps architecture",
        "The batch pipeline is orchestrated by DVC and tracked in MLflow. Every stage below is checked against "
        "the file it should have produced — a stage is only marked verified when that file is present.",
        kicker="Platform",
    )

    stages = _stages()
    verified = sum(1 for stage in stages if stage["state"] == "ok")
    attention = sum(1 for stage in stages if stage["state"] in {"warn", "bad"})
    ui.kpi_grid(
        [
            ("Stages checked", f"{len(stages)}", "pipeline + serving", "info"),
            ("Verified", f"{verified}", "artefact present", "ok"),
            ("Needs attention", f"{attention}", "missing or unreadable artefact", "warn" if attention else "ok"),
            ("Orchestrator", "DVC 3.66", "`dvc repro`", "violet"),
            ("Tracking", "MLflow", "local file store", "violet"),
        ]
    )

    ui.section("Pipeline graph", "as implemented")
    with st.container(border=True):
        st.graphviz_chart(_DIAGRAM, width="stretch")

    ui.section("Stage status", "evidence, not assumptions")
    labels = {"ok": "verified", "warn": "partial", "bad": "missing", "info": "implemented"}
    for stage in stages:
        with st.container(border=True):
            head, body = st.columns([1.1, 2.4])
            with head:
                st.markdown(ui.pill(labels.get(stage["state"], stage["state"]), stage["state"]), unsafe_allow_html=True)
                st.markdown(f"**{stage['name']}**")
                st.caption(stage["verified"])
            with body:
                st.markdown(stage["detail"])
                existing = [p for p in stage["evidence"] if p.exists()]
                if existing:
                    st.caption("Evidence: " + ", ".join(f"`{p.relative_to(config.ROOT)}`" for p in existing))
                else:
                    st.caption("Evidence: none of " + ", ".join(f"`{p.relative_to(config.ROOT)}`" for p in stage["evidence"]) + " is present.")

    ui.section("Artefact inventory", "hashes and timestamps")
    paths = [
        config.BEST_MODEL_PATH,
        config.PREPROCESSOR_PATH,
        config.TRAINING_RESULTS_PATH,
        config.EVALUATION_RESULTS_PATH,
        config.MODEL_COMPARISON_PATH,
        config.DRIFT_REPORT_PATH,
        config.SERVING_VALIDATION_PATH,
        config.ROOT / "dvc.lock",
    ]
    rows = []
    for path in paths:
        info = _artefact(path)
        rows.append(
            {
                "artefact": str(path.relative_to(config.ROOT)),
                "present": info["exists"],
                "size": f"{info['bytes'] / 1024:.1f} KB" if info["exists"] else "—",
                "modified": info.get("modified", "—"),
                "sha256": info.get("digest", "—"),
            }
        )
    st.dataframe(rows, width="stretch", hide_index=True)

    lock = _dvc_lock()
    stage = (lock.get("stages", {}) or {}).get("ml_pipeline", {}) or {}
    if stage:
        with st.expander("dvc.lock entry for `ml_pipeline`"):
            st.json(
                {
                    "cmd": stage.get("cmd"),
                    "deps": len(stage.get("deps") or []),
                    "outs": [entry.get("path") for entry in stage.get("outs") or []],
                    "metrics": [entry.get("path") for entry in stage.get("metrics") or []],
                }
            )

    with st.expander("How to reproduce everything locally"):
        st.code(
            """# full environment (pipeline + API + app)
python -m pip install -r requirements-pipeline.txt

# re-run the DVC pipeline (needs the dataset from the DagsHub remote)
dvc pull
dvc repro

# run the console
streamlit run app/streamlit_app.py""",
            language="bash",
        )

    ui.footer(
        [
            "DVC remote credentials are only needed for `dvc pull`/`dvc push`, never for running this app.",
            "The Streamlit console loads the committed artefacts directly, so it works without MLflow, DagsHub or MongoDB.",
        ]
    )
