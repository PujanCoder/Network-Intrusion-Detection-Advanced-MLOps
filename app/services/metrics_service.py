"""Evaluation artefacts for the performance and comparison pages.

Every number on those pages comes from a file the pipeline wrote — nothing is
recomputed here and nothing is invented. When a file is absent the page says so.
"""

from __future__ import annotations

import json
from typing import Any

import pandas as pd
import streamlit as st

from app.services import config

# The comparison CSV has run ids but no algorithm names; the mapping below is the
# order in which the pipeline registered the candidates (see
# src/models/evaluate_model.py and reports/training_results.json). Rows are only
# labelled when the metric vector matches training_results.json exactly.
_ALGORITHM_BY_METRICS: dict[tuple[float, float, float], str] = {}


@st.cache_data(show_spinner=False)
def training_results() -> dict[str, Any]:
    if not config.TRAINING_RESULTS_PATH.is_file():
        return {}
    try:
        return json.loads(config.TRAINING_RESULTS_PATH.read_text())
    except (json.JSONDecodeError, OSError):
        return {}


@st.cache_data(show_spinner=False)
def evaluation_results() -> dict[str, Any]:
    if not config.EVALUATION_RESULTS_PATH.is_file():
        return {}
    try:
        return json.loads(config.EVALUATION_RESULTS_PATH.read_text())
    except (json.JSONDecodeError, OSError):
        return {}


@st.cache_data(show_spinner=False)
def serving_validation() -> dict[str, Any]:
    if not config.SERVING_VALIDATION_PATH.is_file():
        return {}
    try:
        return json.loads(config.SERVING_VALIDATION_PATH.read_text())
    except (json.JSONDecodeError, OSError):
        return {}


@st.cache_data(show_spinner=False)
def model_comparison() -> pd.DataFrame:
    """Comparison rows annotated with the algorithm name where it can be proven."""

    if not config.MODEL_COMPARISON_PATH.is_file():
        return pd.DataFrame()
    try:
        frame = pd.read_csv(config.MODEL_COMPARISON_PATH)
    except (pd.errors.ParserError, OSError):
        return pd.DataFrame()
    if frame.empty:
        return frame

    trained = training_results().get("validation_metrics", {})
    lookup = {
        (
            round(float(metrics.get("accuracy", -1)), 9),
            round(float(metrics.get("ddos_precision", -1)), 9),
            round(float(metrics.get("ddos_recall", -1)), 9),
        ): name
        for name, metrics in trained.items()
    }
    names = []
    for _, row in frame.iterrows():
        key = (
            round(float(row.get("accuracy", -2)), 9),
            round(float(row.get("precision", -2)), 9),
            round(float(row.get("recall", -2)), 9),
        )
        names.append(lookup.get(key, "registered run"))
    frame = frame.copy()
    frame.insert(0, "algorithm", names)
    return frame


@st.cache_data(show_spinner=False)
def algorithm_table() -> pd.DataFrame:
    """Validation metrics per algorithm, straight from training_results.json."""

    trained = training_results().get("validation_metrics", {})
    if not trained:
        return pd.DataFrame()
    rows = []
    for name, metrics in trained.items():
        rows.append(
            {
                "algorithm": name,
                "accuracy": metrics.get("accuracy"),
                "precision (DDoS)": metrics.get("ddos_precision"),
                "recall (DDoS)": metrics.get("ddos_recall"),
                "f1 (DDoS)": metrics.get("ddos_f1"),
                "f1 (macro)": metrics.get("f1_macro"),
                "f1 (weighted)": metrics.get("f1_weighted"),
            }
        )
    frame = pd.DataFrame(rows).sort_values("f1 (DDoS)", ascending=False, ignore_index=True)
    return frame


def best_model_name() -> str | None:
    return training_results().get("best_model")


def test_metrics() -> dict[str, float]:
    return evaluation_results().get("test_metrics", {}) or {}


def classification_report_frame() -> pd.DataFrame:
    report = evaluation_results().get("classification_report", {}) or {}
    rows = []
    for label, values in report.items():
        if not isinstance(values, dict):
            continue
        rows.append(
            {
                "class": label,
                "precision": values.get("precision"),
                "recall": values.get("recall"),
                "f1-score": values.get("f1-score"),
                "support": values.get("support"),
            }
        )
    return pd.DataFrame(rows)


def confusion_matrix() -> list[list[int]]:
    matrix = evaluation_results().get("confusion_matrix")
    if not matrix:
        return []
    return [[int(value) for value in row] for row in matrix]


def class_names() -> list[str]:
    report = evaluation_results().get("classification_report", {}) or {}
    names = [key for key, value in report.items() if isinstance(value, dict)]
    return names or ["BENIGN", "DDoS"]
