"""Dataset and sample-flow access for the demo app.

The raw CICIDS2017 CSVs are DVC-tracked and absent from a plain checkout, so
nothing here reads ``data/raw``. Counts come from the committed profiling report
that the pipeline produced (`reports/dataset_profile.json`,
`reports/dataset_summary.csv`).
"""

from __future__ import annotations

import json
from typing import Any

import pandas as pd
import streamlit as st

from app.services import config


@st.cache_data(show_spinner=False)
def dataset_profile() -> list[dict[str, Any]]:
    if not config.DATASET_PROFILE_PATH.is_file():
        return []
    try:
        data = json.loads(config.DATASET_PROFILE_PATH.read_text())
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


@st.cache_data(show_spinner=False)
def dataset_summary() -> pd.DataFrame:
    if not config.DATASET_SUMMARY_PATH.is_file():
        return pd.DataFrame()
    try:
        return pd.read_csv(config.DATASET_SUMMARY_PATH)
    except (pd.errors.ParserError, OSError):
        return pd.DataFrame()


@st.cache_data(show_spinner=False)
def dataset_totals() -> dict[str, Any]:
    """Aggregate row counts per label from the committed profile."""

    profile = dataset_profile()
    totals: dict[str, Any] = {"files": len(profile), "rows": 0, "columns": 0, "labels": {}, "schema_consistent": True}
    for entry in profile:
        totals["rows"] += int(entry.get("rows") or 0)
        totals["columns"] = max(totals["columns"], int(entry.get("columns") or 0))
        totals["schema_consistent"] = totals["schema_consistent"] and bool(entry.get("schema_consistent", True))
        for label, count in (entry.get("label_distribution") or {}).items():
            key = str(label).strip()
            totals["labels"][key] = totals["labels"].get(key, 0) + int(count)
    return totals


@st.cache_data(show_spinner=False)
def ddos_file_stats() -> dict[str, Any]:
    """The file the models were trained on, as profiled by the pipeline."""

    for entry in dataset_profile():
        if "DDos" in str(entry.get("file", "")):
            labels = {str(k).strip(): int(v) for k, v in (entry.get("label_distribution") or {}).items()}
            total = sum(labels.values()) or 1
            return {
                "file": entry.get("file"),
                "rows": int(entry.get("rows") or 0),
                "columns": int(entry.get("columns") or 0),
                "labels": labels,
                "benign_share": labels.get("BENIGN", 0) / total,
                "attack_share": (total - labels.get("BENIGN", 0)) / total,
                "missing_values": sum(int(v) for v in (entry.get("missing_values") or {}).values()),
                "infinite_values": sum(int(v) for v in (entry.get("infinite_values") or {}).values()),
            }
    return {}


@st.cache_data(show_spinner=False)
def sample_flows() -> pd.DataFrame:
    """Twenty real labelled rows extracted from the DDoS capture (10/10 split)."""

    if not config.SAMPLE_FLOWS_PATH.is_file():
        return pd.DataFrame()
    try:
        return pd.read_csv(config.SAMPLE_FLOWS_PATH)
    except (pd.errors.ParserError, OSError):
        return pd.DataFrame()


def sample_row(predicted_label: str | None = None) -> dict[str, Any] | None:
    """A real flow from the committed sample, optionally filtered by its true label."""

    frame = sample_flows()
    if frame.empty:
        return None
    if predicted_label and config.TARGET_COLUMN in frame.columns:
        wanted = frame[frame[config.TARGET_COLUMN].astype(str).str.upper() == predicted_label.upper()]
        if not wanted.empty:
            frame = wanted
    return frame.iloc[0].to_dict()


def sample_values_for(predictor: Any, label: str | None = None) -> dict[str, float]:
    """Sample flow restricted to the model's feature order, for the input form."""

    row = sample_row(label)
    if row is None:
        return {}
    values: dict[str, float] = {}
    for name in predictor.feature_order:
        value = row.get(name)
        try:
            values[name] = float(value) if value is not None and not pd.isna(value) else 0.0
        except (TypeError, ValueError):
            values[name] = 0.0
    return values


def download_frames() -> dict[str, bytes]:
    """Ready-to-use CSV templates for the batch page."""

    predictor_required: list[str] = []
    try:
        from src.serving.predictor import load_predictor

        predictor, _ = load_predictor()
        predictor_required = list(predictor.feature_order) if predictor else []
    except Exception:  # noqa: BLE001 - template generation must never break the page
        predictor_required = []

    frames: dict[str, bytes] = {}
    sample = sample_flows()
    if not sample.empty:
        frames["sample_flows.csv"] = sample.to_csv(index=False).encode("utf-8")
    if predictor_required:
        template = pd.DataFrame(columns=predictor_required)
        frames["feature_template.csv"] = template.to_csv(index=False).encode("utf-8")
    return frames
