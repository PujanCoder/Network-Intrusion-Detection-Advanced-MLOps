"""Data-drift summary from the Evidently report the pipeline wrote.

``reports/data_drift_report.html`` is a self-contained Evidently 0.7 report: the
dashboard payload is embedded as ``var metric_<id> = {...};``. That JSON holds the
"Dataset Drift" verdict, the 78-row per-column table and the statistical test
used for each column, so the page can show real numbers instead of an 8 MB iframe.

When the file is absent, or its payload cannot be parsed, the page must say so —
it must never invent a drift result.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pandas as pd
import streamlit as st

from app.services import config

_ASSIGNMENT = re.compile(r"(?:additional_graphs_)?metric_[0-9a-f]{8,}\s*=\s*")


def _extract_json_object(text: str, start: int) -> dict[str, Any] | None:
    """Bracket-match one JSON object starting at ``start`` (string-aware)."""

    if start >= len(text) or text[start] != "{":
        return None
    depth, index, in_string, escaped = 0, start, False, False
    while index < len(text):
        char = text[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(text[start : index + 1])
                except json.JSONDecodeError:
                    return None
        index += 1
    return None


def _iter_widgets(widget: dict[str, Any]):
    yield widget
    for child in widget.get("widgets") or []:
        yield from _iter_widgets(child)


@st.cache_data(show_spinner="Reading the Evidently drift report…")
def drift_summary() -> dict[str, Any]:
    path = config.DRIFT_REPORT_PATH
    summary: dict[str, Any] = {
        "available": False,
        "reason": None,
        "bytes": 0,
        "dataset_drift": None,
        "dataset_drift_label": None,
        "columns": 0,
        "drifted_columns": 0,
        "share": None,
        "table": pd.DataFrame(),
        "stat_tests": [],
        "title": None,
    }
    if not path.is_file():
        summary["reason"] = f"{path.name} is not present in this checkout."
        return summary

    summary["bytes"] = path.stat().st_size
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        summary["reason"] = f"{path.name} could not be read: {exc}"
        return summary

    payload = None
    for match in _ASSIGNMENT.finditer(text):
        candidate = _extract_json_object(text, match.end())
        if candidate and isinstance(candidate.get("widgets"), list):
            payload = candidate
            break
    if payload is None:
        summary["reason"] = "The report's embedded payload could not be parsed (unexpected Evidently layout)."
        return summary

    for widget in _iter_widgets(payload):
        params = widget.get("params") or {}

        if widget.get("type") == "counter":
            for counter in params.get("counters") or []:
                label = str(counter.get("label", ""))
                value = str(counter.get("value", "")).strip()
                if label.startswith("Dataset Drift"):
                    summary["dataset_drift"] = value
                    summary["dataset_drift_label"] = label
                elif label == "Columns" and value.isdigit():
                    summary["columns"] = int(value)
                elif label == "Drifted Columns" and value.isdigit():
                    summary["drifted_columns"] = int(value)
                elif label.startswith("Share of Drifted"):
                    try:
                        summary["share"] = float(value)
                    except ValueError:
                        summary["share"] = None

        if widget.get("type") in {"big_table", "table"} and isinstance(params.get("data"), list):
            rows = params["data"]
            if rows and isinstance(rows[0], dict) and "column_name" in rows[0]:
                frame = pd.DataFrame(
                    [
                        {
                            "feature": row.get("column_name"),
                            "type": row.get("column_type"),
                            "data_drift": row.get("data_drift"),
                            "stat_test": row.get("stattest_name"),
                            "drift_score": row.get("drift_score"),
                        }
                        for row in rows
                    ]
                )
                summary["table"] = frame.sort_values("drift_score", ascending=False, ignore_index=True)
                summary["title"] = widget.get("title")
                summary["stat_tests"] = sorted({str(t) for t in frame["stat_test"].dropna().unique()})

    summary["available"] = summary["dataset_drift"] is not None and not summary["table"].empty
    if not summary["available"] and not summary["reason"]:
        summary["reason"] = "The report contains no dataset-drift verdict."
    return summary


def report_download() -> bytes | None:
    path = config.DRIFT_REPORT_PATH
    if not path.is_file():
        return None
    try:
        return path.read_bytes()
    except OSError:
        return None


def drifted_frame(summary: dict[str, Any]) -> pd.DataFrame:
    table = summary.get("table")
    if not isinstance(table, pd.DataFrame) or table.empty:
        return pd.DataFrame()
    return table[table["data_drift"].astype(str).str.lower() != "not detected"].reset_index(drop=True)
