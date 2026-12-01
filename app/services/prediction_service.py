"""Prediction helpers for single flows and CSV batches.

All scoring goes through ``src.serving.predictor.Predictor`` (the module the
production API uses), so the Streamlit app cannot drift from the deployed model
contract. What this module adds is validation and reporting: which columns are
missing, which rows could not be parsed, how many cells were substituted.
"""

from __future__ import annotations

import io
from dataclasses import dataclass, field
from typing import Any, Iterable

import numpy as np
import pandas as pd

from app.services import config

# The 78 inputs are grouped for the UI so the form is usable; the grouping is
# presentational only and never changes what is sent to the model.
FEATURE_GROUPS: dict[str, list[str]] = {
    "Flow volume": [
        "Destination Port",
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Total Length of Fwd Packets",
        "Total Length of Bwd Packets",
        "Flow Bytes/s",
        "Flow Packets/s",
    ],
    "Packet sizes": [
        "Fwd Packet Length Max",
        "Fwd Packet Length Min",
        "Fwd Packet Length Mean",
        "Fwd Packet Length Std",
        "Bwd Packet Length Max",
        "Bwd Packet Length Min",
        "Bwd Packet Length Mean",
        "Bwd Packet Length Std",
        "Min Packet Length",
        "Max Packet Length",
        "Packet Length Mean",
        "Packet Length Std",
        "Packet Length Variance",
        "Average Packet Size",
        "Avg Fwd Segment Size",
        "Avg Bwd Segment Size",
    ],
    "Inter-arrival times": [
        "Flow IAT Mean",
        "Flow IAT Std",
        "Flow IAT Max",
        "Flow IAT Min",
        "Fwd IAT Total",
        "Fwd IAT Mean",
        "Fwd IAT Std",
        "Fwd IAT Max",
        "Fwd IAT Min",
        "Bwd IAT Total",
        "Bwd IAT Mean",
        "Bwd IAT Std",
        "Bwd IAT Max",
        "Bwd IAT Min",
        "Active Mean",
        "Active Std",
        "Active Max",
        "Active Min",
        "Idle Mean",
        "Idle Std",
        "Idle Max",
        "Idle Min",
    ],
    "TCP flags and headers": [
        "Fwd PSH Flags",
        "Bwd PSH Flags",
        "Fwd URG Flags",
        "Bwd URG Flags",
        "Fwd Header Length",
        "Bwd Header Length",
        "Fwd Header Length.1",
        "FIN Flag Count",
        "SYN Flag Count",
        "RST Flag Count",
        "PSH Flag Count",
        "ACK Flag Count",
        "URG Flag Count",
        "CWE Flag Count",
        "ECE Flag Count",
    ],
    "Bulk and subflow rates": [
        "Fwd Packets/s",
        "Bwd Packets/s",
        "Down/Up Ratio",
        "Fwd Avg Bytes/Bulk",
        "Fwd Avg Packets/Bulk",
        "Fwd Avg Bulk Rate",
        "Bwd Avg Bytes/Bulk",
        "Bwd Avg Packets/Bulk",
        "Bwd Avg Bulk Rate",
        "Subflow Fwd Packets",
        "Subflow Fwd Bytes",
        "Subflow Bwd Packets",
        "Subflow Bwd Bytes",
        "Init_Win_bytes_forward",
        "Init_Win_bytes_backward",
        "act_data_pkt_fwd",
        "min_seg_size_forward",
    ],
}


class BatchValidationError(ValueError):
    """The upload cannot be scored as given; the message is user-facing."""

    def __init__(self, message: str, *, missing_columns: Iterable[str] = (), extra_columns: Iterable[str] = ()) -> None:
        self.missing_columns = list(missing_columns)
        self.extra_columns = list(extra_columns)
        super().__init__(message)


@dataclass
class BatchReport:
    total_rows: int = 0
    scored_rows: int = 0
    invalid_rows: int = 0
    substituted_cells: int = 0
    infinite_cells: int = 0
    missing_feature_cells: int = 0
    ignored_columns: list[str] = field(default_factory=list)
    label_column_present: bool = False
    notes: list[str] = field(default_factory=list)


def feature_order(predictor: Any) -> list[str]:
    return list(predictor.feature_order)


def group_for(feature: str) -> str:
    for name, members in FEATURE_GROUPS.items():
        if feature in members:
            return name
    return "Other flow statistics"


def predict_single(predictor: Any, values: dict[str, Any]) -> dict[str, Any]:
    """Score one flow from form values.

    Blank / missing inputs are passed as NaN and follow the model's documented
    sanitiser (NaN -> 0.0), which is what the API does for a partial payload.
    The caller is told exactly which features were left empty.
    """

    row = {name: values.get(name, np.nan) for name in predictor.feature_order}
    blanks = [name for name, value in row.items() if _is_blank(value)]
    frame = pd.DataFrame([row])
    result = predictor.predict_frame(frame).iloc[0].to_dict()

    confidence = result.get("confidence")
    return {
        "label": result["label"],
        "is_attack": bool(result["is_attack"]),
        "confidence": None if confidence is None or pd.isna(confidence) else float(confidence),
        "proba_attack": (
            None
            if result.get("proba_attack") is None or pd.isna(result.get("proba_attack"))
            else float(result["proba_attack"])
        ),
        "blank_features": blanks,
        "provided_features": len(row) - len(blanks),
        "total_features": len(row),
    }


def _is_blank(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    try:
        return bool(pd.isna(value))
    except (TypeError, ValueError):
        return False


def validate_upload_name(name: str) -> None:
    if not name.lower().endswith(".csv"):
        raise BatchValidationError(f"`{name}` is not a CSV file. Export your flows as CSV and try again.")


def read_upload(payload: bytes, *, name: str = "upload.csv") -> pd.DataFrame:
    """Parse an uploaded CSV with the project's header conventions."""

    if not payload:
        raise BatchValidationError("The uploaded file is empty.")
    if len(payload) > config.MAX_UPLOAD_BYTES:
        raise BatchValidationError(
            f"The file is {len(payload) / 1_048_576:.1f} MB; the limit is "
            f"{config.MAX_UPLOAD_BYTES / 1_048_576:.0f} MB. Split it and score the parts."
        )
    validate_upload_name(name)

    try:
        frame = pd.read_csv(io.BytesIO(payload), skipinitialspace=True, encoding="utf-8-sig", low_memory=False)
    except Exception as exc:  # noqa: BLE001 - parser messages are not user friendly
        raise BatchValidationError(f"The CSV could not be parsed: {exc}") from exc

    frame.columns = [str(c).replace("\ufeff", "").strip() for c in frame.columns]
    if frame.empty:
        raise BatchValidationError("The CSV has headers but no data rows.")
    if len(frame) > config.MAX_BATCH_ROWS:
        raise BatchValidationError(
            f"The CSV has {len(frame):,} rows; the limit is {config.MAX_BATCH_ROWS:,}. "
            "Split it and score the parts."
        )
    return frame


def validate_batch_columns(frame: pd.DataFrame, required: Iterable[str]) -> tuple[list[str], list[str]]:
    """Return ``(present_required, missing_required)``. Never reorders silently."""

    required = list(required)
    present = [name for name in required if name in frame.columns]
    missing = [name for name in required if name not in frame.columns]
    return present, missing


def predict_batch(predictor: Any, frame: pd.DataFrame) -> tuple[pd.DataFrame, BatchReport]:
    """Score every parseable row and report what was rejected or substituted."""

    required = list(predictor.feature_order)
    _, missing = validate_batch_columns(frame, required)
    if missing:
        preview = ", ".join(f"`{name}`" for name in missing[:6])
        more = f" (+{len(missing) - 6} more)" if len(missing) > 6 else ""
        raise BatchValidationError(
            f"{len(missing)} of the {len(required)} model features are missing: {preview}{more}. "
            "Scoring requires the full CICIDS2017 flow schema; no columns were guessed.",
            missing_columns=missing,
        )

    report = BatchReport(total_rows=len(frame))
    label_column = config.TARGET_COLUMN if config.TARGET_COLUMN in frame.columns else None
    report.label_column_present = label_column is not None

    features = frame[required]
    numeric = features.apply(pd.to_numeric, errors="coerce")
    report.missing_feature_cells = int(numeric.isna().sum().sum())

    non_finite = np.isinf(numeric.to_numpy(dtype="float64", copy=True))
    report.infinite_cells = int(non_finite.sum())
    report.substituted_cells = report.missing_feature_cells + report.infinite_cells

    # A row is invalid when a value is present but is not a number, e.g. "n/a".
    unparseable = features.notna() & numeric.isna()
    invalid_mask = unparseable.any(axis=1)
    report.invalid_rows = int(invalid_mask.sum())
    report.scored_rows = int((~invalid_mask).sum())

    ignored = [c for c in frame.columns if c not in required and c != label_column]
    report.ignored_columns = ignored

    if report.scored_rows == 0:
        raise BatchValidationError(
            "No row could be scored: every row contains at least one non-numeric feature value.",
            missing_columns=(),
        )

    results = predictor.predict_frame(numeric[~invalid_mask].reset_index(drop=True))

    output = frame.loc[~invalid_mask].reset_index(drop=True).copy()
    output["prediction"] = results["label"].to_numpy()
    output["is_attack"] = results["is_attack"].to_numpy()
    output["confidence"] = results["confidence"].to_numpy()
    output["proba_attack"] = results["proba_attack"].to_numpy()
    if label_column:
        truth = output[label_column].astype(str).str.strip()
        output["actual_label"] = truth
        output["correct"] = truth.str.lower() == output["prediction"].str.lower()

    if report.invalid_rows:
        report.notes.append(
            f"{report.invalid_rows:,} row(s) were excluded because they contain non-numeric feature values."
        )
    if report.substituted_cells:
        report.notes.append(
            f"{report.substituted_cells:,} cell(s) were empty or infinite and were scored as 0.0 "
            "(the model's documented substitution for undefined rate features)."
        )
    if ignored:
        report.notes.append(f"{len(ignored)} column(s) are not model inputs and were ignored: {', '.join(ignored[:8])}.")

    return output, report


def rejections_frame(predictor: Any, frame: pd.DataFrame) -> pd.DataFrame:
    """Rows that could not be scored, with the offending columns."""

    required = list(predictor.feature_order)
    features = frame.reindex(columns=required)
    numeric = features.apply(pd.to_numeric, errors="coerce")
    unparseable = features.notna() & numeric.isna()
    rejected = frame[unparseable.any(axis=1)].copy()
    if not rejected.empty:
        rejected["invalid_columns"] = unparseable[unparseable.any(axis=1)].apply(
            lambda row: ", ".join(row.index[row.to_numpy()]), axis=1
        )
    return rejected


def summary_counts(results: pd.DataFrame) -> dict[str, int]:
    labels = results["prediction"].astype(str)
    attacks = int(results["is_attack"].sum()) if "is_attack" in results else int((labels != "BENIGN").sum())
    return {
        "total": int(len(results)),
        "benign": int(len(results) - attacks),
        "attacks": attacks,
    }


def results_csv(results: pd.DataFrame) -> bytes:
    return results.to_csv(index=False).encode("utf-8")
