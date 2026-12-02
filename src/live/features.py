"""Map live bidirectional flows onto the CICIDS2017 78-feature contract.

The committed model's ``preprocessor.joblib`` records the exact input order
(``feature_order``). This module reproduces that order and computes every
feature from packet observations. It never fabricates a value: features that
CICFlowMeter derives from a specific timeout or from TCP header internals are
marked ``approximate`` in :data:`FEATURE_NOTES` and in the compatibility
document, and transports the model cannot represent (ICMP) are not scored.

The predictor still owns the 78 -> 68 transformation and the model call; this
module only builds the 78-value input row.
"""

from __future__ import annotations

import math
from typing import Any, Iterable, Mapping, Sequence

from src.live.flows import FlowRecord

# Exact order of the committed preprocessor bundle. tests/test_live_features.py
# asserts this equals Predictor.feature_order, so a model change is caught here.
FEATURE_ORDER: tuple[str, ...] = (
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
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
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Header Length.1",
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
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
)

FEATURE_SET = frozenset(FEATURE_ORDER)

# Status is deliberately explicit: a reader can tell what was measured, what
# was derived, and what only approximates CICFlowMeter because the packet path
# cannot reproduce its internal state.
FEATURE_NOTES: dict[str, tuple[str, str]] = {
    "Fwd Header Length.1": (
        "exact-duplicate",
        "CICFlowMeter emits the forward header length twice; this is the same value by definition.",
    ),
    "Fwd Avg Bytes/Bulk": ("approximate", "Bulk grouping uses the configured 1 s inter-packet threshold."),
    "Fwd Avg Packets/Bulk": ("approximate", "Bulk grouping uses the configured 1 s inter-packet threshold."),
    "Fwd Avg Bulk Rate": ("approximate", "Bulk duration is measured from the first to the last packet in the bulk."),
    "Bwd Avg Bytes/Bulk": ("approximate", "Bulk grouping uses the configured 1 s inter-packet threshold."),
    "Bwd Avg Packets/Bulk": ("approximate", "Bulk grouping uses the configured 1 s inter-packet threshold."),
    "Bwd Avg Bulk Rate": ("approximate", "Bulk duration is measured from the first to the last packet in the bulk."),
    "Subflow Fwd Packets": ("approximate", "Subflows are split on the configured 1 s inter-packet gap."),
    "Subflow Fwd Bytes": ("approximate", "Subflows are split on the configured 1 s inter-packet gap."),
    "Subflow Bwd Packets": ("approximate", "Subflows are split on the configured 1 s inter-packet gap."),
    "Subflow Bwd Bytes": ("approximate", "Subflows are split on the configured 1 s inter-packet gap."),
    "min_seg_size_forward": (
        "approximate",
        "Minimum observed forward TCP header length; CICFlowMeter's internal segment-size definition can differ.",
    ),
    "Active Mean": ("derived", "Active periods split on the configured 5 s activity timeout."),
    "Active Std": ("derived", "Active periods split on the configured 5 s activity timeout."),
    "Active Max": ("derived", "Active periods split on the configured 5 s activity timeout."),
    "Active Min": ("derived", "Active periods split on the configured 5 s activity timeout."),
    "Idle Mean": ("derived", "Idle periods split on the configured 5 s activity timeout."),
    "Idle Std": ("derived", "Idle periods split on the configured 5 s activity timeout."),
    "Idle Max": ("derived", "Idle periods split on the configured 5 s activity timeout."),
    "Idle Min": ("derived", "Idle periods split on the configured 5 s activity timeout."),
    "Destination Port": ("heuristic", "Service port inferred from the TCP handshake or the lower port."),
    "Flow Bytes/s": ("derived", "Zero-duration flows report 0.0 instead of the original inf."),
    "Flow Packets/s": ("derived", "Zero-duration flows report 0.0 instead of the original inf."),
    "Fwd Packets/s": ("derived", "Zero-duration flows report 0.0 instead of the original inf."),
    "Bwd Packets/s": ("derived", "Zero-duration flows report 0.0 instead of the original inf."),
}

# Transport protocols the model can represent. Other IP traffic is captured and
# counted by the engine but deliberately not scored.
MODEL_TRANSPORTS = frozenset({"tcp", "udp"})


class FeatureContractError(ValueError):
    """The vector does not match the model's input contract."""

    def __init__(self, message: str, *, missing: Sequence[str] = (), extra: Sequence[str] = ()) -> None:
        self.missing = list(missing)
        self.extra = list(extra)
        super().__init__(message)


def _safe_div(numerator: float, denominator: float) -> float:
    return float(numerator) / float(denominator) if denominator else 0.0


def _stat(stats: Mapping[str, float], key: str) -> float:
    return float(stats.get(key, 0.0) or 0.0)


def _finite(value: Any, name: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise FeatureContractError(f"feature {name!r} is not numeric: {value!r}") from exc
    if not math.isfinite(number):
        raise FeatureContractError(f"feature {name!r} is not finite: {number!r}")
    return number


def extract_features(record: FlowRecord) -> dict[str, float]:
    """Build the 78 CICIDS features for one completed flow.

    Zero denominators produce 0.0 (the serving contract's substitution for an
    undefined rate) rather than ``inf`` or ``NaN``.
    """

    if record.features is not None:
        return validate_features(record.features, FEATURE_ORDER)

    duration_s = record.duration_us / 1_000_000
    total_packets = record.packet_count
    total_bytes = record.byte_count
    fwd = record.fwd_lens
    bwd = record.bwd_lens
    all_lens = record.all_lens
    all_iat = record.all_iat
    fwd_iat = record.fwd_iat
    bwd_iat = record.bwd_iat
    activity = record.activity
    fwd_bulk = record.fwd_bulk
    bwd_bulk = record.bwd_bulk
    subflows = record.subflows
    flags = record.flag_counts

    values: dict[str, float] = {
        "Destination Port": float(record.dst_port),
        "Flow Duration": record.duration_us,
        "Total Fwd Packets": float(record.fwd_packets),
        "Total Backward Packets": float(record.bwd_packets),
        "Total Length of Fwd Packets": float(record.fwd_bytes),
        "Total Length of Bwd Packets": float(record.bwd_bytes),
        "Fwd Packet Length Max": _stat(fwd, "max"),
        "Fwd Packet Length Min": _stat(fwd, "min"),
        "Fwd Packet Length Mean": _stat(fwd, "mean"),
        "Fwd Packet Length Std": _stat(fwd, "std"),
        "Bwd Packet Length Max": _stat(bwd, "max"),
        "Bwd Packet Length Min": _stat(bwd, "min"),
        "Bwd Packet Length Mean": _stat(bwd, "mean"),
        "Bwd Packet Length Std": _stat(bwd, "std"),
        "Flow Bytes/s": _safe_div(total_bytes, duration_s),
        "Flow Packets/s": _safe_div(total_packets, duration_s),
        "Flow IAT Mean": _stat(all_iat, "mean"),
        "Flow IAT Std": _stat(all_iat, "std"),
        "Flow IAT Max": _stat(all_iat, "max"),
        "Flow IAT Min": _stat(all_iat, "min"),
        "Fwd IAT Total": record.fwd_iat_total_us,
        "Fwd IAT Mean": _stat(fwd_iat, "mean"),
        "Fwd IAT Std": _stat(fwd_iat, "std"),
        "Fwd IAT Max": _stat(fwd_iat, "max"),
        "Fwd IAT Min": _stat(fwd_iat, "min"),
        "Bwd IAT Total": record.bwd_iat_total_us,
        "Bwd IAT Mean": _stat(bwd_iat, "mean"),
        "Bwd IAT Std": _stat(bwd_iat, "std"),
        "Bwd IAT Max": _stat(bwd_iat, "max"),
        "Bwd IAT Min": _stat(bwd_iat, "min"),
        "Fwd PSH Flags": float(record.fwd_psh),
        "Bwd PSH Flags": float(record.bwd_psh),
        "Fwd URG Flags": float(record.fwd_urg),
        "Bwd URG Flags": float(record.bwd_urg),
        "Fwd Header Length": float(record.fwd_header_bytes),
        "Bwd Header Length": float(record.bwd_header_bytes),
        "Fwd Packets/s": _safe_div(record.fwd_packets, duration_s),
        "Bwd Packets/s": _safe_div(record.bwd_packets, duration_s),
        "Min Packet Length": _stat(all_lens, "min"),
        "Max Packet Length": _stat(all_lens, "max"),
        "Packet Length Mean": _stat(all_lens, "mean"),
        "Packet Length Std": _stat(all_lens, "std"),
        "Packet Length Variance": _stat(all_lens, "variance"),
        "FIN Flag Count": float(flags.get("FIN", 0)),
        "SYN Flag Count": float(flags.get("SYN", 0)),
        "RST Flag Count": float(flags.get("RST", 0)),
        "PSH Flag Count": float(flags.get("PSH", 0)),
        "ACK Flag Count": float(flags.get("ACK", 0)),
        "URG Flag Count": float(flags.get("URG", 0)),
        "CWE Flag Count": float(flags.get("CWE", 0)),
        "ECE Flag Count": float(flags.get("ECE", 0)),
        "Down/Up Ratio": _safe_div(record.bwd_packets, record.fwd_packets),
        "Average Packet Size": _safe_div(total_bytes, total_packets),
        "Avg Fwd Segment Size": _safe_div(record.fwd_bytes, record.fwd_packets),
        "Avg Bwd Segment Size": _safe_div(record.bwd_bytes, record.bwd_packets),
        "Fwd Header Length.1": float(record.fwd_header_bytes),
        "Fwd Avg Bytes/Bulk": _stat(fwd_bulk, "avg_bytes"),
        "Fwd Avg Packets/Bulk": _stat(fwd_bulk, "avg_packets"),
        "Fwd Avg Bulk Rate": _stat(fwd_bulk, "rate_bytes_s"),
        "Bwd Avg Bytes/Bulk": _stat(bwd_bulk, "avg_bytes"),
        "Bwd Avg Packets/Bulk": _stat(bwd_bulk, "avg_packets"),
        "Bwd Avg Bulk Rate": _stat(bwd_bulk, "rate_bytes_s"),
        "Subflow Fwd Packets": _stat(subflows, "avg_fwd_packets"),
        "Subflow Fwd Bytes": _stat(subflows, "avg_fwd_bytes"),
        "Subflow Bwd Packets": _stat(subflows, "avg_bwd_packets"),
        "Subflow Bwd Bytes": _stat(subflows, "avg_bwd_bytes"),
        "Init_Win_bytes_forward": float(record.fwd_win_init),
        "Init_Win_bytes_backward": float(record.bwd_win_init),
        "act_data_pkt_fwd": float(record.act_data_pkt_fwd),
        "min_seg_size_forward": float(record.min_seg_size_forward),
        "Active Mean": _stat(activity["active"], "mean"),
        "Active Std": _stat(activity["active"], "std"),
        "Active Max": _stat(activity["active"], "max"),
        "Active Min": _stat(activity["active"], "min"),
        "Idle Mean": _stat(activity["idle"], "mean"),
        "Idle Std": _stat(activity["idle"], "std"),
        "Idle Max": _stat(activity["idle"], "max"),
        "Idle Min": _stat(activity["idle"], "min"),
    }
    return validate_features(values, FEATURE_ORDER)


def validate_features(
    features: Mapping[str, Any] | Sequence[Any],
    expected_order: Iterable[str] = FEATURE_ORDER,
) -> dict[str, float]:
    """Validate, coerce and reorder a feature vector.

    Raises :class:`FeatureContractError` with the missing/extra names instead of
    letting a malformed row reach the transformer.
    """

    order = list(expected_order)
    if isinstance(features, Mapping):
        provided = set(features)
        missing = [name for name in order if name not in provided]
        extra = [name for name in provided if name not in set(order)]
        if missing or extra:
            details = []
            if missing:
                details.append(f"{len(missing)} missing (first: {', '.join(missing[:5])})")
            if extra:
                details.append(f"{len(extra)} unexpected (first: {', '.join(extra[:5])})")
            raise FeatureContractError(
                "feature vector does not match the model contract: " + "; ".join(details),
                missing=missing,
                extra=extra,
            )
        values = {name: features[name] for name in order}
    else:
        values_list = list(features)
        if len(values_list) != len(order):
            raise FeatureContractError(
                f"feature vector has {len(values_list)} values; the model expects {len(order)}"
            )
        values = dict(zip(order, values_list))
    return {name: _finite(values[name], name) for name in order}


def vector(features: Mapping[str, Any] | Sequence[Any]) -> list[float]:
    """Return the ordered numeric vector accepted by the predictor."""

    ordered = validate_features(features)
    return [ordered[name] for name in FEATURE_ORDER]


def feature_status(name: str) -> tuple[str, str]:
    return FEATURE_NOTES.get(name, ("exact", "Measured directly from captured packets."))


def compatibility_report(expected_order: Iterable[str] | None = None) -> dict[str, Any]:
    """Machine-readable compatibility summary used by tests and documentation."""

    order = list(expected_order or FEATURE_ORDER)
    rows = []
    for name in order:
        status, note = feature_status(name)
        rows.append({"feature": name, "status": status, "note": note})
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    return {"features": rows, "counts": counts, "total": len(rows)}
