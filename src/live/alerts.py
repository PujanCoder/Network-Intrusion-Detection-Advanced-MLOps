"""Incident alerting for live classifications.

The model emits a label and a confidence, not a severity and not proof of an
attack. Severity is therefore a documented triage band applied on top of the
model output, and the alert text says so. Nothing here blocks an address or
changes a firewall: detection is passive.
"""

from __future__ import annotations

import time
from typing import Any

SEVERITY_POLICY = {
    "source": "rule:confidence-band-v1",
    "description": (
        "A scored malicious flow becomes an incident. Severity is a triage band over the "
        "model confidence: CRITICAL >= 0.90, HIGH >= 0.75, MEDIUM >= 0.50, otherwise LOW. "
        "An ML classification is decision support, not proof that an attack occurred."
    ),
    "bands": [
        {"severity": "CRITICAL", "min_confidence": 0.90},
        {"severity": "HIGH", "min_confidence": 0.75},
        {"severity": "MEDIUM", "min_confidence": 0.50},
        {"severity": "LOW", "min_confidence": 0.0},
    ],
}

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def severity_for(confidence: float | None) -> str:
    value = float(confidence) if confidence is not None else 0.0
    for band in SEVERITY_POLICY["bands"]:
        if value >= float(band["min_confidence"]):
            return str(band["severity"])
    return "LOW"


def build_alert(flow: dict[str, Any], prediction: dict[str, Any]) -> dict[str, Any] | None:
    """Return an alert for a scored malicious flow, otherwise ``None``.

    Unscored flows (model error) never become alerts: an error is not evidence.
    """

    if prediction.get("status") != "scored" or not prediction.get("is_attack"):
        return None
    label = prediction.get("label") or "malicious"
    confidence = prediction.get("confidence")
    severity = severity_for(confidence)
    confidence_text = f"{float(confidence):.3f}" if confidence is not None else "unknown"
    message = (
        f"ML classified this flow as {label} with confidence {confidence_text}. "
        "This is decision support, not proof of an attack; no blocking action was taken."
    )
    return {
        "alert_uid": f"alert:{flow['flow_id']}",
        "ts": float(prediction.get("ts") or flow.get("ts") or time.time()),
        "severity": severity,
        "label": label,
        "confidence": confidence,
        "message": message,
    }
