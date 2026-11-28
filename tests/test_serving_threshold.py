"""Serving must decide with the threshold the training pipeline tuned.

The Zeek bundle stores a validation-tuned ``threshold`` (0.95) and
``reports/zeek_model/evaluation.json`` reports precision/recall at that value.
Serving used the raw argmax and ignored it, so on ordinary traffic every
low-confidence argmax became an attack — the fixture's HTTPS session was
reported as ``Exploit`` at 0.33 confidence and the console showed a 100 %
detection rate. These tests pin the decision to the tuned threshold.
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pytest
from fastapi.testclient import TestClient
from sklearn.dummy import DummyClassifier

from src.realtime.features import FEATURE_ORDER, features_from_zeek
from src.realtime.zeek_parser import iter_records
from src.serving.app import create_app
from src.serving.zeek_predictor import ZeekConnPredictor, reset_zeek_predictor

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/zeek/conn.log"
KEY = "threshold-key"

RECORDS = [
    {
        "ts": 1729468801.5, "uid": "Cthresh0001",
        "id.orig_h": "10.0.0.5", "id.orig_p": 41500,
        "id.resp_h": "93.184.216.34", "id.resp_p": 443,
        "proto": "tcp", "service": "ssl", "duration": 0.4,
        "orig_bytes": 1200, "resp_bytes": 8000,
        "orig_pkts": 10, "resp_pkts": 12, "conn_state": "SF",
    },
    {
        "ts": 1729468802.0, "uid": "Cthresh0002",
        "id.orig_h": "203.0.113.9", "id.orig_p": 51515,
        "id.resp_h": "10.0.0.10", "id.resp_p": 80,
        "proto": "tcp", "service": "-", "duration": 0.0,
        "orig_bytes": 0, "resp_bytes": 0,
        "orig_pkts": 20000, "resp_pkts": 0, "conn_state": "S0",
    },
    {
        "ts": 1729468803.0, "uid": "Cthresh0003",
        "id.orig_h": "203.0.113.9", "id.orig_p": 51516,
        "id.resp_h": "10.0.0.10", "id.resp_p": 22,
        "proto": "tcp", "service": "ssh", "duration": 30.0,
        "orig_bytes": 500, "resp_bytes": 9000,
        "orig_pkts": 40, "resp_pkts": 60, "conn_state": "SF",
    },
    {
        "ts": 1729468804.0, "uid": "Cthresh0004",
        "id.orig_h": "10.0.0.7", "id.orig_p": 33000,
        "id.resp_h": "10.0.0.8", "id.resp_p": 53,
        "proto": "udp", "service": "dns", "duration": 0.001,
        "orig_bytes": 60, "resp_bytes": 120,
        "orig_pkts": 1, "resp_pkts": 1, "conn_state": "SF",
    },
]


@pytest.fixture
def serving(monkeypatch, tmp_path):
    monkeypatch.setenv("NDR_API_KEY", KEY)
    monkeypatch.setenv("IDS_DB_PATH", str(tmp_path / "ids.db"))
    monkeypatch.setenv("NDR_FRONTEND_DIST", str(tmp_path / "no-bundle"))
    reset_zeek_predictor()
    with TestClient(create_app()) as client:
        response = client.post(
            "/api/v1/zeek/ingest/records",
            json={"records": RECORDS, "sensor_id": "threshold-sensor"},
            headers={"X-API-Key": KEY},
        )
        assert response.status_code == 200, response.text
        assert response.json()["scored"] == len(RECORDS)
        detections = client.get(
            "/api/v1/zeek/detections", headers={"X-API-Key": KEY}
        ).json()["detections"]
        yield client, detections
    reset_zeek_predictor()


def test_threshold_comes_from_the_evaluated_model_card() -> None:
    predictor = ZeekConnPredictor(ROOT / "models/zeek/zeek_model.joblib")
    card = json.loads((ROOT / "reports/zeek_model/evaluation.json").read_text(encoding="utf-8"))
    assert predictor.threshold == pytest.approx(card["model"]["threshold"])
    assert predictor.benign_label == "BENIGN"


def test_every_decision_follows_the_threshold(serving) -> None:
    predictor = ZeekConnPredictor(ROOT / "models/zeek/zeek_model.joblib")
    assert serving[1], "no detections were stored"
    for detection in serving[1]:
        probabilities = detection["probabilities"]
        attack_probability = 1.0 - probabilities[predictor.benign_label]
        expected = attack_probability >= predictor.threshold
        assert bool(detection["is_attack"]) is expected, detection
        if not expected:
            assert detection["label"] == predictor.benign_label


def test_fixture_flows_are_no_longer_flagged_by_argmax(monkeypatch, tmp_path) -> None:
    """The tracked fixture's ordinary flows were 'attacks' only because of argmax."""

    monkeypatch.setenv("NDR_API_KEY", KEY)
    monkeypatch.setenv("IDS_DB_PATH", str(tmp_path / "fixture.db"))
    monkeypatch.setenv("NDR_FRONTEND_DIST", str(tmp_path / "no-bundle"))
    reset_zeek_predictor()
    events = [event for _, event in iter_records(FIXTURE, sensor="fixture-sensor")]
    assert len(events) == 2

    predictor = ZeekConnPredictor(ROOT / "models/zeek/zeek_model.joblib")
    argmax_labels = []
    for event in events:
        features = features_from_zeek(event)
        assert features is not None
        frame = np.array([[features[name] for name in predictor.feature_names]], dtype=float)
        argmax_labels.append(str(predictor.model.predict(frame)[0]))
    # Without the threshold these flows were reported as attack classes.
    assert all(label != "BENIGN" for label in argmax_labels), argmax_labels

    records = [
        {
            "ts": event.ts, "uid": event.event_uid,
            "id.orig_h": event.src_ip, "id.orig_p": event.src_port,
            "id.resp_h": event.dst_ip, "id.resp_p": event.dst_port,
            "proto": event.proto, "service": event.service,
            "duration": event.duration, "orig_bytes": event.orig_bytes,
            "resp_bytes": event.resp_bytes, "orig_pkts": event.orig_pkts,
            "resp_pkts": event.resp_pkts, "conn_state": event.conn_state,
        }
        for event in events
    ]
    with TestClient(create_app()) as client:
        response = client.post(
            "/api/v1/zeek/ingest/records",
            json={"records": records, "sensor_id": "fixture-sensor"},
            headers={"X-API-Key": KEY},
        )
        assert response.json()["scored"] == len(records)
        detections = client.get(
            "/api/v1/zeek/detections", headers={"X-API-Key": KEY}
        ).json()["detections"]
    reset_zeek_predictor()

    assert [d["label"] for d in detections] == ["BENIGN", "BENIGN"]
    assert all(d["is_attack"] == 0 for d in detections)


def test_overflow_threshold_keeps_a_confident_attack(serving) -> None:
    attacks = [d for d in serving[1] if d["is_attack"]]
    assert attacks, "the model produced no attack above the tuned threshold"
    for attack in attacks:
        assert attack["label"] != "BENIGN"


def test_predictor_without_a_threshold_keeps_argmax_semantics(tmp_path) -> None:
    """A hand-built bundle with no tuned threshold must not silently drop decisions."""

    rng = np.random.default_rng(0)
    labels = ["BENIGN", "DoS", "BENIGN", "DoS"]
    model = DummyClassifier(strategy="prior").fit(rng.random((4, len(FEATURE_ORDER))), labels)
    bundle = tmp_path / "bundle.joblib"
    joblib.dump({"model": model, "features": list(FEATURE_ORDER)}, bundle)

    predictor = ZeekConnPredictor(bundle)
    assert predictor.threshold is None
    result = predictor.predict_from_envelope(
        {"ts": 1.0, "uid": "Cargmax0001", "proto": "tcp", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
         "src_port": 1234, "dst_port": 80, "normalized": {"duration": 1.0, "orig_pkts": 5, "resp_pkts": 5,
                                                          "orig_bytes": 100, "resp_bytes": 100}}
    )
    assert result["status"] == "scored"
    assert result["decision_threshold"] is None
    assert result["attack_probability"] is None
    argmax = str(model.predict(np.zeros((1, len(FEATURE_ORDER))))[0])
    assert result["label"] == argmax
    assert result["is_attack"] is (argmax.upper() not in {"BENIGN", "NORMAL"})
