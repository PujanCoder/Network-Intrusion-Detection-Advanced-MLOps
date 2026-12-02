"""CICIDS feature extraction, ordering and validation tests."""

from __future__ import annotations

import math

import pytest
from scapy.all import IP, TCP, UDP, Raw

from src.live.config import LiveConfig
from src.live.demo import load_demo_rows, row_to_record
from src.live.features import (
    FEATURE_ORDER,
    FeatureContractError,
    compatibility_report,
    extract_features,
    feature_status,
    validate_features,
    vector,
)
from src.live.flows import FlowTable
from src.live.packets import parse_packet


def make_flow(*packets):
    table = FlowTable(LiveConfig(idle_timeout_s=30, flow_timeout_s=120))
    for pkt in packets:
        info = parse_packet(pkt)
        table.add_packet(info, now=info.ts)
    return table.flush()[0]


def tcp(src, dst, sport, dport, flags, ts, payload=b"", window=64240):
    pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, window=window, seq=1)
    if payload:
        pkt = pkt / Raw(payload)
    pkt.time = ts
    return pkt


def test_feature_order_matches_the_committed_preprocessor():
    from src.serving.predictor import load_predictor

    predictor, error = load_predictor()
    assert predictor is not None, error
    assert list(FEATURE_ORDER) == list(predictor.feature_order)
    assert len(FEATURE_ORDER) == 78
    assert len(set(FEATURE_ORDER)) == 78


def test_two_packet_flow_reproduces_the_documented_formulas():
    record = make_flow(
        tcp("10.0.0.5", "93.184.216.34", 51514, 80, "S", 1_700_000_000.0),
        tcp("93.184.216.34", "10.0.0.5", 80, 51514, "SA", 1_700_000_000.1),
    )
    features = extract_features(record)
    assert set(features) == set(FEATURE_ORDER)
    assert features["Destination Port"] == 80
    assert features["Flow Duration"] == pytest.approx(100_000.0)
    assert features["Total Fwd Packets"] == 1
    assert features["Total Backward Packets"] == 1
    assert features["Total Length of Fwd Packets"] == 40
    assert features["Total Length of Bwd Packets"] == 40
    assert features["Flow Bytes/s"] == pytest.approx(800.0)
    assert features["Flow Packets/s"] == pytest.approx(20.0)
    assert features["Flow IAT Mean"] == pytest.approx(100_000.0)
    assert features["Flow IAT Min"] == pytest.approx(100_000.0)
    assert features["Fwd IAT Total"] == 0.0
    assert features["Bwd IAT Total"] == 0.0
    assert features["Fwd Header Length"] == 40
    assert features["Bwd Header Length"] == 40
    assert features["Fwd Header Length.1"] == 40
    assert features["Init_Win_bytes_forward"] == 64240
    assert features["Init_Win_bytes_backward"] == 64240
    assert features["SYN Flag Count"] == 2
    assert features["ACK Flag Count"] == 1
    assert features["Average Packet Size"] == 40.0


def test_single_packet_flow_has_no_infinite_rates():
    record = make_flow(tcp("10.0.0.5", "93.184.216.34", 51514, 80, "S", 1_700_000_000.0))
    features = extract_features(record)
    assert features["Flow Duration"] == 0.0
    assert features["Flow Bytes/s"] == 0.0
    assert features["Flow Packets/s"] == 0.0
    assert features["Fwd Packets/s"] == 0.0
    assert all(math.isfinite(value) for value in features.values())


def test_udp_flow_has_zero_tcp_flags_and_headers():
    pkt = IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=53000, dport=53) / Raw(b"q")
    pkt.time = 1_700_000_000.0
    record = make_flow(pkt)
    features = extract_features(record)
    assert features["Destination Port"] == 53
    assert features["SYN Flag Count"] == 0
    assert features["ACK Flag Count"] == 0
    assert features["Init_Win_bytes_forward"] == 0
    assert features["min_seg_size_forward"] == 0
    assert features["Total Length of Fwd Packets"] == 29


def test_validation_reports_missing_and_extra_features():
    with pytest.raises(FeatureContractError) as missing:
        validate_features({name: 0.0 for name in FEATURE_ORDER[:-1]})
    assert missing.value.missing == [FEATURE_ORDER[-1]]
    extra = {name: 0.0 for name in FEATURE_ORDER}
    extra["Not A Feature"] = 1.0
    with pytest.raises(FeatureContractError) as unexpected:
        validate_features(extra)
    assert unexpected.value.extra == ["Not A Feature"]


def test_validation_rejects_non_numeric_and_non_finite_values():
    with pytest.raises(FeatureContractError):
        validate_features({name: 0.0 for name in FEATURE_ORDER} | {"Flow Duration": "nan-ish"})
    with pytest.raises(FeatureContractError):
        validate_features({name: 0.0 for name in FEATURE_ORDER} | {"Flow Duration": float("nan")})
    with pytest.raises(FeatureContractError):
        validate_features({name: 0.0 for name in FEATURE_ORDER} | {"Flow Duration": float("inf")})


def test_vector_preserves_order():
    values = {name: float(index) for index, name in enumerate(FEATURE_ORDER)}
    ordered = vector(values)
    assert ordered[0] == 0.0
    assert ordered[-1] == 77.0


def test_compatibility_report_marks_approximations():
    report = compatibility_report()
    assert report["total"] == 78
    assert report["counts"]["approximate"] >= 10
    status, note = feature_status("Fwd Avg Bytes/Bulk")
    assert status == "approximate" and note


def test_extracted_features_reach_the_existing_model():
    from src.serving.predictor import load_predictor

    predictor, error = load_predictor()
    assert predictor is not None, error
    record = make_flow(
        tcp("10.0.0.5", "93.184.216.34", 51514, 80, "S", 1_700_000_000.0),
        tcp("93.184.216.34", "10.0.0.5", 80, 51514, "SA", 1_700_000_000.1),
    )
    result = predictor.predict(extract_features(record))
    assert result["label"] in predictor.classes
    assert result["confidence"] is not None


def test_demo_rows_build_the_same_78_feature_vector():
    rows = load_demo_rows("app/data/demo_flows.csv", max_rows=5)
    assert rows
    record = row_to_record(rows[0], index=1, session_uid="test")
    features = extract_features(record)
    assert len(features) == 78
    assert record.source == "demo" and record.demo is True
    assert record.meta["ip_available"] is False
