"""SQLite live-store tests: persistence, pagination, alerts, retention, concurrency."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from src.live.alerts import build_alert
from src.live.store import LiveStore, LiveStoreError


def flow(flow_id: str, *, source: str = "live", ts: float | None = None, is_attack: bool = False, label: str = "BENIGN"):
    ts = time.time() if ts is None else ts
    return {
        "flow_id": flow_id,
        "source": source,
        "demo": source == "demo",
        "ts": ts,
        "start_ts": ts - 0.1,
        "end_ts": ts,
        "src_ip": "10.0.0.5",
        "dst_ip": "93.184.216.34",
        "src_port": 51514,
        "dst_port": 80,
        "protocol": "tcp",
        "packet_count": 5,
        "byte_count": 500,
        "duration_us": 100_000.0,
        "features": {"Destination Port": 80.0},
    }, {
        "ts": ts,
        "label": label,
        "is_attack": is_attack,
        "confidence": 0.99 if is_attack else 0.95,
        "proba_attack": 0.99 if is_attack else 0.05,
        "status": "scored",
        "error": None,
        "latency_ms": 2.5,
        "end_to_end_ms": 12.5,
        "batch_size": 8,
        "model_name": "RandomForestClassifier",
        "model_version": "test",
        "actual_label": label if source == "demo" else None,
    }


def test_schema_version_and_health(tmp_path: Path):
    store = LiveStore(tmp_path / "live.db")
    try:
        health = store.health()
        assert health["ok"] is True
        assert health["schema_version"] >= 2
        assert store.sessions() == []
    finally:
        store.close()


def test_insert_and_read_a_detection(tmp_path: Path):
    store = LiveStore(tmp_path / "live.db")
    try:
        f, p = flow("flow-1", is_attack=True, label="DDoS")
        alert = build_alert({**f, "session_uid": "s1"}, p)
        outcome = store.insert_detection(f, p, alert)
        assert outcome["inserted"] is True
        assert outcome["alert_id"] is not None
        events = store.list_events(source="live")
        assert len(events) == 1
        event = events[0]
        assert event["label"] == "DDoS" and event["is_attack"] == 1
        assert event["severity"] == "CRITICAL"
        assert event["latency_ms"] == pytest.approx(2.5)
        assert event["end_to_end_ms"] == pytest.approx(12.5)
        assert store.count_events(source="live") == 1
        detail = store.get_event("flow-1")
        assert detail is not None and detail["features"]["Destination Port"] == 80.0
    finally:
        store.close()


def test_duplicate_flow_is_ignored(tmp_path: Path):
    store = LiveStore(tmp_path / "live.db")
    try:
        f, p = flow("flow-dup")
        assert store.insert_detection(f, p)["inserted"] is True
        duplicate = store.insert_detection(f, p)
        assert duplicate["inserted"] is False and duplicate["duplicate"] is True
        assert store.count_events() == 1
    finally:
        store.close()


def test_source_filters_keep_live_and_demo_separate(tmp_path: Path):
    store = LiveStore(tmp_path / "live.db")
    try:
        for index in range(3):
            f, p = flow(f"live-{index}", source="live")
            store.insert_detection(f, p)
        for index in range(2):
            f, p = flow(f"demo-{index}", source="demo")
            store.insert_detection(f, p)
        assert store.count_events(source="live") == 3
        assert store.count_events(source="demo") == 2
        assert store.summary(source="live")["total"] == 3
        assert store.summary(source="demo")["total"] == 2
    finally:
        store.close()


def test_pagination_filters_and_search(tmp_path: Path):
    store = LiveStore(tmp_path / "live.db")
    try:
        base = time.time() - 100
        for index in range(10):
            f, p = flow(f"flow-{index}", ts=base + index, is_attack=index % 2 == 0, label="DDoS" if index % 2 == 0 else "BENIGN")
            store.insert_detection(f, p)
        page = store.list_events(limit=4, offset=0, source="live")
        assert len(page) == 4
        assert page[0]["flow_uid"] == "flow-9"
        attacks = store.list_events(limit=100, only_attacks=True)
        assert len(attacks) == 5 and all(item["is_attack"] == 1 for item in attacks)
        assert store.count_events(search="10.0.0.5") == 10
        assert store.count_events(start=base + 8) == 2
    finally:
        store.close()


def test_alerts_can_be_acknowledged_and_filtered(tmp_path: Path):
    store = LiveStore(tmp_path / "live.db")
    try:
        for index in range(3):
            f, p = flow(f"attack-{index}", is_attack=True, label="DDoS")
            store.insert_detection(f, p, build_alert(f, p))
        alerts = store.list_alerts(source="live")
        assert len(alerts) == 3
        first = alerts[0]["id"]
        assert store.acknowledge_alert(first) is True
        assert store.count_alerts(source="live", acknowledged=True) == 1
        assert store.count_alerts(source="live", acknowledged=False) == 2
        assert store.list_alerts(source="live", severity="CRITICAL")
        assert store.acknowledge_alert(99999) is False
    finally:
        store.close()


def test_metrics_snapshots_and_derived_rates(tmp_path: Path):
    store = LiveStore(tmp_path / "live.db")
    try:
        store.record_metrics("s1", "live", {"packets": 100, "bytes": 10_000, "flows_active": 3, "flows_completed": 4, "predictions": 4, "attacks": 1})
        time.sleep(0.05)
        store.record_metrics("s1", "live", {"packets": 300, "bytes": 30_000, "flows_active": 5, "flows_completed": 8, "predictions": 8, "attacks": 2})
        system = store.system_series(source="live")
        assert len(system) == 2
        assert system[0]["packets_per_second"] is None
        assert system[1]["packets_per_second"] > 0
        assert system[1]["flows_active"] == 5
    finally:
        store.close()


def test_retention_cleanup_removes_old_rows(tmp_path: Path):
    store = LiveStore(tmp_path / "live.db", retention_days=1)
    try:
        old = time.time() - 3 * 86400
        f, p = flow("old", ts=old)
        store.insert_detection(f, p)
        f2, p2 = flow("new")
        store.insert_detection(f2, p2)
        store.cleanup(retention_days=1)
        assert store.count_events() == 1
        assert store.list_events()[0]["flow_uid"] == "new"
    finally:
        store.close()


def test_clear_events_only_removes_the_requested_source(tmp_path: Path):
    store = LiveStore(tmp_path / "live.db")
    try:
        for index in range(2):
            f, p = flow(f"live-{index}", source="live")
            store.insert_detection(f, p)
        f, p = flow("demo-1", source="demo")
        store.insert_detection(f, p)
        store.clear_events(source="live")
        assert store.count_events(source="live") == 0
        assert store.count_events(source="demo") == 1
    finally:
        store.close()


def test_concurrent_writes_are_serialised(tmp_path: Path):
    store = LiveStore(tmp_path / "live.db")

    def write(index: int) -> bool:
        f, p = flow(f"thread-{index}")
        return bool(store.insert_detection(f, p)["inserted"])

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(write, range(40)))
        assert all(results)
        assert store.count_events() == 40
    finally:
        store.close()


def test_closed_store_reports_an_error(tmp_path: Path):
    store = LiveStore(tmp_path / "live.db")
    store.close()
    with pytest.raises(LiveStoreError):
        store.list_events()
    assert store.health()["ok"] is False


def test_system_series_keeps_pcap_separate_from_live_and_demo(tmp_path: Path):
    store = LiveStore(tmp_path / "live.db")
    try:
        store.record_metrics("live-session", "live", {"packets": 10, "bytes": 1000})
        store.record_metrics("demo-session", "demo", {"packets": 20, "bytes": 2000})
        store.record_metrics("pcap-session", "pcap", {"packets": 30, "bytes": 3000})
        pcap = store.system_series(source="pcap")
        assert len(pcap) == 1
        assert pcap[0]["packets_per_second"] is None
    finally:
        store.close()
