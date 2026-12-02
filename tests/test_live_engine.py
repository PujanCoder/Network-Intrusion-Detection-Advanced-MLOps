"""End-to-end live pipeline tests: demo replay, pcap capture, failures, shutdown."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest
from scapy.all import IP, TCP, Raw, wrpcap

from src.live.config import LiveConfig
from src.live.demo import load_demo_rows, row_to_record
from src.live.engine import LiveEngine
from src.live.store import LiveStore

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "app" / "data" / "demo_flows.csv"


def wait_for(predicate, timeout: float = 20.0, interval: float = 0.05) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def config(tmp_path: Path, **overrides) -> LiveConfig:
    values = dict(
        db_path=tmp_path / "live.db",
        demo_csv=DEMO,
        demo_rate=100.0,
        demo_loop=False,
        batch_size=8,
        queue_size=100,
        metrics_interval_s=1.0,
        sweep_interval_s=0.2,
        idle_timeout_s=5.0,
        flow_timeout_s=30.0,
    )
    values.update(overrides)
    return LiveConfig(**values)


def test_demo_replay_flows_through_model_store_and_alerts(tmp_path: Path):
    engine = LiveEngine(config(tmp_path))
    try:
        engine.start_demo(rate=100.0, loop=False)
        assert wait_for(lambda: engine.status()["counters"]["flows_completed"] >= 5)
        status = engine.status()
        assert status["mode"] == "demo"
        assert status["predictor"]["loaded"] is True
        events = engine.store.list_events(source="demo", limit=100)
        assert len(events) >= 5
        assert all(event["source"] == "demo" and event["demo"] == 1 for event in events)
        assert all(event["label"] in {"BENIGN", "DDoS"} for event in events)
        assert any(event["is_attack"] == 1 for event in events)
        alerts = engine.store.list_alerts(source="demo", limit=100)
        assert alerts and all(alert["message"] for alert in alerts)
        assert engine.store.count_events(source="live") == 0, "demo events must not appear as live"
        assert status["counters"]["packets_captured"] == 0
    finally:
        engine.stop()
        engine.close()


def test_pcap_replay_proves_packet_to_prediction_end_to_end(tmp_path: Path):
    base = 1_700_000_000.0
    packets = [
        IP(src="10.0.0.5", dst="93.184.216.34") / TCP(sport=51514, dport=80, flags="S", window=64240),
        IP(src="93.184.216.34", dst="10.0.0.5") / TCP(sport=80, dport=51514, flags="SA", window=64240),
        IP(src="10.0.0.5", dst="93.184.216.34") / TCP(sport=51514, dport=80, flags="PA") / Raw(b"x" * 200),
        IP(src="93.184.216.34", dst="10.0.0.5") / TCP(sport=80, dport=51514, flags="PA") / Raw(b"y" * 900),
        IP(src="10.0.0.5", dst="93.184.216.34") / TCP(sport=51514, dport=80, flags="FA"),
    ]
    for index, packet in enumerate(packets):
        packet.time = base + index * 0.01
    pcap = tmp_path / "flow.pcap"
    wrpcap(str(pcap), packets)

    engine = LiveEngine(config(tmp_path))
    try:
        assert engine.start_pcap(pcap)["mode"] == "pcap"
        assert wait_for(lambda: engine.status()["counters"]["packets_parsed"] == len(packets))
        engine.stop()
        events = engine.store.list_events(source="pcap", limit=10)
        assert len(events) == 1
        event = events[0]
        assert event["source"] == "pcap"
        assert event["protocol"] == "tcp"
        assert event["src_ip"] == "10.0.0.5" and event["dst_port"] == 80
        assert event["packet_count"] == 5
        assert event["status"] == "scored"
        assert event["label"] in {"BENIGN", "DDoS"}
        assert event["latency_ms"] is not None
    finally:
        engine.stop()
        engine.close()


def test_model_failure_is_recorded_without_crashing(tmp_path: Path):
    class BrokenPredictor:
        estimator = "Broken"
        version = "broken"
        classes = ["BENIGN", "DDoS"]

        def predict(self, features):
            raise RuntimeError("model exploded")

        def predict_frame(self, frame):
            raise RuntimeError("model exploded")

    engine = LiveEngine(config(tmp_path))
    engine._predictor = BrokenPredictor()
    try:
        engine.start_demo(rate=100.0, loop=False)
        assert wait_for(lambda: engine.status()["counters"]["flows_completed"] >= 3)
        events = engine.store.list_events(source="demo", limit=10)
        assert events
        assert all(event["status"] == "error" for event in events)
        assert all("model exploded" in (event["error"] or "") for event in events)
        assert engine.store.count_alerts(source="demo") == 0
        assert engine.status()["counters"]["prediction_errors"] >= 1
    finally:
        engine.stop()
        engine.close()


def test_bounded_queue_reports_backpressure(tmp_path: Path):
    engine = LiveEngine(config(tmp_path, queue_size=1))
    try:
        row = load_demo_rows(DEMO, max_rows=1)[0]
        record = row_to_record(row, index=1, session_uid="test")
        assert engine._enqueue(record) is True
        assert engine._enqueue(record) is False
        assert engine.status()["counters"]["dropped_flows"] == 1
    finally:
        engine.close()


def test_stop_joins_threads_and_marks_the_session_stopped(tmp_path: Path):
    engine = LiveEngine(config(tmp_path))
    engine.start_demo(rate=100.0, loop=False)
    assert wait_for(lambda: engine.status()["counters"]["flows_completed"] >= 1)
    engine.stop()
    names = {thread.name for thread in threading.enumerate()}
    assert "live-inference" not in names
    assert "live-sweeper" not in names
    status = engine.status()
    assert status["mode"] == "stopped"
    assert status["running"] is False
    sessions = engine.store.sessions()
    assert sessions and sessions[0]["status"] == "stopped"
    engine.close()


def test_configure_updates_timeouts(tmp_path: Path):
    engine = LiveEngine(config(tmp_path))
    try:
        result = engine.configure(idle_timeout_s=12.0, flow_timeout_s=60.0)
        assert result == {"idle_timeout_s": 12.0, "flow_timeout_s": 60.0}
        result = engine.configure(idle_timeout_s=20.0, flow_timeout_s=10.0)
        assert result["flow_timeout_s"] >= result["idle_timeout_s"]
    finally:
        engine.close()


def test_status_exposes_real_engine_facts(tmp_path: Path):
    engine = LiveEngine(config(tmp_path))
    try:
        status = engine.status()
        assert status["mode"] == "stopped"
        assert status["store"]["ok"] is True
        assert "interfaces" in status and isinstance(status["interfaces"], list)
        assert status["dropped_packets"] is None
        assert "not observable" in status["dropped_packets_note"].lower()
        assert status["predictor"]["features_in"] in {0, 78}
    finally:
        engine.close()


def test_capture_interruption_is_surfaced_without_crashing(tmp_path: Path):
    class InterruptedCapture:
        kind = "live"
        running = False

        def poll_error(self) -> str:
            return "pcap interface disappeared"

    engine = LiveEngine(config(tmp_path))
    engine._capture = InterruptedCapture()
    engine._mode = "live"
    try:
        engine._check_capture_health()
        status = engine.status()
        assert status["mode"] == "error"
        assert "pcap interface disappeared" in (status["capture_error"] or "")
        assert any(item["kind"] == "capture" for item in status["errors"])
    finally:
        engine._mode = "stopped"
        engine.close()


def test_pcap_sweep_uses_packet_time_not_wall_clock(tmp_path: Path):
    base = 1_700_000_000.0
    packets = [
        IP(src="10.1.0.5", dst="10.1.0.9") / TCP(sport=40000, dport=443, flags="PA") / Raw(b"z" * 80)
        for _ in range(250)
    ]
    for index, packet in enumerate(packets):
        packet.time = base + index * 0.01
    pcap = tmp_path / "long-flow.pcap"
    wrpcap(str(pcap), packets)

    engine = LiveEngine(config(tmp_path, idle_timeout_s=5.0, flow_timeout_s=30.0))
    try:
        engine.start_pcap(pcap)
        assert wait_for(lambda: engine.status()["counters"]["packets_parsed"] == 250)
        engine.stop()
        events = engine.store.list_events(source="pcap", limit=10)
        assert len(events) == 1
        assert events[0]["packet_count"] == 250
    finally:
        engine.stop()
        engine.close()
