"""Authenticated live sensor API and WebSocket tests."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.live.api import create_live_app
from src.live.config import LiveConfig
from src.live.engine import LiveEngine
from src.serving.config import Settings

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "app" / "data" / "demo_flows.csv"
KEY = "test-key"


def make_app(tmp_path: Path, *, api_key: str = KEY, allow_controls: bool = True):
    config = LiveConfig(
        db_path=tmp_path / "live.db",
        demo_csv=DEMO,
        demo_rate=100.0,
        demo_loop=False,
        batch_size=8,
        queue_size=100,
    )
    engine = LiveEngine(config)
    settings = Settings(IDS_API_KEY=api_key)
    app = create_live_app(engine, settings=settings, allow_controls=allow_controls)
    return app, engine


def wait_for(predicate, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_health_is_public_but_status_requires_a_key(tmp_path: Path):
    app, engine = make_app(tmp_path)
    with TestClient(app) as client:
        health = client.get("/api/v1/live/health")
        assert health.status_code == 200
        assert health.json()["ok"] is True
        assert health.json()["auth_configured"] is True
        assert client.get("/api/v1/live/status").status_code == 401
        assert client.get("/api/v1/live/status", headers={"X-API-Key": "wrong"}).status_code == 401
        status = client.get("/api/v1/live/status", headers={"X-API-Key": KEY})
        assert status.status_code == 200
        assert status.json()["mode"] == "stopped"
    engine.close()


def test_data_endpoints_fail_closed_without_a_configured_key(tmp_path: Path):
    app, engine = make_app(tmp_path, api_key="")
    with TestClient(app) as client:
        assert client.get("/api/v1/live/health").status_code == 200
        assert client.get("/api/v1/live/events").status_code == 503
        assert client.post("/api/v1/live/events/clear", json={}).status_code == 503
    engine.close()


def test_events_alerts_and_acknowledgement(tmp_path: Path):
    app, engine = make_app(tmp_path)
    with TestClient(app) as client:
        engine.store.insert_detection(
            {
                "flow_id": "flow-api-1",
                "source": "live",
                "ts": time.time(),
                "src_ip": "10.0.0.5",
                "dst_ip": "93.184.216.34",
                "src_port": 50000,
                "dst_port": 80,
                "protocol": "tcp",
                "packet_count": 2,
                "byte_count": 100,
                "duration_us": 1000.0,
                "features": {"Destination Port": 80.0},
            },
            {
                "ts": time.time(),
                "label": "DDoS",
                "is_attack": True,
                "confidence": 0.99,
                "status": "scored",
                "latency_ms": 1.0,
            },
            {
                "alert_uid": "alert:flow-api-1",
                "ts": time.time(),
                "severity": "CRITICAL",
                "label": "DDoS",
                "confidence": 0.99,
                "message": "test alert",
            },
        )
        headers = {"X-API-Key": KEY}
        events = client.get("/api/v1/live/events", headers=headers).json()
        assert events["total"] == 1 and events["events"][0]["flow_uid"] == "flow-api-1"
        alerts = client.get("/api/v1/live/alerts", headers=headers).json()
        assert alerts["total"] == 1
        alert_id = alerts["alerts"][0]["id"]
        assert client.post(f"/api/v1/live/alerts/{alert_id}/ack", json={"acknowledged": True}, headers=headers).status_code == 200
        assert client.get("/api/v1/live/alerts?acknowledged=true", headers=headers).json()["total"] == 1
        summary = client.get("/api/v1/live/summary", headers=headers).json()
        assert summary["attacks"] == 1
        assert client.post("/api/v1/live/events/clear", json={"source": "live"}, headers=headers).status_code == 200
        assert client.get("/api/v1/live/events", headers=headers).json()["total"] == 0
    engine.close()


def test_demo_start_stop_through_the_api(tmp_path: Path):
    app, engine = make_app(tmp_path)
    with TestClient(app) as client:
        headers = {"X-API-Key": KEY}
        response = client.post(
            "/api/v1/live/demo/start",
            json={"path": str(DEMO), "rate": 100.0, "loop": False},
            headers=headers,
        )
        assert response.status_code == 200, response.text
        assert response.json()["mode"] == "demo"
        assert wait_for(lambda: engine.status()["counters"]["flows_completed"] >= 3)
        events = client.get("/api/v1/live/events?source=demo", headers=headers).json()
        assert events["total"] >= 3
        assert client.post("/api/v1/live/demo/pause", json={}, headers=headers).status_code == 200
        assert client.post("/api/v1/live/demo/resume", json={}, headers=headers).status_code == 200
        assert client.post("/api/v1/live/capture/stop", json={}, headers=headers).status_code == 200
        assert engine.status()["mode"] == "stopped"
    engine.close()


def test_capture_start_reports_an_unavailable_interface(tmp_path: Path):
    app, engine = make_app(tmp_path)
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/live/capture/start",
            json={"interface": "definitely-not-an-interface", "bpf_filter": "ip"},
            headers={"X-API-Key": KEY},
        )
        assert response.status_code == 503
        detail = response.json()["detail"]
        assert detail["code"] == "capture_unavailable"
        assert "platform" in detail
    engine.close()


def test_ingest_accepts_a_sensor_event_and_rejects_bad_records(tmp_path: Path):
    app, engine = make_app(tmp_path)
    with TestClient(app) as client:
        headers = {"X-API-Key": KEY}
        good = {
            "flow_id": "ingest-1",
            "source": "live",
            "ts": time.time(),
            "src_ip": "10.0.0.5",
            "dst_ip": "10.0.0.6",
            "src_port": 1234,
            "dst_port": 80,
            "protocol": "tcp",
            "label": "BENIGN",
            "is_attack": False,
            "confidence": 0.9,
            "status": "scored",
        }
        response = client.post("/api/v1/live/ingest", json={"events": [good, {"source": "live"}]}, headers=headers)
        assert response.status_code == 200
        payload = response.json()
        assert payload["inserted"] == 1
        assert payload["rejected"] == 1
        assert payload["errors"]
        assert client.get("/api/v1/live/events", headers=headers).json()["total"] == 1
    engine.close()


def test_websocket_requires_the_key_and_sends_a_snapshot(tmp_path: Path):
    app, engine = make_app(tmp_path)
    with TestClient(app) as client:
        with pytest.raises(Exception):
            with client.websocket_connect("/ws/live") as socket:
                socket.receive_json()
        with client.websocket_connect(f"/ws/live?api_key={KEY}") as socket:
            message = socket.receive_json()
            assert message["type"] == "snapshot"
            assert isinstance(message["events"], list)
    engine.close()


def test_controls_can_be_disabled_for_a_read_only_deployment(tmp_path: Path):
    app, engine = make_app(tmp_path, allow_controls=False)
    with TestClient(app) as client:
        assert client.post("/api/v1/live/capture/stop", json={}, headers={"X-API-Key": KEY}).status_code == 404
        assert client.get("/api/v1/live/status", headers={"X-API-Key": KEY}).status_code == 200
    engine.close()
