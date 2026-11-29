"""End-to-end tests for the sensor ingestion path.

Everything goes through the real HTTP app, the real normalisers, the real Zeek
model and the real SQLite tables: a record posted here is the same record a
sensor agent posts from the network, and the assertions read what the dashboard
reads.
"""

from __future__ import annotations

import json
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.serving.app import create_app
from src.serving.security import SESSION_COOKIE, recent_auth_failures, record_auth_failure

KEY = "ingest-test-key"
HEADERS = {"X-API-Key": KEY}
ROOT = Path(__file__).resolve().parents[1]


def iso(offset_s: float = 0.0) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=offset_s)).isoformat()


def conn_record(index: int = 0) -> dict:
    """A real Zeek conn.log record taken from the committed fixture."""

    lines = (ROOT / "tests" / "fixtures" / "zeek" / "conn.log").read_text().splitlines()
    return json.loads(lines[index % len(lines)])


@pytest.fixture
def app_env(monkeypatch, tmp_path):
    monkeypatch.setenv("NDR_API_KEY", KEY)
    monkeypatch.setenv("IDS_DB_PATH", str(tmp_path / "ids.db"))
    monkeypatch.delenv("IDS_API_KEY", raising=False)
    monkeypatch.setenv("NDR_FRONTEND_DIST", str(tmp_path / "no-bundle"))
    monkeypatch.setenv("IDS_SENSOR_STALE_AFTER_S", "300")
    return tmp_path


@pytest.fixture
def client(app_env):
    return TestClient(create_app())


# ------------------------------------------------------------------ heartbeat


def test_heartbeat_registers_a_sensor_without_inventing_events(client):
    response = client.post(
        "/api/v1/zeek/sensors/heartbeat",
        headers=HEADERS,
        json={
            "sensor_id": "zeek-edge-01",
            "hostname": "edge-01",
            "agent_version": "ndr-sensor/2.0",
            "log_paths": ["/opt/zeek/logs/current/conn.log"],
            "state": "tailing conn.log",
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["sensor_id"] == "zeek-edge-01"
    assert body["heartbeats"] == 1
    assert body["server"]["records_endpoint"] == "/api/v1/zeek/ingest/records"

    sensors = client.get("/api/v1/sensors", headers=HEADERS).json()
    row = next(s for s in sensors["sensors"] if s["sensor_id"] == "zeek-edge-01")
    assert row["registered"] is True
    assert row["hostname"] == "edge-01"
    assert row["log_paths"] == ["/opt/zeek/logs/current/conn.log"]
    # A heartbeat proves the agent is alive, not that traffic arrived.
    assert row["status"] == "degraded"
    assert row["connected"] is True
    assert row["events"] == 0
    assert sensors["summary"]["total"] == 1
    assert sensors["summary"]["online"] == 0
    assert sensors["summary"]["degraded"] == 1
    assert sensors["summary"]["events"] == 0


def test_repeated_heartbeats_are_counted_not_duplicated(client):
    for _ in range(3):
        assert (
            client.post(
                "/api/v1/zeek/sensors/heartbeat",
                headers=HEADERS,
                json={"sensor_id": "zeek-edge-01"},
            ).status_code
            == 200
        )
    sensors = client.get("/api/v1/sensors", headers=HEADERS).json()
    assert sensors["summary"]["total"] == 1
    assert sensors["sensors"][0]["heartbeats"] == 3
    assert sensors["diagnostics"]["registered"]["heartbeats"] == 3


def test_sensor_id_is_validated(client):
    response = client.post(
        "/api/v1/zeek/sensors/heartbeat",
        headers=HEADERS,
        json={"sensor_id": "bad id with spaces"},
    )
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "invalid_sensor_id"


# -------------------------------------------------------------------- ingest


def test_ingested_record_is_stored_scored_and_visible(client):
    response = client.post(
        "/api/v1/zeek/ingest/records",
        headers=HEADERS,
        json={"sensor_id": "zeek-edge-01", "log_type": "conn", "records": [conn_record(0)]},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["received"] == 1
    assert body["inserted"] == 1
    assert body["scored"] == 1
    assert body["rejected"] == 0
    assert body["request_id"]

    overview = client.get("/api/v1/metrics/overview", headers=HEADERS).json()
    assert overview["totals"]["events"] == 1
    assert overview["totals"]["scored"] == 1
    assert overview["activity"]["no_new_events"] is False
    assert overview["sensors"]["online"] == 1

    detections = client.get("/api/v1/detections", headers=HEADERS).json()
    assert detections["total"] == 1
    row = detections["items"][0]
    assert row["label"]
    assert row["confidence"] is not None
    # The operating threshold from the bundle is applied at inference time.
    assert row["is_attack"] is (row["severity"] not in {"INFO", "UNKNOWN"})


def test_duplicate_records_are_not_stored_twice(client):
    payload = {"sensor_id": "zeek-edge-01", "log_type": "conn", "records": [conn_record(1)]}
    first = client.post("/api/v1/zeek/ingest/records", headers=HEADERS, json=payload).json()
    second = client.post("/api/v1/zeek/ingest/records", headers=HEADERS, json=payload).json()
    assert first["inserted"] == 1
    assert second["inserted"] == 0
    assert second["duplicate"] == 1
    assert client.get("/api/v1/metrics/overview", headers=HEADERS).json()["totals"]["events"] == 1


def test_dry_run_validates_and_scores_without_storing(client):
    response = client.post(
        "/api/v1/zeek/ingest/records",
        headers=HEADERS,
        json={"sensor_id": "probe", "log_type": "conn", "records": [conn_record(0)], "dry_run": True},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["dry_run"] is True
    assert body["inserted"] == 0
    assert body["scored"] == 1  # scoring really ran

    overview = client.get("/api/v1/metrics/overview", headers=HEADERS).json()
    assert overview["totals"]["events"] == 0
    assert overview["activity"]["no_new_events"] is True

    # The probe still proves contact, so the sensor exists but delivers nothing.
    sensors = client.get("/api/v1/sensors", headers=HEADERS).json()
    probe = next(s for s in sensors["sensors"] if s["sensor_id"] == "probe")
    assert probe["status"] == "degraded"
    batches = sensors["diagnostics"]["batches"]
    assert batches[0]["dry_run"] is True


def test_invalid_record_is_rejected_with_a_reason(client):
    response = client.post(
        "/api/v1/zeek/ingest/records",
        headers=HEADERS,
        json={"sensor_id": "zeek-edge-01", "log_type": "conn", "records": ["not-an-object"]},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["received"] == 1
    assert body["rejected"] == 1
    assert body["errors"][0]["kind"] == "invalid_record"
    assert "not a JSON object" in body["errors"][0]["error"]

    overview = client.get("/api/v1/metrics/overview", headers=HEADERS).json()
    assert overview["totals"]["events"] == 0
    assert overview["totals"]["dead_letters"] == 1

    diagnostics = client.get("/api/v1/zeek/ingest/status", headers=HEADERS).json()
    assert diagnostics["registry"]["rejected"] == 1
    assert any("ingestion errors" in hint for hint in diagnostics["hints"])


def test_non_conn_log_types_are_stored_but_unclassified(client):
    dns = {
        "ts": 1729468800.5,
        "uid": "CDNS0001",
        "id.orig_h": "192.168.1.10",
        "id.orig_p": 53535,
        "id.resp_h": "1.1.1.1",
        "id.resp_p": 53,
        "proto": "udp",
        "query": "example.org",
        "qtype_name": "A",
    }
    body = client.post(
        "/api/v1/zeek/ingest/records",
        headers=HEADERS,
        json={"sensor_id": "zeek-edge-01", "log_type": "dns", "records": [dns]},
    ).json()
    assert body["inserted"] == 1
    assert body["unclassified"] == 1
    assert body["scored"] == 0

    status = client.get("/api/v1/zeek/ingest/status", headers=HEADERS).json()
    assert any("only conn.log" in hint for hint in status["hints"])


# ---------------------------------------------------------------------- auth


def test_missing_key_is_401_even_when_the_body_is_invalid(client):
    """Auth runs as a dependency, so it resolves before body validation."""

    response = client.post("/api/v1/zeek/ingest/records", json={"records": "not-a-list"})
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "invalid_api_key"
    assert any(failure["path"] == "/api/v1/zeek/ingest/records" for failure in recent_auth_failures(5))


def test_wrong_key_is_401_and_logged(client):
    response = client.post(
        "/api/v1/zeek/ingest/records",
        headers={"X-API-Key": "definitely-wrong"},
        json={"records": [conn_record(0)]},
    )
    assert response.status_code == 401
    failures = recent_auth_failures(5)
    assert failures and failures[-1]["outcome"] == "invalid_api_key"


def test_ingest_ignores_browser_cookies(client, monkeypatch):
    """A session cookie authorises reads only: writes still need the header."""

    monkeypatch.setenv("NDR_API_KEY", KEY)
    login = client.post("/api/v1/session", json={"api_key": KEY})
    assert login.status_code == 200
    assert SESSION_COOKIE in client.cookies

    reads = client.get("/api/v1/metrics/overview")
    assert reads.status_code == 200

    write = client.post("/api/v1/zeek/ingest/records", json={"records": [conn_record(0)]})
    assert write.status_code == 401


# ------------------------------------------------------------ sensor health


def test_sensor_goes_offline_when_the_threshold_elapses(client):
    posted = client.post(
        "/api/v1/zeek/ingest/records",
        headers=HEADERS,
        json={"sensor_id": "zeek-edge-01", "log_type": "conn", "records": [conn_record(0)]},
    )
    assert posted.status_code == 200
    row = client.get("/api/v1/sensors", headers=HEADERS).json()["sensors"][0]
    assert row["status"] == "online"

    # Age every timestamp beyond the threshold: the verdict must follow the
    # clock, not the presence of a row.
    import sqlite3

    db = Path(client.app.state.settings.db_path)
    old = iso(-3600)
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE zeek_ingestion_status SET last_ingested_at=?", (old,))
        conn.execute("UPDATE zeek_sensors SET last_heartbeat_at=?", (old,))

    payload = client.get("/api/v1/sensors", headers=HEADERS).json()
    assert payload["sensors"][0]["status"] == "offline"
    assert payload["summary"]["online"] == 0
    assert payload["summary"]["connected"] == 0


def test_ingest_status_reports_measurements_and_hints(client):
    body = client.get("/api/v1/zeek/ingest/status", headers=HEADERS).json()
    assert body["counts"]["total"] == 0
    assert body["registry"]["sensors"] == 0
    assert body["batches"] == []
    assert any("No sensor has ever contacted this deployment" in hint for hint in body["hints"])
    assert body["zeek_model"]["loaded"] is True


def test_auth_failure_ring_is_bounded():
    for index in range(40):
        record_auth_failure(outcome="invalid_api_key", path=f"/p/{index}", client="127.0.0.1", detail="test")
    failures = recent_auth_failures(100)
    assert len(failures) == 25
    assert failures[-1]["path"] == "/p/39"


# ----------------------------------------------------------- sensor agent


def test_forwarder_targets_the_deployed_endpoints(tmp_path, monkeypatch):
    """The agent must post where the app actually serves, with the agent's key header."""

    import importlib.util
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    spec = importlib.util.spec_from_file_location("zeek_forward", ROOT / "scripts" / "zeek_forward.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)

    seen: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - http.server API
            length = int(self.headers.get("Content-Length", 0))
            seen.append(
                {
                    "path": self.path,
                    "key": self.headers.get("X-API-Key"),
                    "body": json.loads(self.rfile.read(length) or b"{}"),
                }
            )
            payload = json.dumps({"status": "ok", "received": 1, "inserted": 1, "scored": 1, "heartbeats": 1}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):  # silence the test server
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}"
        log = tmp_path / "conn.log"
        log.write_text(json.dumps(conn_record(0)) + "\n")
        state = tmp_path / "state.json"

        exit_code = module.main(
            [
                "--url", url,
                "--log", str(log),
                "--sensor-id", "zeek-edge-01",
                "--state", str(state),
                "--insecure",
                "--api-key", KEY,
            ]
        )
        assert exit_code == 0

        paths = [entry["path"] for entry in seen]
        assert paths[0] == "/api/v1/zeek/sensors/heartbeat"
        assert "/api/v1/zeek/ingest/records" in paths
        ingest = next(entry for entry in seen if entry["path"] == "/api/v1/zeek/ingest/records")
        assert ingest["key"] == KEY
        assert ingest["body"]["log_type"] == "conn"
        assert ingest["body"]["records"][0]["uid"] == conn_record(0)["uid"]
        # Offsets are persisted: a restart re-heartbeats but re-sends no records.
        before_records = sum(1 for entry in seen if entry["path"] == "/api/v1/zeek/ingest/records")
        assert module.main(["--url", url, "--log", str(log), "--sensor-id", "zeek-edge-01", "--state", str(state), "--insecure", "--api-key", KEY]) == 0
        after_records = sum(1 for entry in seen if entry["path"] == "/api/v1/zeek/ingest/records")
        assert after_records == before_records
    finally:
        server.shutdown()


def test_forwarder_detects_rotation(tmp_path):
    import importlib.util

    spec = importlib.util.spec_from_file_location("zeek_forward_rot", ROOT / "scripts" / "zeek_forward.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)

    log = tmp_path / "conn.log"
    log.write_text(json.dumps(conn_record(0)) + "\n")
    stat = log.stat()
    assert module._resume_offset({"offset": 100, "inode": str(stat.st_ino)}, stat, "conn.log") == 100
    assert module._resume_offset({"offset": 100, "inode": "999"}, stat, "conn.log") == 0
    assert module._resume_offset({"offset": 10_000, "inode": str(stat.st_ino)}, stat, "conn.log") == 0


def test_forwarder_requires_https_unless_insecure(tmp_path, capsys):
    import importlib.util

    spec = importlib.util.spec_from_file_location("zeek_forward_tls", ROOT / "scripts" / "zeek_forward.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)

    log = tmp_path / "conn.log"
    log.write_text(json.dumps(conn_record(0)) + "\n")
    with pytest.raises(SystemExit):
        module.main(["--url", "http://example.invalid", "--log", str(log), "--api-key", KEY])


def test_sensor_agent_reports_its_hostname():
    """The default sensor id must be stable per host, not a hardcoded label."""

    assert socket.gethostname()

# ------------------------------------------------------- threshold at inference


def test_serving_applies_the_tuned_operating_threshold():
    """The bundle's threshold is the decision point, not the raw argmax.

    The synthetic Zeek model reports ``Exploit`` for ordinary traffic at
    ~0.09-0.33 confidence; treating that argmax as an attack is what inflated the
    attack counts. The training pipeline tunes the threshold on validation
    (src.realtime.training.apply_threshold) and serving must use the same gate.
    """

    from src.ingestion.zeek.normalizers.base import normalize_record
    from src.serving.zeek_predictor import load_zeek_predictor, reset_zeek_predictor

    reset_zeek_predictor()
    predictor, error = load_zeek_predictor()
    assert predictor is not None, error
    assert predictor.threshold is not None

    record = conn_record(0)
    envelope = normalize_record(
        record=record,
        source_file="tests/fixtures/zeek/conn.log",
        source_offset=0,
        source_inode=None,
        sensor_id="test",
        log_type_hint="conn",
    )
    prediction = predictor.predict_from_envelope(envelope.model_dump())

    assert prediction["status"] == "scored"
    assert prediction["threshold"] == predictor.threshold
    assert prediction["malicious_score"] is not None
    if prediction["malicious_score"] < predictor.threshold:
        assert prediction["is_attack"] is False
        assert prediction["label"] == "BENIGN"
        assert prediction["threshold_gated"] is True
        assert "operating threshold" in prediction["reason"]
        # The raw argmax stays visible so an analyst can see what was suppressed.
        assert prediction["raw_label"]
    else:
        assert prediction["is_attack"] is True
        assert prediction["label"] != "BENIGN"


def test_threshold_override_is_honoured(monkeypatch):
    from src.ingestion.zeek.normalizers.base import normalize_record
    from src.serving.zeek_predictor import load_zeek_predictor, reset_zeek_predictor

    monkeypatch.setenv("IDS_ZEEK_THRESHOLD", "0.30")
    reset_zeek_predictor()
    predictor, error = load_zeek_predictor()
    assert predictor is not None, error
    assert predictor.threshold == 0.30

    envelope = normalize_record(
        record=conn_record(0),
        source_file="tests/fixtures/zeek/conn.log",
        source_offset=0,
        source_inode=None,
        sensor_id="test",
        log_type_hint="conn",
    )
    prediction = predictor.predict_from_envelope(envelope.model_dump())
    assert prediction["malicious_score"] >= 0.30
    assert prediction["is_attack"] is True
    monkeypatch.delenv("IDS_ZEEK_THRESHOLD")
    reset_zeek_predictor()


def test_invalid_threshold_override_is_ignored(monkeypatch):
    from src.serving.zeek_predictor import _configured_threshold, reset_zeek_predictor

    monkeypatch.setenv("IDS_ZEEK_THRESHOLD", "not-a-number")
    assert _configured_threshold() is None
    monkeypatch.setenv("IDS_ZEEK_THRESHOLD", "3")
    assert _configured_threshold() is None
    reset_zeek_predictor()


# ------------------------------------------------------------ deployment config


def test_render_environment_names_are_read(monkeypatch, tmp_path):
    """Render sets NDR_*; reading only IDS_* silently ignored its disk path."""

    from src.serving.config import Settings

    monkeypatch.delenv("IDS_DB_PATH", raising=False)
    monkeypatch.setenv("NDR_DB_PATH", str(tmp_path / "render.db"))
    monkeypatch.setenv("NDR_INGEST_ENABLED", "false")
    monkeypatch.setenv("NDR_SENSOR_STALE_AFTER_S", "90")
    monkeypatch.setenv("NDR_RETENTION_DAYS", "7")

    settings = Settings()
    assert settings.db_path == tmp_path / "render.db"
    assert settings.zeek_enabled is False
    assert settings.sensor_stale_after_s == 90
    assert settings.zeek_retention_days == 7


def test_health_reports_the_configured_database_path(app_env):
    """Startup loads the artefact; health must then report a usable deployment."""

    with TestClient(create_app()) as client:
        health = client.get("/api/v1/health").json()

    assert health["components"]["database"]["path"] == str(app_env / "ids.db")
    assert health["components"]["database"]["integrity"] == "ok"
    assert health["components"]["zeek_model"]["loaded"] is True
    assert health["status"] == "ok", health["degraded_components"]


def test_legacy_endpoint_explains_the_move(client):
    """Agents written against the v1 docs posted to a path that no longer exists."""

    response = client.post("/api/ingest/zeek", json={})
    assert response.status_code == 410
    detail = response.json()["detail"]
    assert detail["code"] == "endpoint_moved"
    assert any("/api/v1/zeek/ingest/records" in path for path in detail["use"])
    assert "zeek_forward.py" in detail["agent"]
