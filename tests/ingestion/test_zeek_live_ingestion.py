"""End-to-end local Zeek tailer tests.

These exercise the production path: a line written to ``conn.log`` is parsed
(JSON or TSV), scored by the committed Zeek model, stored with its detection,
and broadcast to an authenticated dashboard socket.
"""

from __future__ import annotations

import gzip
import json
import queue
import shutil
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.ingestion.zeek.service import ZeekIngestionService
from src.serving.app import create_app

FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "zeek"
KEY = "local-ingest-key"
HEADERS = {"X-API-Key": KEY}

CONN_RECORD = {
    "ts": 1729468800.123456,
    "uid": "Clocal000001",
    "id.orig_h": "192.168.1.10",
    "id.orig_p": 54321,
    "id.resp_h": "93.184.216.34",
    "id.resp_p": 443,
    "proto": "tcp",
    "service": "ssl",
    "duration": 1.234,
    "orig_bytes": 321,
    "resp_bytes": 6543,
    "conn_state": "SF",
    "orig_pkts": 10,
    "orig_ip_bytes": 900,
    "resp_pkts": 12,
    "resp_ip_bytes": 7000,
}


def _line(record: dict | None = None, *, newline: bool = True) -> str:
    return json.dumps(record or CONN_RECORD) + ("\n" if newline else "")


def _service(tmp_path: Path, logs: Path, **kwargs) -> ZeekIngestionService:
    return ZeekIngestionService(
        db_path=tmp_path / "ids.db",
        log_dir=logs,
        sensor_id="local-test",
        log_types=["conn"],
        poll_interval=0.05,
        **kwargs,
    )


def _receive_json(socket, timeout: float = 8.0) -> dict:
    """Read one WebSocket message without letting a regression hang pytest."""

    result: queue.Queue = queue.Queue(maxsize=1)

    def read() -> None:
        try:
            result.put(socket.receive_json())
        except Exception as exc:  # noqa: BLE001 - surfaced by the assertion below
            result.put({"error": repr(exc)})

    threading.Thread(target=read, daemon=True).start()
    message = result.get(timeout=timeout)
    assert "error" not in message, message
    return message


def test_tsv_conn_log_is_parsed_scored_and_persisted(tmp_path: Path):
    logs = tmp_path / "logs"
    logs.mkdir()
    shutil.copy(FIXTURES / "conn_tsv.log", logs / "conn.log")

    service = _service(tmp_path, logs)
    counts = service.ingest_once()

    assert counts["inserted"] == 2
    assert counts["scored"] == 2
    assert counts["dead_letter"] == 0
    assert service.store.counts()["detections_total"] == 2
    assert service.status()["parser"] == "json+tsv"


def test_partial_line_is_not_consumed_until_complete(tmp_path: Path):
    logs = tmp_path / "logs"
    logs.mkdir()
    log = logs / "conn.log"
    payload = _line()
    log.write_text(payload[:30], encoding="utf-8")

    service = _service(tmp_path, logs)
    assert service.ingest_once()["inserted"] == 0

    with log.open("a", encoding="utf-8") as handle:
        handle.write(payload[30:])
    counts = service.ingest_once()
    assert counts["inserted"] == 1
    assert service.store.counts()["detections_total"] == 1


def test_rotation_and_gzip_archive_are_read_once(tmp_path: Path):
    logs = tmp_path / "logs"
    logs.mkdir()
    active = logs / "conn.log"
    active.write_text(_line({**CONN_RECORD, "uid": "Cold000001"}), encoding="utf-8")

    service = _service(tmp_path, logs)
    assert service.ingest_once()["inserted"] == 1

    # Zeek-style rotation: the old content moves to a compressed archive and a
    # new active file starts at offset zero. Renaming changes the inode, which is
    # how the tailer distinguishes a rotation from an append.
    old = logs / "conn.rotated"
    active.rename(old)
    with gzip.open(logs / "conn.2024-01-01-00-00-00.log.gz", "wb") as archive:
        archive.write(old.read_bytes())
    old.unlink()
    active.write_text(_line({**CONN_RECORD, "uid": "Cnew000002", "ts": CONN_RECORD["ts"] + 1}), encoding="utf-8")

    counts = service.ingest_once()
    assert counts["inserted"] == 1
    assert counts["duplicate"] >= 1  # the archived copy was already stored
    assert service.store.counts()["detections_total"] == 2


def test_duplicate_record_is_not_rescored(tmp_path: Path):
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "conn.log").write_text(_line(), encoding="utf-8")

    service = _service(tmp_path, logs)
    assert service.ingest_once()["inserted"] == 1

    # A second service pointed at a copy with no checkpoint reads the same
    # semantic record again; idempotency comes from the event fingerprint.
    copy_dir = tmp_path / "copy"
    copy_dir.mkdir()
    shutil.copy(logs / "conn.log", copy_dir / "conn.log")
    second = _service(tmp_path, copy_dir)
    counts = second.ingest_once()
    assert counts["inserted"] == 0
    assert counts["duplicate"] == 1
    assert second.store.counts()["detections_total"] == 1


def test_local_tailer_broadcasts_a_scored_detection(tmp_path: Path, monkeypatch):
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "conn.log").write_text("", encoding="utf-8")

    monkeypatch.setenv("NDR_API_KEY", KEY)
    monkeypatch.setenv("IDS_DB_PATH", str(tmp_path / "ids.db"))
    monkeypatch.setenv("NDR_FRONTEND_DIST", str(tmp_path / "no-bundle"))
    monkeypatch.setenv("ZEEK_LOG_DIR", str(logs))
    monkeypatch.setenv("NDR_ZEEK_POLL_INTERVAL", "0.05")
    monkeypatch.delenv("NDR_INGEST_ENABLED", raising=False)
    monkeypatch.delenv("IDS_ZEEK_ENABLED", raising=False)
    monkeypatch.delenv("NDR_ZEEK_ENABLED", raising=False)

    app = create_app()
    with TestClient(app) as client:
        assert app.state.zeek_service is not None
        with client.websocket_connect(f"/ws/alerts?api_key={KEY}") as socket:
            assert _receive_json(socket)["type"] == "hello"

            with (logs / "conn.log").open("a", encoding="utf-8") as handle:
                handle.write(_line())

            deadline = time.time() + 10
            while True:
                message = _receive_json(socket, timeout=max(0.1, deadline - time.time()))
                if message.get("type") == "event":
                    break
                if time.time() >= deadline:
                    pytest.fail("local Zeek event was not broadcast")

            event = message["event"]
            assert event["id"].startswith("zeek:")
            assert event["source"] == "zeek"
            assert event["status"] == "scored"
            assert event["label"]
            assert event["sensor_id"] == "local-sensor"

        sensors = client.get("/api/v1/sensors", headers=HEADERS).json()
        assert sensors["expected"]["local_ingestion_enabled"] is True
        assert sensors["expected"]["mode"] == "local"
        local = next(row for row in sensors["sensors"] if row["sensor_id"] == "local-sensor")
        assert local["status"] == "online"
        assert local["events"] >= 1

        status = client.get("/api/v1/zeek/status", headers=HEADERS).json()
        assert status["counts"]["detections_total"] >= 1
        assert status["ingestion"]["counters"]["broadcasts"] >= 1


def test_local_ingestion_can_be_disabled_on_a_hosted_deployment(tmp_path: Path, monkeypatch):
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "conn.log").write_text(_line(), encoding="utf-8")

    monkeypatch.setenv("NDR_API_KEY", KEY)
    monkeypatch.setenv("IDS_DB_PATH", str(tmp_path / "ids.db"))
    monkeypatch.setenv("NDR_FRONTEND_DIST", str(tmp_path / "no-bundle"))
    monkeypatch.setenv("ZEEK_LOG_DIR", str(logs))
    monkeypatch.setenv("NDR_INGEST_ENABLED", "false")
    monkeypatch.delenv("IDS_ZEEK_ENABLED", raising=False)

    app = create_app()
    with TestClient(app) as client:
        assert app.state.zeek_service is None
        health = client.get("/api/v1/health").json()
        assert health["components"]["zeek_ingestion"]["enabled"] is False
        assert client.get("/api/v1/zeek/status", headers=HEADERS).json()["counts"]["total"] == 0


def test_conn_log_path_override(tmp_path: Path):
    logs = tmp_path / "logs"
    logs.mkdir()
    exact = tmp_path / "current" / "conn.log"
    exact.parent.mkdir()
    exact.write_text(_line(), encoding="utf-8")

    service = ZeekIngestionService(
        db_path=tmp_path / "ids.db",
        log_dir=logs,
        conn_log_path=exact,
        sensor_id="path-test",
        log_types=["conn"],
    )
    assert service.discover_log_files() == [exact]
    assert service.ingest_once()["inserted"] == 1


def test_ingest_dir_reuses_the_local_tailer_and_broadcasts(tmp_path: Path, monkeypatch):
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "conn.log").write_text("", encoding="utf-8")

    monkeypatch.setenv("NDR_API_KEY", KEY)
    monkeypatch.setenv("IDS_DB_PATH", str(tmp_path / "ids.db"))
    monkeypatch.setenv("NDR_FRONTEND_DIST", str(tmp_path / "no-bundle"))
    monkeypatch.setenv("ZEEK_LOG_DIR", str(logs))
    monkeypatch.setenv("NDR_ZEEK_POLL_INTERVAL", "5")
    monkeypatch.delenv("NDR_INGEST_ENABLED", raising=False)

    app = create_app()
    with TestClient(app) as client:
        with client.websocket_connect(f"/ws/alerts?api_key={KEY}") as socket:
            assert _receive_json(socket)["type"] == "hello"
            (logs / "conn.log").write_text(_line(), encoding="utf-8")
            response = client.post(
                "/api/v1/zeek/ingest/dir",
                headers=HEADERS,
                json={"log_dir": str(logs)},
            )
            assert response.status_code == 200, response.text
            assert response.json()["counts"]["inserted"] == 1

            deadline = time.time() + 5
            while True:
                message = _receive_json(socket, timeout=max(0.1, deadline - time.time()))
                if message.get("type") == "event":
                    assert message["event"]["status"] == "scored"
                    break
                if time.time() >= deadline:
                    pytest.fail("one-shot local ingest did not broadcast")
