"""Sensor registry: who is connected, when did we last hear from them, what did they send.

The ingestion tables only know about events, so a sensor that is connected but has
no traffic to report used to be invisible — the dashboard showed ``0/0 sensors``
and there was no way to tell "nothing is deployed" from "the agent is running and
the network is quiet". This registry is written by an explicit heartbeat and by
every ingest batch, so liveness is a timestamp comparison, never a hardcoded flag.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SENSOR_SCHEMA = """
CREATE TABLE IF NOT EXISTS zeek_sensors (
    sensor_id TEXT PRIMARY KEY,
    hostname TEXT,
    agent_version TEXT,
    log_paths_json TEXT,
    agent_state TEXT,
    first_seen_at TEXT NOT NULL,
    last_heartbeat_at TEXT,
    last_seen_ip TEXT,
    heartbeats INTEGER NOT NULL DEFAULT 0,
    events_sent INTEGER NOT NULL DEFAULT 0,
    rejected_sent INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    last_error_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS zeek_ingest_batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sensor_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    received INTEGER NOT NULL,
    inserted INTEGER NOT NULL,
    duplicate INTEGER NOT NULL,
    scored INTEGER NOT NULL,
    unclassified INTEGER NOT NULL,
    rejected INTEGER NOT NULL,
    dry_run INTEGER NOT NULL DEFAULT 0,
    duration_ms REAL NOT NULL DEFAULT 0,
    error_sample TEXT
);
CREATE INDEX IF NOT EXISTS idx_zeek_batches_created ON zeek_ingest_batches(created_at);
"""

MAX_LIST_FIELD = 500
MAX_ERROR_CHARS = 800


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clip(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text[:limit]


class SensorRegistry:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with closing(self._conn()) as conn:
            conn.executescript(SENSOR_SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    # ------------------------------------------------------------------ writes

    def heartbeat(self, *, sensor_id: str, payload: dict[str, Any], remote_ip: str | None) -> dict[str, Any]:
        """Record a heartbeat and return the stored row.

        A heartbeat is proof the agent process is alive *and* can reach this
        deployment. It is not proof that Zeek is capturing: that is what events
        are for, and the dashboard reports the two separately.
        """

        now = _now()
        log_paths = payload.get("log_paths")
        if isinstance(log_paths, (list, tuple)):
            log_paths_json = json.dumps([str(p) for p in log_paths][:50])
        elif isinstance(log_paths, str):
            log_paths_json = json.dumps([log_paths][:1])
        else:
            log_paths_json = None

        with self._lock, closing(self._conn()) as conn:
            conn.execute(
                """
                INSERT INTO zeek_sensors (
                    sensor_id, hostname, agent_version, log_paths_json, agent_state,
                    first_seen_at, last_heartbeat_at, last_seen_ip, heartbeats, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                ON CONFLICT(sensor_id) DO UPDATE SET
                    hostname = COALESCE(excluded.hostname, hostname),
                    agent_version = COALESCE(excluded.agent_version, agent_version),
                    log_paths_json = COALESCE(excluded.log_paths_json, log_paths_json),
                    agent_state = COALESCE(excluded.agent_state, agent_state),
                    last_heartbeat_at = excluded.last_heartbeat_at,
                    last_seen_ip = COALESCE(excluded.last_seen_ip, last_seen_ip),
                    heartbeats = heartbeats + 1,
                    updated_at = excluded.updated_at
                """,
                (
                    sensor_id,
                    _clip(payload.get("hostname"), 200),
                    _clip(payload.get("agent_version"), 100),
                    log_paths_json,
                    _clip(payload.get("state"), MAX_LIST_FIELD),
                    now,
                    now,
                    _clip(remote_ip, 64),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM zeek_sensors WHERE sensor_id=?", (sensor_id,)).fetchone()
        return dict(row) if row else {}

    def touch_ingest(self, *, sensor_id: str, sent: int, rejected: int, remote_ip: str | None) -> None:
        """Every accepted batch also counts as a sign of life, even without a heartbeat."""

        now = _now()
        with self._lock, closing(self._conn()) as conn:
            conn.execute(
                """
                INSERT INTO zeek_sensors (
                    sensor_id, first_seen_at, last_seen_ip, events_sent, rejected_sent, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(sensor_id) DO UPDATE SET
                    last_seen_ip = COALESCE(excluded.last_seen_ip, last_seen_ip),
                    events_sent = events_sent + excluded.events_sent,
                    rejected_sent = rejected_sent + excluded.rejected_sent,
                    updated_at = excluded.updated_at
                """,
                (sensor_id, now, _clip(remote_ip, 64), max(0, sent), max(0, rejected), now),
            )

    def record_error(self, *, sensor_id: str, error: str) -> None:
        now = _now()
        with self._lock, closing(self._conn()) as conn:
            conn.execute(
                """
                INSERT INTO zeek_sensors (sensor_id, first_seen_at, last_error, last_error_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(sensor_id) DO UPDATE SET
                    last_error = excluded.last_error,
                    last_error_at = excluded.last_error_at,
                    updated_at = excluded.updated_at
                """,
                (sensor_id, now, _clip(error, MAX_ERROR_CHARS), now, now),
            )

    def record_batch(
        self,
        *,
        sensor_id: str,
        received: int,
        inserted: int,
        duplicate: int,
        scored: int,
        unclassified: int,
        rejected: int,
        dry_run: bool,
        duration_ms: float,
        errors: list[dict[str, Any]],
    ) -> None:
        sample = json.dumps(errors[:5], default=str) if errors else None
        with self._lock, closing(self._conn()) as conn:
            conn.execute(
                """
                INSERT INTO zeek_ingest_batches (
                    sensor_id, created_at, received, inserted, duplicate, scored,
                    unclassified, rejected, dry_run, duration_ms, error_sample
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sensor_id, _now(), received, inserted, duplicate, scored,
                    unclassified, rejected, int(bool(dry_run)), float(duration_ms),
                    _clip(sample, 2000),
                ),
            )

    # ------------------------------------------------------------------- reads

    def get(self, sensor_id: str) -> dict[str, Any] | None:
        with closing(self._conn()) as conn:
            row = conn.execute("SELECT * FROM zeek_sensors WHERE sensor_id=?", (sensor_id,)).fetchone()
        return _decode(row) if row else None

    def list(self) -> list[dict[str, Any]]:
        with closing(self._conn()) as conn:
            rows = conn.execute("SELECT * FROM zeek_sensors ORDER BY updated_at DESC").fetchall()
        return [_decode(row) for row in rows]

    def recent_batches(self, limit: int = 20, sensor_id: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM zeek_ingest_batches"
        params: list[Any] = []
        if sensor_id:
            query += " WHERE sensor_id=?"
            params.append(sensor_id)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(200, limit)))
        with closing(self._conn()) as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            if item.get("error_sample"):
                try:
                    item["error_sample"] = json.loads(item["error_sample"])
                except (TypeError, ValueError):
                    pass
            item["dry_run"] = bool(item.get("dry_run"))
            out.append(item)
        return out

    def totals(self) -> dict[str, int]:
        with closing(self._conn()) as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS sensors,
                       COALESCE(SUM(heartbeats), 0) AS heartbeats,
                       COALESCE(SUM(events_sent), 0) AS events_sent,
                       COALESCE(SUM(rejected_sent), 0) AS rejected
                  FROM zeek_sensors
                """
            ).fetchone()
        return {k: int(row[k]) for k in ("sensors", "heartbeats", "events_sent", "rejected")}


def _decode(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    raw = item.pop("log_paths_json", None)
    try:
        item["log_paths"] = json.loads(raw) if raw else []
    except (TypeError, ValueError):
        item["log_paths"] = []
    return item
