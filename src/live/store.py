"""SQLite persistence for the live packet-capture NIDS.

One connection guarded by a re-entrant lock, WAL mode so dashboard reads do not
block the inference worker, and a schema version in ``PRAGMA user_version``.
Live and demonstration traffic share the schema but never share a query: every
read takes a ``source`` filter, and each row records it explicitly.

The store never invents rows. If the sensor is idle the tables stay empty and
the dashboard says so.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator

log = logging.getLogger(__name__)

SCHEMA_VERSION = 3
SOURCES = ("live", "demo", "pcap")

SCHEMA = """
CREATE TABLE IF NOT EXISTS live_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_uid TEXT NOT NULL UNIQUE,
    started_at REAL NOT NULL,
    ended_at REAL,
    mode TEXT NOT NULL,
    interface TEXT,
    bpf_filter TEXT,
    sensor_id TEXT,
    config_json TEXT,
    status TEXT NOT NULL DEFAULT 'running',
    stop_reason TEXT
);

CREATE TABLE IF NOT EXISTS live_flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_uid TEXT NOT NULL UNIQUE,
    session_uid TEXT,
    source TEXT NOT NULL,
    demo INTEGER NOT NULL DEFAULT 0,
    ts REAL NOT NULL,
    start_ts REAL,
    end_ts REAL,
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    protocol TEXT,
    packet_count INTEGER,
    byte_count INTEGER,
    duration_us REAL,
    features_json TEXT,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS live_predictions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_uid TEXT NOT NULL UNIQUE,
    session_uid TEXT,
    ts REAL NOT NULL,
    source TEXT NOT NULL,
    demo INTEGER NOT NULL DEFAULT 0,
    label TEXT,
    is_attack INTEGER NOT NULL DEFAULT 0,
    confidence REAL,
    proba_attack REAL,
    status TEXT NOT NULL DEFAULT 'scored',
    error TEXT,
    latency_ms REAL,
    end_to_end_ms REAL,
    batch_size INTEGER,
    model_name TEXT,
    model_version TEXT,
    actual_label TEXT,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS live_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_uid TEXT NOT NULL UNIQUE,
    flow_uid TEXT NOT NULL,
    session_uid TEXT,
    ts REAL NOT NULL,
    source TEXT NOT NULL,
    demo INTEGER NOT NULL DEFAULT 0,
    severity TEXT NOT NULL,
    label TEXT,
    confidence REAL,
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    protocol TEXT,
    message TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    acknowledged_at REAL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS live_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_uid TEXT,
    ts REAL NOT NULL,
    mode TEXT NOT NULL,
    packets REAL NOT NULL DEFAULT 0,
    bytes REAL NOT NULL DEFAULT 0,
    flows_active INTEGER NOT NULL DEFAULT 0,
    flows_completed INTEGER NOT NULL DEFAULT 0,
    predictions INTEGER NOT NULL DEFAULT 0,
    attacks INTEGER NOT NULL DEFAULT 0,
    dropped_flows INTEGER NOT NULL DEFAULT 0,
    queue_depth INTEGER NOT NULL DEFAULT 0,
    cpu_pct REAL,
    rss_mb REAL,
    extra_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_live_flows_ts ON live_flows(ts DESC);
CREATE INDEX IF NOT EXISTS idx_live_flows_source_ts ON live_flows(source, ts DESC);
CREATE INDEX IF NOT EXISTS idx_live_flows_src_ip ON live_flows(src_ip);
CREATE INDEX IF NOT EXISTS idx_live_predictions_ts ON live_predictions(ts DESC);
CREATE INDEX IF NOT EXISTS idx_live_predictions_source_ts ON live_predictions(source, ts DESC);
CREATE INDEX IF NOT EXISTS idx_live_predictions_label ON live_predictions(label);
CREATE INDEX IF NOT EXISTS idx_live_predictions_attack_ts ON live_predictions(is_attack, ts DESC);
CREATE INDEX IF NOT EXISTS idx_live_alerts_ts ON live_alerts(ts DESC);
CREATE INDEX IF NOT EXISTS idx_live_alerts_source_ts ON live_alerts(source, ts DESC);
CREATE INDEX IF NOT EXISTS idx_live_alerts_ack ON live_alerts(acknowledged, ts DESC);
CREATE INDEX IF NOT EXISTS idx_live_metrics_session_ts ON live_metrics(session_uid, ts DESC);
"""


class LiveStoreError(RuntimeError):
    """The live database could not be opened or written."""


class LiveStore:
    def __init__(self, path: str | Path, *, retention_days: int = 7) -> None:
        self.path = Path(path)
        self.retention_days = max(1, int(retention_days))
        self._lock = threading.RLock()
        self._closed = False
        try:
            if str(self.path) != ":memory:":
                self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(
                str(self.path), check_same_thread=False, timeout=10.0
            )
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=10000")
            self._conn.execute("PRAGMA foreign_keys=ON")
            with self._lock, self._conn:
                self._conn.executescript(SCHEMA)
                version = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
                if version > SCHEMA_VERSION:
                    raise LiveStoreError(
                        f"database schema version {version} is newer than this code ({SCHEMA_VERSION})"
                    )
                if version < SCHEMA_VERSION:
                    columns = {
                        str(row[1])
                        for row in self._conn.execute("PRAGMA table_info(live_predictions)").fetchall()
                    }
                    for name, ddl in (("end_to_end_ms", "REAL"), ("batch_size", "INTEGER")):
                        if name not in columns:
                            self._conn.execute(f"ALTER TABLE live_predictions ADD COLUMN {name} {ddl}")
                    self._conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
                self._conn.execute(
                    "INSERT OR REPLACE INTO live_sessions (session_uid, started_at, mode, status, config_json) "
                    "VALUES ('__schema__', ?, 'schema', 'done', '{}')",
                    (time.time(),),
                )
            self.cleanup()
        except (sqlite3.Error, OSError) as exc:
            raise LiveStoreError(f"could not open live database {self.path}: {exc}") from exc

    # ------------------------------------------------------------------ #
    # plumbing
    # ------------------------------------------------------------------ #
    @contextmanager
    def _cursor(self) -> Iterator[sqlite3.Cursor]:
        if self._closed:
            raise LiveStoreError("live database is closed")
        with self._lock:
            cursor = self._conn.cursor()
            try:
                yield cursor
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
            finally:
                cursor.close()

    def _read(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        if self._closed:
            raise LiveStoreError("live database is closed")
        with self._lock:
            return list(self._conn.execute(sql, tuple(params)).fetchall())

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._conn.close()

    def health(self) -> dict[str, Any]:
        try:
            with self._lock:
                version = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
                self._conn.execute("SELECT 1").fetchone()
            return {
                "ok": True,
                "path": str(self.path),
                "schema_version": version,
                "retention_days": self.retention_days,
                "error": None,
            }
        except Exception as exc:  # noqa: BLE001 - health must never raise
            return {"ok": False, "path": str(self.path), "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------------ #
    # sessions
    # ------------------------------------------------------------------ #
    def start_session(
        self,
        session_uid: str,
        *,
        mode: str,
        interface: str | None = None,
        bpf_filter: str | None = None,
        sensor_id: str | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        with self._cursor() as cur:
            cur.execute(
                "INSERT OR REPLACE INTO live_sessions "
                "(session_uid, started_at, mode, interface, bpf_filter, sensor_id, config_json, status) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 'running')",
                (
                    session_uid,
                    time.time(),
                    mode,
                    interface,
                    bpf_filter,
                    sensor_id,
                    json.dumps(config or {}, sort_keys=True),
                ),
            )

    def end_session(self, session_uid: str, *, status: str = "stopped", reason: str | None = None) -> None:
        with self._cursor() as cur:
            cur.execute(
                "UPDATE live_sessions SET ended_at=?, status=?, stop_reason=? WHERE session_uid=?",
                (time.time(), status, reason, session_uid),
            )

    def sessions(self, limit: int = 20) -> list[dict[str, Any]]:
        rows = self._read(
            "SELECT * FROM live_sessions WHERE session_uid != '__schema__' ORDER BY started_at DESC LIMIT ?",
            (max(1, min(limit, 200)),),
        )
        return [dict(row) for row in rows]

    # ------------------------------------------------------------------ #
    # events
    # ------------------------------------------------------------------ #
    def insert_detection(
        self,
        flow: dict[str, Any],
        prediction: dict[str, Any],
        alert: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Insert a flow, its prediction and (optionally) its alert atomically.

        Duplicate ``flow_uid`` values are ignored, which is the second line of
        defence against double processing (the flow table removes a flow before
        enqueueing it).
        """

        now = time.time()
        source = flow.get("source", "live")
        demo = 1 if flow.get("demo") else 0
        result: dict[str, Any] = {"inserted": False, "duplicate": False, "alert_id": None}
        with self._cursor() as cur:
            cur.execute(
                "INSERT OR IGNORE INTO live_flows "
                "(flow_uid, session_uid, source, demo, ts, start_ts, end_ts, src_ip, dst_ip, "
                " src_port, dst_port, protocol, packet_count, byte_count, duration_us, "
                " features_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    flow["flow_id"],
                    flow.get("session_uid"),
                    source,
                    demo,
                    float(flow.get("ts") or flow.get("end_ts") or now),
                    float(flow.get("start_ts") or 0.0),
                    float(flow.get("end_ts") or 0.0),
                    flow.get("src_ip"),
                    flow.get("dst_ip"),
                    int(flow.get("src_port") or 0),
                    int(flow.get("dst_port") or 0),
                    flow.get("protocol"),
                    int(flow.get("packet_count") or 0),
                    int(flow.get("byte_count") or 0),
                    float(flow.get("duration_us") or 0.0),
                    json.dumps(flow.get("features") or {}, sort_keys=True),
                    now,
                ),
            )
            result["inserted"] = cur.rowcount > 0
            if not result["inserted"]:
                result["duplicate"] = True
                return result
            cur.execute(
                "INSERT OR IGNORE INTO live_predictions "
                "(flow_uid, session_uid, ts, source, demo, label, is_attack, confidence, proba_attack, "
                " status, error, latency_ms, end_to_end_ms, batch_size, model_name, model_version, "
                " actual_label, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    flow["flow_id"],
                    flow.get("session_uid"),
                    float(prediction.get("ts") or now),
                    source,
                    demo,
                    prediction.get("label"),
                    1 if prediction.get("is_attack") else 0,
                    prediction.get("confidence"),
                    prediction.get("proba_attack"),
                    prediction.get("status", "scored"),
                    prediction.get("error"),
                    prediction.get("latency_ms"),
                    prediction.get("end_to_end_ms"),
                    prediction.get("batch_size"),
                    prediction.get("model_name"),
                    prediction.get("model_version"),
                    prediction.get("actual_label"),
                    now,
                ),
            )
            if alert:
                cur.execute(
                    "INSERT OR IGNORE INTO live_alerts "
                    "(alert_uid, flow_uid, session_uid, ts, source, demo, severity, label, confidence, "
                    " src_ip, dst_ip, src_port, dst_port, protocol, message, acknowledged, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
                    (
                        alert["alert_uid"],
                        flow["flow_id"],
                        flow.get("session_uid"),
                        float(alert.get("ts") or now),
                        source,
                        demo,
                        alert["severity"],
                        alert.get("label"),
                        alert.get("confidence"),
                        flow.get("src_ip"),
                        flow.get("dst_ip"),
                        int(flow.get("src_port") or 0),
                        int(flow.get("dst_port") or 0),
                        flow.get("protocol"),
                        alert["message"],
                        now,
                    ),
                )
                row = cur.execute("SELECT id FROM live_alerts WHERE alert_uid=?", (alert["alert_uid"],)).fetchone()
                result["alert_id"] = int(row[0]) if row else None
        return result

    def _event_where(
        self,
        *,
        source: str | None,
        only_attacks: bool,
        label: str | None,
        start: float | None,
        end: float | None,
        search: str | None,
    ) -> tuple[str, list[Any]]:
        clauses: list[str] = ["1=1"]
        params: list[Any] = []
        if source:
            clauses.append("f.source = ?")
            params.append(source)
        if only_attacks:
            clauses.append("p.is_attack = 1 AND p.status = 'scored'")
        if label:
            clauses.append("p.label = ?")
            params.append(label)
        if start is not None:
            clauses.append("p.ts >= ?")
            params.append(float(start))
        if end is not None:
            clauses.append("p.ts <= ?")
            params.append(float(end))
        if search:
            clauses.append("(f.src_ip LIKE ? OR f.dst_ip LIKE ? OR p.label LIKE ?)")
            pattern = f"%{search}%"
            params.extend([pattern, pattern, pattern])
        return " AND ".join(clauses), params

    def list_events(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        source: str | None = None,
        only_attacks: bool = False,
        label: str | None = None,
        start: float | None = None,
        end: float | None = None,
        search: str | None = None,
        include_features: bool = False,
    ) -> list[dict[str, Any]]:
        where, params = self._event_where(
            source=source,
            only_attacks=only_attacks,
            label=label,
            start=start,
            end=end,
            search=search,
        )
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        features = ", f.features_json" if include_features else ""
        rows = self._read(
            "SELECT f.id, f.flow_uid, f.ts, f.source, f.demo, f.src_ip, f.src_port, f.dst_ip, f.dst_port, "
            " f.protocol, f.packet_count, f.byte_count, f.duration_us, "
            " p.label, p.is_attack, p.confidence, p.proba_attack, p.status, p.error, p.latency_ms, "
            " p.end_to_end_ms, p.batch_size, p.model_name, p.model_version, p.actual_label, "
            " a.id AS alert_id, a.severity, a.acknowledged"
            f"{features} "
            "FROM live_flows f JOIN live_predictions p ON p.flow_uid = f.flow_uid "
            "LEFT JOIN live_alerts a ON a.flow_uid = f.flow_uid "
            f"WHERE {where} ORDER BY p.ts DESC LIMIT ? OFFSET ?",
            (*params, limit, offset),
        )
        output = []
        for row in rows:
            item = dict(row)
            if include_features and item.get("features_json"):
                try:
                    item["features"] = json.loads(item.pop("features_json"))
                except json.JSONDecodeError:
                    item["features"] = None
            else:
                item.pop("features_json", None)
            output.append(item)
        return output

    def count_events(
        self,
        *,
        source: str | None = None,
        only_attacks: bool = False,
        label: str | None = None,
        start: float | None = None,
        end: float | None = None,
        search: str | None = None,
    ) -> int:
        where, params = self._event_where(
            source=source,
            only_attacks=only_attacks,
            label=label,
            start=start,
            end=end,
            search=search,
        )
        rows = self._read(
            "SELECT COUNT(*) FROM live_flows f JOIN live_predictions p ON p.flow_uid = f.flow_uid "
            f"WHERE {where}",
            params,
        )
        return int(rows[0][0]) if rows else 0

    def get_event(self, flow_uid: str) -> dict[str, Any] | None:
        rows = self._read(
            "SELECT f.*, p.label, p.is_attack, p.confidence, p.proba_attack, p.status, p.error, "
            " p.latency_ms, p.end_to_end_ms, p.batch_size, p.model_name, p.model_version, p.actual_label, "
            " a.id AS alert_id, a.severity, a.acknowledged, a.message AS alert_message "
            "FROM live_flows f JOIN live_predictions p ON p.flow_uid = f.flow_uid "
            "LEFT JOIN live_alerts a ON a.flow_uid = f.flow_uid WHERE f.flow_uid = ?",
            (flow_uid,),
        )
        if not rows:
            return None
        item = dict(rows[0])
        try:
            item["features"] = json.loads(item.pop("features_json") or "{}")
        except json.JSONDecodeError:
            item["features"] = {}
        return item

    def clear_events(self, *, source: str | None = None, before: float | None = None) -> int:
        clauses = []
        params: list[Any] = []
        if source:
            clauses.append("source = ?")
            params.append(source)
        if before is not None:
            clauses.append("ts < ?")
            params.append(float(before))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._cursor() as cur:
            cur.execute(f"DELETE FROM live_alerts {where}", params)
            cur.execute(f"DELETE FROM live_predictions {where}", params)
            cur.execute(f"DELETE FROM live_flows {where}", params)
            return int(cur.rowcount)

    # ------------------------------------------------------------------ #
    # alerts
    # ------------------------------------------------------------------ #
    def list_alerts(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        source: str | None = None,
        acknowledged: bool | None = None,
        severity: str | None = None,
        start: float | None = None,
        end: float | None = None,
    ) -> list[dict[str, Any]]:
        clauses = ["1=1"]
        params: list[Any] = []
        if source:
            clauses.append("source = ?")
            params.append(source)
        if acknowledged is not None:
            clauses.append("acknowledged = ?")
            params.append(1 if acknowledged else 0)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if start is not None:
            clauses.append("ts >= ?")
            params.append(float(start))
        if end is not None:
            clauses.append("ts <= ?")
            params.append(float(end))
        rows = self._read(
            "SELECT * FROM live_alerts WHERE " + " AND ".join(clauses) + " ORDER BY ts DESC LIMIT ? OFFSET ?",
            (*params, max(1, min(int(limit), 1000)), max(0, int(offset))),
        )
        return [dict(row) for row in rows]

    def count_alerts(
        self,
        *,
        source: str | None = None,
        acknowledged: bool | None = None,
        severity: str | None = None,
        start: float | None = None,
        end: float | None = None,
    ) -> int:
        clauses = ["1=1"]
        params: list[Any] = []
        if source:
            clauses.append("source = ?")
            params.append(source)
        if acknowledged is not None:
            clauses.append("acknowledged = ?")
            params.append(1 if acknowledged else 0)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if start is not None:
            clauses.append("ts >= ?")
            params.append(float(start))
        if end is not None:
            clauses.append("ts <= ?")
            params.append(float(end))
        rows = self._read("SELECT COUNT(*) FROM live_alerts WHERE " + " AND ".join(clauses), params)
        return int(rows[0][0]) if rows else 0

    def acknowledge_alert(self, alert_id: int, *, acknowledged: bool = True) -> bool:
        with self._cursor() as cur:
            cur.execute(
                "UPDATE live_alerts SET acknowledged=?, acknowledged_at=? WHERE id=?",
                (1 if acknowledged else 0, time.time() if acknowledged else None, int(alert_id)),
            )
            return cur.rowcount > 0

    # ------------------------------------------------------------------ #
    # metrics and aggregates
    # ------------------------------------------------------------------ #
    def record_metrics(self, session_uid: str, mode: str, snapshot: dict[str, Any]) -> None:
        with self._cursor() as cur:
            cur.execute(
                "INSERT INTO live_metrics "
                "(session_uid, ts, mode, packets, bytes, flows_active, flows_completed, predictions, "
                " attacks, dropped_flows, queue_depth, cpu_pct, rss_mb, extra_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    session_uid,
                    time.time(),
                    mode,
                    float(snapshot.get("packets") or 0),
                    float(snapshot.get("bytes") or 0),
                    int(snapshot.get("flows_active") or 0),
                    int(snapshot.get("flows_completed") or 0),
                    int(snapshot.get("predictions") or 0),
                    int(snapshot.get("attacks") or 0),
                    int(snapshot.get("dropped_flows") or 0),
                    int(snapshot.get("queue_depth") or 0),
                    snapshot.get("cpu_pct"),
                    snapshot.get("rss_mb"),
                    json.dumps(snapshot.get("extra") or {}, sort_keys=True),
                ),
            )

    def metrics_series(
        self,
        *,
        source: str | None = None,
        window_s: int = 900,
        bucket_s: int = 10,
    ) -> list[dict[str, Any]]:
        bucket_s = max(1, int(bucket_s))
        start = time.time() - max(60, int(window_s))
        rows = self._read(
            "SELECT CAST(p.ts / ? AS INTEGER) * ? AS bucket, "
            " COUNT(*) AS flows, "
            " SUM(CASE WHEN p.is_attack=1 AND p.status='scored' THEN 1 ELSE 0 END) AS attacks, "
            " SUM(CASE WHEN p.is_attack=0 AND p.status='scored' THEN 1 ELSE 0 END) AS benign, "
            " AVG(p.latency_ms) AS latency_ms "
            "FROM live_predictions p WHERE p.ts >= ? "
            + ("AND p.source = ? " if source else "")
            + "GROUP BY bucket ORDER BY bucket ASC",
            (bucket_s, bucket_s, start, *([source] if source else [])),
        )
        return [dict(row) for row in rows]

    def system_series(
        self,
        *,
        source: str | None = None,
        window_s: int = 900,
        bucket_s: int = 5,
    ) -> list[dict[str, Any]]:
        """Packet/byte rates derived from consecutive persisted counter snapshots.

        The metrics table stores cumulative counters. Rates are the difference
        between adjacent samples divided by the elapsed time, which is why the
        first sample has no rate (``None``) instead of a fabricated zero.
        """

        start = time.time() - max(60, int(window_s))
        mode = source if source in {"live", "demo", "pcap"} else None
        rows = self._read(
            "SELECT ts, mode, packets, bytes, flows_active, flows_completed, predictions, attacks, "
            " queue_depth, cpu_pct, rss_mb FROM live_metrics WHERE ts >= ? "
            + ("AND mode = ? " if mode else "")
            + "ORDER BY ts ASC",
            (start, *([mode] if mode else [])),
        )
        output: list[dict[str, Any]] = []
        previous: sqlite3.Row | None = None
        for row in rows:
            item: dict[str, Any] = {
                "ts": row["ts"],
                "packets_per_second": None,
                "bytes_per_second": None,
                "flows_per_second": None,
                "flows_active": row["flows_active"],
                "queue_depth": row["queue_depth"],
                "cpu_pct": row["cpu_pct"],
                "rss_mb": row["rss_mb"],
            }
            if previous is not None:
                elapsed = float(row["ts"]) - float(previous["ts"])
                if elapsed > 0:
                    item["packets_per_second"] = max(0.0, (row["packets"] - previous["packets"]) / elapsed)
                    item["bytes_per_second"] = max(0.0, (row["bytes"] - previous["bytes"]) / elapsed)
                    item["flows_per_second"] = max(
                        0.0, (row["predictions"] - previous["predictions"]) / elapsed
                    )
            output.append(item)
            previous = row
        return output

    def summary(self, *, source: str | None = None, window_s: int | None = None) -> dict[str, Any]:
        where = "WHERE 1=1"
        params: list[Any] = []
        if source:
            where += " AND f.source = ?"
            params.append(source)
        if window_s:
            where += " AND p.ts >= ?"
            params.append(time.time() - int(window_s))
        totals = self._read(
            "SELECT COUNT(*) AS total, "
            " SUM(CASE WHEN p.is_attack=1 AND p.status='scored' THEN 1 ELSE 0 END) AS attacks, "
            " SUM(CASE WHEN p.is_attack=0 AND p.status='scored' THEN 1 ELSE 0 END) AS benign, "
            " SUM(CASE WHEN p.status != 'scored' THEN 1 ELSE 0 END) AS errors, "
            " SUM(CASE WHEN f.protocol='tcp' THEN 1 ELSE 0 END) AS tcp, "
            " SUM(CASE WHEN f.protocol='udp' THEN 1 ELSE 0 END) AS udp, "
            " AVG(p.latency_ms) AS latency_ms "
            "FROM live_flows f JOIN live_predictions p ON p.flow_uid=f.flow_uid " + where,
            params,
        )[0]
        protocols = self._read(
            "SELECT f.protocol AS name, COUNT(*) AS count FROM live_flows f "
            "JOIN live_predictions p ON p.flow_uid=f.flow_uid " + where + " GROUP BY f.protocol ORDER BY count DESC",
            params,
        )
        labels = self._read(
            "SELECT COALESCE(p.label, 'UNCLASSIFIED') AS name, COUNT(*) AS count FROM live_flows f "
            "JOIN live_predictions p ON p.flow_uid=f.flow_uid " + where + " GROUP BY name ORDER BY count DESC",
            params,
        )
        alert_where = "WHERE 1=1"
        alert_params: list[Any] = []
        if source:
            alert_where += " AND source = ?"
            alert_params.append(source)
        if window_s:
            alert_where += " AND ts >= ?"
            alert_params.append(time.time() - int(window_s))
        severities = self._read(
            "SELECT severity AS name, COUNT(*) AS count FROM live_alerts "
            + alert_where
            + " GROUP BY severity ORDER BY count DESC",
            alert_params,
        )
        top_src = self._read(
            "SELECT COALESCE(f.src_ip, 'unavailable') AS name, COUNT(*) AS count FROM live_flows f "
            "JOIN live_predictions p ON p.flow_uid=f.flow_uid " + where
            + " AND p.is_attack=1 AND p.status='scored' GROUP BY f.src_ip ORDER BY count DESC LIMIT 10",
            params,
        )
        top_dst = self._read(
            "SELECT COALESCE(f.dst_ip, 'unavailable') AS name, COUNT(*) AS count FROM live_flows f "
            "JOIN live_predictions p ON p.flow_uid=f.flow_uid " + where
            + " GROUP BY f.dst_ip ORDER BY count DESC LIMIT 10",
            params,
        )
        return {
            "total": int(totals["total"] or 0),
            "attacks": int(totals["attacks"] or 0),
            "benign": int(totals["benign"] or 0),
            "errors": int(totals["errors"] or 0),
            "tcp": int(totals["tcp"] or 0),
            "udp": int(totals["udp"] or 0),
            "avg_latency_ms": float(totals["latency_ms"]) if totals["latency_ms"] is not None else None,
            "protocols": [dict(row) for row in protocols],
            "labels": [dict(row) for row in labels],
            "severities": [dict(row) for row in severities],
            "top_src_attackers": [dict(row) for row in top_src],
            "top_destinations": [dict(row) for row in top_dst],
        }

    def latest_alert(self, *, source: str | None = None) -> dict[str, Any] | None:
        rows = self._read(
            "SELECT * FROM live_alerts "
            + ("WHERE source = ? " if source else "")
            + "ORDER BY ts DESC LIMIT 1",
            ([source] if source else []),
        )
        return dict(rows[0]) if rows else None

    def cleanup(self, *, retention_days: int | None = None) -> int:
        days = max(1, int(retention_days if retention_days is not None else self.retention_days))
        cutoff = time.time() - days * 86400
        with self._cursor() as cur:
            cur.execute("DELETE FROM live_alerts WHERE ts < ?", (cutoff,))
            deleted = cur.rowcount
            cur.execute("DELETE FROM live_predictions WHERE ts < ?", (cutoff,))
            cur.execute("DELETE FROM live_flows WHERE ts < ?", (cutoff,))
            cur.execute("DELETE FROM live_metrics WHERE ts < ?", (cutoff,))
            cur.execute(
                "DELETE FROM live_sessions WHERE ended_at IS NOT NULL AND ended_at < ? AND session_uid != '__schema__'",
                (cutoff,),
            )
        return int(deleted)
