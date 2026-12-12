from __future__ import annotations

import asyncio
import logging
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

from src.realtime.zeek_parser import ZeekLogParser
from src.serving.zeek_store import ZeekStore

from .checkpoints import CheckpointStore
from .normalizers.base import detect_log_type, normalize_record
from .tailer import FileTailer

log = logging.getLogger(__name__)

DEFAULT_LOG_TYPES = ["conn", "dns", "http", "ssl", "files", "notice"]
LOG_ALIASES = {"tls": "ssl"}


def _normalize_log_types(log_types: Iterable[str] | str | None) -> list[str]:
    if log_types is None:
        return list(DEFAULT_LOG_TYPES)
    if isinstance(log_types, str):
        items = [x.strip().lower() for x in log_types.split(",") if x.strip()]
    else:
        items = [str(x).strip().lower() for x in log_types if str(x).strip()]
    out: list[str] = []
    for it in items:
        it = LOG_ALIASES.get(it, it)
        if it not in out:
            out.append(it)
    return out or list(DEFAULT_LOG_TYPES)


class ZeekIngestionService:
    """Tail Zeek JSON/TSV logs, normalise, score, persist and broadcast.

    The local tailer and the remote push endpoint deliberately share the same
    model and persistence contracts. The tailer differs only in how it obtains
    a record: it reads complete lines from a file, while the API receives a
    JSON object in a request body.
    """

    def __init__(
        self,
        *,
        db_path: Path,
        log_dir: Path,
        sensor_id: str = "local-sensor",
        log_types: Iterable[str] | str | None = None,
        poll_interval: float = 1.0,
        conn_log_path: str | Path | None = None,
        publisher: Callable[[int], None] | None = None,
        registry: Any | None = None,
    ):
        self.db_path = Path(db_path)
        self.log_dir = Path(log_dir)
        self.conn_log_path = Path(conn_log_path) if conn_log_path else None
        self.sensor_id = sensor_id
        self.log_types = _normalize_log_types(log_types)
        self.poll_interval = max(0.05, float(poll_interval))
        self.store = ZeekStore(self.db_path)
        self.checkpoints = CheckpointStore(self.db_path)
        self.tailer = FileTailer(self.checkpoints)
        self.parser = ZeekLogParser()
        self.publisher = publisher
        self.registry = registry
        self._stop = asyncio.Event()
        self._task: asyncio.Task | None = None
        self._ingest_lock = threading.Lock()
        self._counter_lock = threading.Lock()
        self.counters = {
            "polls": 0,
            "lines_processed": 0,
            "headers_skipped": 0,
            "events_inserted": 0,
            "duplicates_skipped": 0,
            "predictions": 0,
            "unclassified": 0,
            "dead_letters": 0,
            "errors": 0,
            "broadcasts": 0,
            "broadcast_errors": 0,
        }
        self.last_poll_at: float | None = None
        self.last_event_at: float | None = None
        self.last_heartbeat_at: float | None = None
        self.heartbeat_interval = 30.0
        self.last_error: str | None = None
        self.last_errors: list[dict[str, Any]] = []

    # ------------------------------------------------------------------ #
    # discovery and parsing
    # ------------------------------------------------------------------ #
    def discover_log_files(self) -> list[Path]:
        """Return the active file plus rotated plain/gzip logs for each type."""

        if self.conn_log_path is not None:
            return [self.conn_log_path] if self.conn_log_path.is_file() else []
        if not self.log_dir.exists():
            return []

        files: set[Path] = set()
        for log_type in self.log_types:
            names = [log_type]
            if log_type == "ssl":
                names.append("tls")
            for name in names:
                for pattern in (f"{name}.log", f"{name}.*.log", f"{name}.*.log.gz", f"{name}.log.gz"):
                    files.update(path for path in self.log_dir.glob(pattern) if path.is_file())

        def sort_key(path: Path) -> tuple[int, float, str]:
            kind = detect_log_type(str(path), {})
            try:
                mtime = path.stat().st_mtime
            except OSError:
                mtime = 0.0
            return (0 if kind == "conn" else 1, mtime, path.name)

        return sorted(files, key=sort_key)

    def _dead_letter(self, *, source_file: str, offset: int, inode: str | None, error: str, raw: str) -> None:
        try:
            self.store.insert_dead_letter(
                sensor_id=self.sensor_id,
                source_file=source_file,
                source_offset=offset,
                source_inode=inode,
                error=error[:2000],
                raw_line=raw,
            )
        except Exception:  # noqa: BLE001 - bookkeeping must not stop the tailer
            log.exception("failed to persist Zeek dead letter for %s", source_file)
        self._record_error("dead_letter", error)

    def _bump(self, **increments: int) -> None:
        with self._counter_lock:
            for key, value in increments.items():
                self.counters[key] = self.counters.get(key, 0) + value

    def _record_error(self, kind: str, error: str) -> None:
        self.last_error = f"{kind}: {error}"
        with self._counter_lock:
            self.counters["errors"] += 1
            self.last_errors.append({"at": time.time(), "kind": kind, "error": error[:500]})
            del self.last_errors[:-20]

    # ------------------------------------------------------------------ #
    # ingestion
    # ------------------------------------------------------------------ #
    def ingest_file_once(self, path: Path) -> dict[str, int]:
        counts = {
            "inserted": 0,
            "duplicate": 0,
            "dead_letter": 0,
            "lines": 0,
            "headers": 0,
            "scored": 0,
            "unclassified": 0,
            "broadcasts": 0,
        }
        for tailed in self.tailer.read_new_lines(path):
            counts["lines"] += 1
            self._bump(lines_processed=1)
            stripped = tailed.line.lstrip()
            if stripped.startswith("#"):
                # TSV headers are state, not records. Feed them to the parser
                # so the following rows know their field names.
                try:
                    self.parser.parse_line(tailed.source_file, tailed.line)
                    counts["headers"] += 1
                    self._bump(headers_skipped=1)
                except Exception as exc:  # noqa: BLE001
                    self._dead_letter(
                        source_file=tailed.source_file,
                        offset=tailed.offset,
                        inode=tailed.inode,
                        error=f"header parse error: {exc}",
                        raw=tailed.line,
                    )
                    counts["dead_letter"] += 1
                continue

            try:
                record = self.parser.parse_line(tailed.source_file, tailed.line)
            except Exception as exc:  # noqa: BLE001 - one line must not stop the file
                record = None
                parse_error = f"line parse error: {exc}"
            else:
                parse_error = "record could not be parsed as Zeek JSON or TSV"
            if record is None:
                self._dead_letter(
                    source_file=tailed.source_file,
                    offset=tailed.offset,
                    inode=tailed.inode,
                    error=parse_error,
                    raw=tailed.line,
                )
                counts["dead_letter"] += 1
                self._bump(dead_letters=1)
                continue

            try:
                envelope = normalize_record(
                    record=record,
                    source_file=tailed.source_file,
                    source_offset=tailed.offset,
                    source_inode=tailed.inode,
                    sensor_id=self.sensor_id,
                )
                event = envelope.model_dump()
                if self.store.event_exists(event["event_id"]):
                    counts["duplicate"] += 1
                    self._bump(duplicates_skipped=1)
                    continue

                prediction = self._score_event(event)

                # Event + detection are one transaction. A dashboard reader must
                # never see an event whose prediction is still missing.
                inserted, det_id = self.store.insert_event_and_detection(event, prediction)
                if not inserted:
                    counts["duplicate"] += 1
                    self._bump(duplicates_skipped=1)
                    continue

                counts["inserted"] += 1
                self.last_event_at = time.time()
                self._bump(events_inserted=1)
                if prediction.get("status") == "scored":
                    counts["scored"] += 1
                    self._bump(predictions=1)
                else:
                    counts["unclassified"] += 1
                    self._bump(unclassified=1)

                if det_id and self.publisher is not None:
                    try:
                        self._bump(broadcasts=1)
                        self.publisher(det_id)
                        counts["broadcasts"] += 1
                    except Exception as exc:  # noqa: BLE001 - broadcast cannot break storage
                        with self._counter_lock:
                            self.counters["broadcast_errors"] += 1
                        self._record_error("broadcast", f"{type(exc).__name__}: {exc}")
            except Exception as exc:  # noqa: BLE001 - isolate one record
                self._dead_letter(
                    source_file=tailed.source_file,
                    offset=tailed.offset,
                    inode=tailed.inode,
                    error=f"normalize/store/predict error: {type(exc).__name__}: {exc}",
                    raw=tailed.line,
                )
                counts["dead_letter"] += 1
                self._bump(dead_letters=1)
                continue

        self.tailer.mark_status(path, "ok")
        return counts

    def ingest_once(self) -> dict[str, int]:
        totals = {
            "inserted": 0,
            "duplicate": 0,
            "dead_letter": 0,
            "lines": 0,
            "files": 0,
            "headers": 0,
            "scored": 0,
            "unclassified": 0,
            "broadcasts": 0,
        }
        started = time.perf_counter()
        with self._ingest_lock:
            for path in self.discover_log_files():
                try:
                    counts = self.ingest_file_once(path)
                except Exception as exc:  # noqa: BLE001 - retry this file on the next poll
                    self._record_error("file", f"{path}: {type(exc).__name__}: {exc}")
                    try:
                        self.tailer.mark_status(path, f"error: {exc}")
                    except Exception:  # noqa: BLE001
                        pass
                    continue
                totals["files"] += 1
                for key in (
                    "inserted",
                    "duplicate",
                    "dead_letter",
                    "lines",
                    "headers",
                    "scored",
                    "unclassified",
                    "broadcasts",
                ):
                    totals[key] += counts.get(key, 0)

            self.last_poll_at = time.time()
            self._bump(polls=1)
            if totals["lines"]:
                self._record_registry(
                    totals, duration_ms=round((time.perf_counter() - started) * 1000, 2)
                )
        return totals

    def _score_event(self, event: dict[str, Any]) -> dict[str, Any]:
        try:
            from src.serving.zeek_predictor import predict_zeek_event

            # The predictor needs the whole envelope: dst_port/proto live at the
            # top level, the volume counters inside "normalized".
            return predict_zeek_event(event)
        except Exception as exc:  # noqa: BLE001
            self._record_error("scoring", f"{type(exc).__name__}: {exc}")
            return {
                "label": "UNCLASSIFIED",
                "status": "unscored",
                "reason": f"scoring error: {type(exc).__name__}: {exc}"[:500],
                "is_attack": False,
                "confidence": None,
                "probabilities": None,
                "schema_version": None,
            }

    def _record_registry(self, totals: dict[str, int], *, duration_ms: float) -> None:
        if self.registry is None:
            return
        try:
            self.registry.touch_ingest(
                sensor_id=self.sensor_id,
                sent=totals["inserted"],
                rejected=totals["dead_letter"],
                remote_ip=None,
            )
            self.registry.record_batch(
                sensor_id=self.sensor_id,
                received=totals["lines"],
                inserted=totals["inserted"],
                duplicate=totals["duplicate"],
                scored=totals["scored"],
                unclassified=totals["unclassified"],
                rejected=totals["dead_letter"],
                dry_run=False,
                duration_ms=duration_ms,
                errors=self.last_errors[-5:],
            )
        except Exception as exc:  # noqa: BLE001 - status bookkeeping is best effort
            log.warning("could not update local sensor registry: %s", exc)

    # ------------------------------------------------------------------ #
    # lifecycle
    # ------------------------------------------------------------------ #
    def _heartbeat(self) -> None:
        self.last_heartbeat_at = time.time()
        if self.registry is None:
            return
        try:
            self.registry.heartbeat(
                sensor_id=self.sensor_id,
                payload={
                    "hostname": None,
                    "agent_version": "local-tailer",
                    "log_paths": [str(path) for path in self.discover_log_files()],
                    "state": f"tailing {self.conn_log_path or self.log_dir}",
                },
                remote_ip=None,
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("could not record local sensor heartbeat: %s", exc)

    async def run_forever(self) -> None:
        log.info(
            "zeek ingestion started: dir=%s conn_log=%s sensor=%s types=%s",
            self.log_dir,
            self.conn_log_path,
            self.sensor_id,
            self.log_types,
        )
        self._heartbeat()
        while not self._stop.is_set():
            try:
                # SQLite/model work is blocking; keep it off the FastAPI event loop.
                await asyncio.to_thread(self.ingest_once)
            except Exception as exc:  # noqa: BLE001
                self._record_error("loop", f"{type(exc).__name__}: {exc}")
                log.exception("zeek ingestion loop error")
            if self.last_heartbeat_at is None or time.time() - self.last_heartbeat_at >= self.heartbeat_interval:
                try:
                    await asyncio.to_thread(self._heartbeat)
                except Exception as exc:  # noqa: BLE001
                    self._record_error("heartbeat", f"{type(exc).__name__}: {exc}")
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.poll_interval)
            except asyncio.TimeoutError:
                pass
        log.info("zeek ingestion stopped")

    def start_background(self) -> None:
        if self._task and not self._task.done():
            return
        self._stop.clear()
        try:
            loop = asyncio.get_running_loop()
            self._task = loop.create_task(self.run_forever(), name="zeek-ingestion")
        except RuntimeError:
            # No running loop; caller should manage execution (CLI/tests).
            pass

    async def stop(self) -> None:
        self._stop.set()
        if self._task:
            await self._task

    @property
    def running(self) -> bool:
        return bool(self._task and not self._task.done())

    def status(self) -> dict[str, Any]:
        """Live state for the API's status endpoint and the dashboard."""

        with self._counter_lock:
            counters = dict(self.counters)
            errors = list(self.last_errors)
        files = self.discover_log_files()
        return {
            "enabled": True,
            "running": self.running,
            "log_dir": str(self.log_dir),
            "conn_log_path": str(self.conn_log_path) if self.conn_log_path else None,
            "log_dir_exists": (self.conn_log_path.parent if self.conn_log_path else self.log_dir).exists(),
            "log_file_count": len(files),
            "log_files": [path.name for path in files],
            "sensor_id": self.sensor_id,
            "log_types": list(self.log_types),
            "poll_interval_s": self.poll_interval,
            "parser": "json+tsv",
            "counters": counters,
            "last_poll_at": self.last_poll_at,
            "last_event_at": self.last_event_at,
            "last_heartbeat_at": self.last_heartbeat_at,
            "seconds_since_event": round(time.time() - self.last_event_at, 1)
            if self.last_event_at
            else None,
            "last_error": self.last_error,
            "recent_errors": errors,
            "publisher": self.publisher is not None,
        }
