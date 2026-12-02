"""Capture -> flow -> features -> model -> event/alert orchestration.

Threading model
---------------
* the capture thread only parses packets and updates the flow table;
* a bounded queue hands completed flows to the inference worker, so model
  latency never blocks packet capture;
* a sweeper finalises idle/expired flows and feeds the same queue;
* one metrics thread writes periodic snapshots to SQLite.

Every exception is contained to the flow or packet that caused it. The engine
never fabricates a prediction: if the model is unavailable or raises, the event
is stored with ``status="error"`` and the error text.
"""

from __future__ import annotations

import atexit
import logging
import queue
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any, Deque

from src.live.alerts import build_alert
from src.live.capture import CaptureSource, PcapFileCapture, ScapyLiveCapture
from src.live.config import LiveConfig
from src.live.demo import DemoReplay
from src.live.features import FeatureContractError, extract_features
from src.live.flows import FlowRecord, FlowTable
from src.live.packets import (
    CaptureUnavailable,
    PacketParseError,
    interfaces_for_ui,
    parse_packet,
    platform_capture_notes,
)
from src.live.store import LiveStore, LiveStoreError

log = logging.getLogger(__name__)

RATE_WINDOW_S = 10.0


def _iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(ts)))


class LiveEngine:
    def __init__(
        self,
        config: LiveConfig | None = None,
        *,
        predictor: Any | None = None,
        store: LiveStore | None = None,
        session_uid: str | None = None,
    ) -> None:
        self.config = config or LiveConfig()
        self._predictor = predictor
        self._predictor_error: str | None = None
        self._predictor_loaded = predictor is not None
        self.store = store or LiveStore(self.config.db_path, retention_days=self.config.retention_days)
        self.session_uid = session_uid or f"live-{uuid.uuid4().hex[:12]}"

        self._lock = threading.RLock()
        self._queue: "queue.Queue[FlowRecord]" = queue.Queue(maxsize=max(1, self.config.queue_size))
        self._subscribers: set["queue.Queue[dict[str, Any]]"] = set()
        self._sub_lock = threading.Lock()
        self._recent_lock = threading.Lock()

        self._mode = "stopped"
        self._stop_event = threading.Event()
        self._worker_stop = threading.Event()
        self._workers: list[threading.Thread] = []
        self._sweeper: threading.Thread | None = None
        self._metrics_thread: threading.Thread | None = None
        self._capture: CaptureSource | None = None
        self._demo: DemoReplay | None = None
        self._flow_table: FlowTable | None = None
        # A pcap replay uses packet timestamps, not wall-clock time, so its
        # historical flows are not expired the instant they are created.
        self._packet_clock = False

        self._started_at: float | None = None
        self._interface: str | None = None
        self._bpf_filter: str | None = None
        self._capture_error: str | None = None
        self._last_error: str | None = None
        self._errors: Deque[dict[str, Any]] = deque(maxlen=25)
        self._recent: Deque[dict[str, Any]] = deque(maxlen=500)
        self._rate_points: Deque[tuple[float, int, int]] = deque(maxlen=20_000)
        self._flow_times: Deque[float] = deque(maxlen=20_000)
        self._latencies: Deque[float] = deque(maxlen=2000)
        self._last_prediction_at: float | None = None
        self._last_cleanup_at = time.time()

        self._counters: dict[str, int] = {
            "packets_captured": 0,
            "packets_parsed": 0,
            "bytes_captured": 0,
            "parse_errors": 0,
            "non_ip_packets": 0,
            "flows_created": 0,
            "flows_completed": 0,
            "flows_scored": 0,
            "predictions": 0,
            "benign": 0,
            "attacks": 0,
            "prediction_errors": 0,
            "dropped_flows": 0,
            "duplicate_events": 0,
            "store_errors": 0,
            "subscriber_drops": 0,
        }
        self._process: Any = None
        try:  # psutil is optional; the live page still works without it
            import psutil  # type: ignore

            self._process = psutil.Process()
            self._process.cpu_percent(interval=None)
        except Exception:  # noqa: BLE001
            self._process = None

        atexit.register(self.close)

    # ------------------------------------------------------------------ #
    # lifecycle
    # ------------------------------------------------------------------ #
    @property
    def running(self) -> bool:
        return self._mode in {"live", "demo", "pcap", "starting"}

    @property
    def mode(self) -> str:
        return self._mode

    def _ensure_predictor(self) -> Any | None:
        if self._predictor is not None:
            return self._predictor
        if self._predictor_loaded:
            return None
        self._predictor_loaded = True
        try:
            from src.serving.predictor import load_predictor

            predictor, error = load_predictor()
            self._predictor = predictor
            self._predictor_error = error
        except Exception as exc:  # noqa: BLE001 - reported, never fatal
            self._predictor = None
            self._predictor_error = f"{type(exc).__name__}: {exc}"
        if self._predictor is None:
            self._record_error("predictor", self._predictor_error or "model unavailable")
        return self._predictor

    def _start_runtime(self) -> None:
        self._stop_event.clear()
        self._worker_stop.clear()
        self._capture_error = None
        self._last_error = None
        self._queue = queue.Queue(maxsize=max(1, self.config.queue_size))
        self._workers = [
            threading.Thread(target=self._worker_loop, name="live-inference", daemon=True)
            for _ in range(1)
        ]
        for worker in self._workers:
            worker.start()
        self._sweeper = threading.Thread(target=self._sweep_loop, name="live-sweeper", daemon=True)
        self._sweeper.start()
        self._metrics_thread = threading.Thread(target=self._metrics_loop, name="live-metrics", daemon=True)
        self._metrics_thread.start()

    def start_capture(self, interface: str | None = None, bpf_filter: str | None = None) -> dict[str, Any]:
        with self._lock:
            if self.running:
                raise RuntimeError("a capture or demo session is already running; stop it first")
            interface = interface or self.config.interface
            bpf_filter = bpf_filter if bpf_filter is not None else self.config.bpf_filter
            if not interface:
                raise CaptureUnavailable(
                    "no capture interface was selected; list interfaces and choose one"
                )
            self._ensure_predictor()
            self.session_uid = f"live-{uuid.uuid4().hex[:12]}"
            self._mode = "starting"
            self._interface = interface
            self._bpf_filter = bpf_filter
            self._flow_table = FlowTable(self.config)
            self._packet_clock = False
            self._reset_counters()
            self._started_at = time.time()
            try:
                self.store.start_session(
                    self.session_uid,
                    mode="live",
                    interface=interface,
                    bpf_filter=bpf_filter,
                    sensor_id=self.config.sensor_id,
                    config=self.config.as_dict(),
                )
            except LiveStoreError as exc:
                self._mode = "error"
                self._capture_error = str(exc)
                raise
            self._start_runtime()
            capture = ScapyLiveCapture(
                interface,
                bpf_filter=bpf_filter,
                promiscuous=self.config.promiscuous,
                on_packet=self._on_packet,
                on_error=self._on_capture_error,
            )
            try:
                capture.start()
            except Exception as exc:
                self._capture = capture
                self._shutdown_runtime(reason=f"capture failed: {exc}", status="error")
                self._mode = "error"
                self._capture_error = str(exc)
                raise
            self._capture = capture
            self._mode = "live"
            log.info("live capture started on %s (filter=%s)", interface, bpf_filter)
            return self.status()

    def start_pcap(self, path: str | Path, *, loop: bool = False, rate: float | None = None) -> dict[str, Any]:
        with self._lock:
            if self.running:
                raise RuntimeError("a capture or demo session is already running; stop it first")
            self._ensure_predictor()
            self.session_uid = f"pcap-{uuid.uuid4().hex[:12]}"
            self._mode = "starting"
            self._interface = str(path)
            self._bpf_filter = None
            self._flow_table = FlowTable(self.config)
            self._packet_clock = True
            self._reset_counters()
            self._started_at = time.time()
            self.store.start_session(
                self.session_uid,
                mode="pcap",
                interface=str(path),
                sensor_id=self.config.sensor_id,
                config=self.config.as_dict(),
            )
            self._start_runtime()
            capture = PcapFileCapture(
                path, loop=loop, rate=rate, on_packet=self._on_packet, on_error=self._on_capture_error
            )
            self._mode = "pcap"
            try:
                capture.start()
            except Exception as exc:
                self._shutdown_runtime(reason=f"pcap failed: {exc}", status="error")
                self._mode = "error"
                self._capture_error = str(exc)
                raise
            self._capture = capture
            return self.status()

    def start_demo(
        self,
        path: str | Path | None = None,
        *,
        rate: float | None = None,
        loop: bool | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if self.running:
                raise RuntimeError("a capture or demo session is already running; stop it first")
            self._ensure_predictor()
            demo_path = Path(path) if path else self.config.demo_path
            if not demo_path.is_file():
                raise FileNotFoundError(f"demo CSV not found: {demo_path}")
            self.session_uid = f"demo-{uuid.uuid4().hex[:12]}"
            self._mode = "starting"
            self._interface = None
            self._bpf_filter = None
            self._flow_table = None
            self._packet_clock = False
            self._reset_counters()
            self._started_at = time.time()
            self.store.start_session(
                self.session_uid,
                mode="demo",
                interface=None,
                sensor_id=self.config.sensor_id,
                config={**self.config.as_dict(), "demo_path": str(demo_path)},
            )
            self._start_runtime()
            self._demo = DemoReplay(
                demo_path,
                self.submit_record,
                session_uid=self.session_uid,
                rate=rate if rate is not None else self.config.demo_rate,
                loop=self.config.demo_loop if loop is None else loop,
                on_error=lambda message: self._record_error("demo", message),
            )
            try:
                self._demo.start()
            except Exception as exc:
                self._shutdown_runtime(reason=f"demo failed: {exc}", status="error")
                self._mode = "error"
                self._capture_error = str(exc)
                raise
            self._mode = "demo"
            log.info("demo replay started from %s at %.2f rows/s", demo_path, self._demo.rate)
            return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            if not self.running and self._mode == "stopped":
                return self.status()
            self._mode = "stopping"
        self._shutdown_runtime(reason="operator stop", status="stopped")
        with self._lock:
            self._mode = "stopped"
        return self.status()

    def configure(self, *, idle_timeout_s: float | None = None, flow_timeout_s: float | None = None) -> dict[str, Any]:
        """Update flow timeouts; new flows use the new values immediately."""

        with self._lock:
            if idle_timeout_s is not None:
                self.config.idle_timeout_s = max(1.0, float(idle_timeout_s))
            if flow_timeout_s is not None:
                self.config.flow_timeout_s = max(self.config.idle_timeout_s, float(flow_timeout_s))
            return {
                "idle_timeout_s": self.config.idle_timeout_s,
                "flow_timeout_s": self.config.flow_timeout_s,
            }

    def ensure_predictor(self) -> Any | None:
        return self._ensure_predictor()

    def restart_capture(self, interface: str | None = None, bpf_filter: str | None = None) -> dict[str, Any]:
        interface = interface or self._interface or self.config.interface
        bpf_filter = bpf_filter if bpf_filter is not None else self._bpf_filter
        self.stop()
        return self.start_capture(interface, bpf_filter)

    def restart_demo(self) -> dict[str, Any]:
        with self._lock:
            if self._demo is not None:
                self._demo.restart()
                return self.status()
        return self.start_demo()

    def pause_demo(self) -> dict[str, Any]:
        if self._demo is not None:
            self._demo.pause()
        return self.status()

    def resume_demo(self) -> dict[str, Any]:
        if self._demo is not None:
            self._demo.resume()
        return self.status()

    def _shutdown_runtime(self, *, reason: str, status: str) -> None:
        capture = self._capture
        self._capture = None
        if capture is not None:
            try:
                capture.stop()
            except Exception:  # noqa: BLE001
                log.exception("capture stop failed")
        demo = self._demo
        self._demo = None
        if demo is not None:
            try:
                demo.stop()
            except Exception:  # noqa: BLE001
                log.exception("demo stop failed")

        self._stop_event.set()
        with self._lock:
            try:
                flushed = self._flow_table.flush() if self._flow_table is not None else []
            except Exception:  # noqa: BLE001
                flushed = []
                log.exception("flow flush failed")
        for record in flushed:
            record.source = self._source_for(record)
            self._enqueue(record)
        # Drain the bounded queue before stopping the worker.
        deadline = time.time() + 10.0
        while time.time() < deadline and not self._queue.empty():
            time.sleep(0.02)
        self._worker_stop.set()
        for worker in self._workers:
            worker.join(timeout=5.0)
        self._workers = []
        if self._sweeper is not None:
            self._sweeper.join(timeout=3.0)
            self._sweeper = None
        if self._metrics_thread is not None:
            self._metrics_thread.join(timeout=3.0)
            self._metrics_thread = None
        try:
            self.store.end_session(self.session_uid, status=status, reason=reason)
        except Exception:  # noqa: BLE001
            log.exception("could not close live session")
        self._flow_table = None

    def close(self) -> None:
        try:
            if self.running or self._capture is not None or self._demo is not None:
                self.stop()
        except Exception:  # noqa: BLE001
            log.exception("engine close failed")
        try:
            self.store.close()
        except Exception:  # noqa: BLE001
            pass

    def __enter__(self) -> "LiveEngine":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ------------------------------------------------------------------ #
    # packet / flow path
    # ------------------------------------------------------------------ #
    def _reset_counters(self) -> None:
        for key in self._counters:
            self._counters[key] = 0
        self._errors.clear()
        self._recent.clear()
        self._rate_points.clear()
        self._flow_times.clear()
        self._latencies.clear()
        self._last_prediction_at = None
        self._last_error = None
        self._capture_error = None

    def _on_capture_error(self, message: str) -> None:
        self._capture_error = message
        self._record_error("capture", message)
        if self._mode in {"live", "demo", "pcap"}:
            self._mode = "error"

    def _on_packet(self, packet: Any) -> None:
        if self._mode not in {"live", "pcap", "starting"}:
            return
        now = time.time()
        with self._lock:
            self._counters["packets_captured"] += 1
            try:
                info = parse_packet(packet)
            except PacketParseError as exc:
                self._counters["parse_errors"] += 1
                self._record_error("parse", str(exc))
                return
            if info is None:
                self._counters["non_ip_packets"] += 1
                return
            self._counters["packets_parsed"] += 1
            self._counters["bytes_captured"] += int(info.total_length)
            self._rate_points.append((now, 1, int(info.total_length)))
            table = self._flow_table
            if table is None:
                return
            flow_now = info.ts if self._packet_clock else now
            try:
                finished = table.add_packet(info, now=flow_now)
            except Exception as exc:  # noqa: BLE001 - one flow must not stop capture
                self._counters["parse_errors"] += 1
                self._record_error("flow", f"{type(exc).__name__}: {exc}")
                return
            self._counters["flows_created"] = table.created
            for record in finished:
                record.source = self._source_for(record)
                self._enqueue(record)
            if self._counters["packets_captured"] % 200 == 0:
                self._sweep_now(flow_now)

    def _sweep_now(self, now: float | None = None) -> None:
        with self._lock:
            table = self._flow_table
            if table is None:
                return
            try:
                records = table.sweep(now=time.time() if now is None else now)
            except Exception as exc:  # noqa: BLE001
                self._record_error("sweep", f"{type(exc).__name__}: {exc}")
                return
        for record in records:
            self._enqueue(record)

    def _sweep_loop(self) -> None:
        while not self._stop_event.wait(max(0.1, self.config.sweep_interval_s)):
            if self._mode == "live" and not self._packet_clock:
                self._sweep_now()

    def _source_for(self, record: FlowRecord) -> str:
        if record.demo:
            return "demo"
        return "pcap" if self._packet_clock else "live"

    def _enqueue(self, record: FlowRecord) -> bool:
        record.meta.setdefault("enqueued_at", time.time())
        try:
            self._queue.put_nowait(record)
            return True
        except queue.Full:
            self._counters["dropped_flows"] += 1
            self._record_error("queue", "inference queue is full; a completed flow was dropped")
            return False

    def submit_record(self, record: FlowRecord) -> bool:
        """Submit a pre-built record (demo replay). Never bypasses inference."""

        record.source = "demo"
        record.demo = True
        return self._enqueue(record)

    # ------------------------------------------------------------------ #
    # inference / event path
    # ------------------------------------------------------------------ #
    def _worker_loop(self) -> None:
        while not self._worker_stop.is_set() or not self._queue.empty():
            batch: list[FlowRecord] = []
            try:
                batch.append(self._queue.get(timeout=0.2))
            except queue.Empty:
                continue
            while len(batch) < max(1, self.config.batch_size):
                try:
                    batch.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            try:
                self._process_batch(batch)
            except Exception as exc:  # noqa: BLE001 - isolation per batch
                self._counters["prediction_errors"] += len(batch)
                self._record_error("worker", f"{type(exc).__name__}: {exc}")
                log.exception("unhandled live pipeline failure for a batch of %d", len(batch))
            finally:
                for _ in batch:
                    self._queue.task_done()

    def _process_batch(self, records: list[FlowRecord]) -> None:
        prepared: list[tuple[FlowRecord, dict[str, float]]] = []
        for record in records:
            started = time.perf_counter()
            try:
                prepared.append((record, extract_features(record)))
            except FeatureContractError as exc:
                self._emit(record, None, self._error_prediction(started, f"feature contract: {exc}"))
            except Exception as exc:  # noqa: BLE001 - one flow must not fail the batch
                self._emit(record, None, self._error_prediction(started, f"{type(exc).__name__}: {exc}"))
        if not prepared:
            return

        predictor = self._ensure_predictor()
        if predictor is None:
            for record, features in prepared:
                self._emit(
                    record,
                    features,
                    self._error_prediction(time.perf_counter(), self._predictor_error or "model unavailable"),
                )
            return

        started = time.perf_counter()
        emitted: set[str] = set()
        try:
            from pandas import DataFrame

            frame = DataFrame([features for _, features in prepared])
            results = predictor.predict_frame(frame)
            if len(results) != len(prepared):
                raise RuntimeError(
                    f"predictor returned {len(results)} rows for {len(prepared)} flows"
                )
            batch_ms = (time.perf_counter() - started) * 1000
            per_flow_ms = batch_ms / max(1, len(prepared))
            for index, (record, features) in enumerate(prepared):
                row = results.iloc[index]
                prediction = {
                    "ts": time.time(),
                    "label": None if row.get("label") is None else str(row.get("label")),
                    "is_attack": bool(row.get("is_attack")),
                    "confidence": None if row.get("confidence") is None else float(row.get("confidence")),
                    "proba_attack": None if row.get("proba_attack") is None else float(row.get("proba_attack")),
                    "status": "scored",
                    "error": None,
                    "latency_ms": per_flow_ms,
                    "batch_latency_ms": batch_ms,
                    "batch_size": len(prepared),
                    "model_name": getattr(predictor, "estimator", None),
                    "model_version": getattr(predictor, "version", None),
                    "actual_label": record.meta.get("actual_label"),
                }
                self._emit(record, features, prediction)
                emitted.add(record.flow_id)
            return
        except Exception as exc:  # noqa: BLE001 - fall back to per-flow isolation
            self._record_error("batch", f"{type(exc).__name__}: {exc}")

        for record, features in prepared:
            if record.flow_id in emitted:
                continue
            started = time.perf_counter()
            try:
                result = predictor.predict(features)
                self._emit(
                    record,
                    features,
                    {
                        "ts": time.time(),
                        "label": result.get("label"),
                        "is_attack": bool(result.get("is_attack")),
                        "confidence": result.get("confidence"),
                        "proba_attack": result.get("proba_attack"),
                        "status": "scored",
                        "error": None,
                        "latency_ms": (time.perf_counter() - started) * 1000,
                        "batch_latency_ms": (time.perf_counter() - started) * 1000,
                        "batch_size": 1,
                        "model_name": getattr(predictor, "estimator", None),
                        "model_version": getattr(predictor, "version", None),
                        "actual_label": record.meta.get("actual_label"),
                    },
                )
            except Exception as exc:  # noqa: BLE001 - a model failure is data, not a crash
                self._emit(record, features, self._error_prediction(started, f"{type(exc).__name__}: {exc}"))

    def _emit(self, record: FlowRecord, features: dict[str, float] | None, prediction: dict[str, Any]) -> None:
        event = self._event(record, features, prediction)
        prediction["end_to_end_ms"] = event.get("end_to_end_ms")
        alert = build_alert(event, prediction)
        if alert is not None:
            event["severity"] = alert["severity"]
        store_error = None
        try:
            inserted = self.store.insert_detection(
                {**event, "features": features, "session_uid": self.session_uid},
                prediction,
                alert,
            )
            if inserted.get("alert_id") is not None:
                event["alert_id"] = inserted["alert_id"]
            if inserted.get("duplicate"):
                self._counters["duplicate_events"] += 1
        except Exception as exc:  # noqa: BLE001 - keep the stream alive on a DB fault
            store_error = f"{type(exc).__name__}: {exc}"
            self._counters["store_errors"] += 1
            self._record_error("store", store_error)
            event["store_error"] = store_error

        with self._lock:
            self._counters["flows_completed"] += 1
            self._counters["predictions"] += 1
            if prediction["status"] == "scored":
                self._counters["flows_scored"] += 1
                if prediction["is_attack"]:
                    self._counters["attacks"] += 1
                else:
                    self._counters["benign"] += 1
                self._last_prediction_at = prediction["ts"]
                if prediction.get("latency_ms") is not None:
                    self._latencies.append(float(prediction["latency_ms"]))
            else:
                self._counters["prediction_errors"] += 1
            self._flow_times.append(time.time())
        self._publish(event)

    def _error_prediction(self, started: float, message: str) -> dict[str, Any]:
        self._record_error("prediction", message)
        return {
            "ts": time.time(),
            "label": None,
            "is_attack": False,
            "confidence": None,
            "proba_attack": None,
            "status": "error",
            "error": message[:500],
            "latency_ms": (time.perf_counter() - started) * 1000,
            "model_name": getattr(self._predictor, "estimator", None),
            "model_version": getattr(self._predictor, "version", None),
            "actual_label": None,
        }

    def _event(
        self,
        record: FlowRecord,
        features: dict[str, float] | None,
        prediction: dict[str, Any],
    ) -> dict[str, Any]:
        enqueued_at = record.meta.get("enqueued_at")
        end_to_end_ms = (
            (float(prediction["ts"]) - float(enqueued_at)) * 1000
            if enqueued_at is not None
            else None
        )
        return {
            "flow_id": record.flow_id,
            "session_uid": self.session_uid,
            "ts": prediction["ts"],
            "ts_iso": _iso(prediction["ts"]),
            "start_ts": record.start_ts,
            "end_ts": record.end_ts,
            "source": record.source,
            "demo": record.demo,
            "sensor_id": self.config.sensor_id,
            "src_ip": record.src_ip or None,
            "src_port": record.src_port or None,
            "dst_ip": record.dst_ip or None,
            "dst_port": record.dst_port or None,
            "protocol": record.protocol,
            "packet_count": record.packet_count,
            "byte_count": record.byte_count,
            "duration_us": record.duration_us,
            "label": prediction.get("label"),
            "is_attack": prediction.get("is_attack"),
            "confidence": prediction.get("confidence"),
            "proba_attack": prediction.get("proba_attack"),
            "status": prediction.get("status"),
            "error": prediction.get("error"),
            "latency_ms": prediction.get("latency_ms"),
            "batch_latency_ms": prediction.get("batch_latency_ms"),
            "batch_size": prediction.get("batch_size"),
            "end_to_end_ms": end_to_end_ms,
            "model_name": prediction.get("model_name"),
            "model_version": prediction.get("model_version"),
            "actual_label": prediction.get("actual_label"),
            "meta": record.meta,
            "features": features,
        }

    def _publish(self, event: dict[str, Any]) -> None:
        with self._recent_lock:
            self._recent.append(event)
        with self._sub_lock:
            subscribers = list(self._subscribers)
        for subscriber in subscribers:
            try:
                subscriber.put_nowait(event)
            except queue.Full:
                self._counters["subscriber_drops"] += 1

    # ------------------------------------------------------------------ #
    # metrics / status
    # ------------------------------------------------------------------ #
    def _check_capture_health(self) -> None:
        capture = self._capture
        if capture is None:
            return
        poll = getattr(capture, "poll_error", None)
        error = poll() if callable(poll) else None
        if error and error != self._capture_error:
            self._on_capture_error(error)

    def _metrics_loop(self) -> None:
        while not self._stop_event.wait(max(1.0, self.config.metrics_interval_s)):
            try:
                self._check_capture_health()
                if time.time() - self._last_cleanup_at >= 3600:
                    self.store.cleanup()
                    self._last_cleanup_at = time.time()
                self.store.record_metrics(self.session_uid, self._mode, self._metrics_snapshot())
            except Exception as exc:  # noqa: BLE001 - metrics are diagnostic
                self._counters["store_errors"] += 1
                self._record_error("metrics", f"{type(exc).__name__}: {exc}")

    def _metrics_snapshot(self) -> dict[str, Any]:
        with self._lock:
            rates = self.rates()
            table = self._flow_table
            return {
                "packets": self._counters["packets_captured"],
                "bytes": self._counters["bytes_captured"],
                "flows_active": table.active_count if table is not None else 0,
                "flows_completed": self._counters["flows_completed"],
                "predictions": self._counters["predictions"],
                "attacks": self._counters["attacks"],
                "dropped_flows": self._counters["dropped_flows"],
                "queue_depth": self._queue.qsize(),
                "cpu_pct": self._cpu_pct(),
                "rss_mb": self._rss_mb(),
                "extra": {
                    "packets_per_second": rates["packets_per_second"],
                    "bytes_per_second": rates["bytes_per_second"],
                },
            }

    def _cpu_pct(self) -> float | None:
        if self._process is None:
            return None
        try:
            return float(self._process.cpu_percent(interval=None))
        except Exception:  # noqa: BLE001
            return None

    def _rss_mb(self) -> float | None:
        if self._process is None:
            return None
        try:
            return float(self._process.memory_info().rss) / (1024 * 1024)
        except Exception:  # noqa: BLE001
            return None

    def rates(self) -> dict[str, float]:
        with self._lock:
            now = time.time()
            cutoff = now - RATE_WINDOW_S
            points = [point for point in self._rate_points if point[0] >= cutoff]
            packets = sum(point[1] for point in points)
            byte_count = sum(point[2] for point in points)
            flows = sum(1 for ts in self._flow_times if ts >= cutoff)
        return {
            "packets_per_second": packets / RATE_WINDOW_S,
            "bytes_per_second": byte_count / RATE_WINDOW_S,
            "flows_per_second": flows / RATE_WINDOW_S,
            "window_s": RATE_WINDOW_S,
        }

    def latency_stats(self) -> dict[str, float | None]:
        if not self._latencies:
            return {"last_ms": None, "mean_ms": None, "max_ms": None}
        values = list(self._latencies)
        return {
            "last_ms": values[-1],
            "mean_ms": sum(values) / len(values),
            "max_ms": max(values),
        }

    def subscribe(self) -> "queue.Queue[dict[str, Any]]":
        subscriber: "queue.Queue[dict[str, Any]]" = queue.Queue(maxsize=1000)
        with self._sub_lock:
            self._subscribers.add(subscriber)
        return subscriber

    def unsubscribe(self, subscriber: "queue.Queue[dict[str, Any]]") -> None:
        with self._sub_lock:
            self._subscribers.discard(subscriber)

    def recent_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._recent_lock:
            events = list(self._recent)[-max(1, int(limit)):]
        return list(reversed(events))

    def _record_error(self, kind: str, message: str) -> None:
        with self._lock:
            self._last_error = f"{kind}: {message}"
            self._errors.append({"at": time.time(), "kind": kind, "message": message[:500]})
        log.warning("live pipeline %s error: %s", kind, message)

    def status(self) -> dict[str, Any]:
        with self._lock:
            table = self._flow_table
            capture_running = bool(
                self._capture
                and (self._capture.running or (self._mode == "live" and not self._capture_error))
            )
            demo = self._demo.status() if self._demo is not None else None
            uptime = (time.time() - self._started_at) if self._started_at and self.running else 0.0
            counters = dict(self._counters)
            queue_depth = self._queue.qsize()
            queue_max = self._queue.maxsize
            predictor = self._predictor
            status = {
                "mode": self._mode,
                "running": self.running,
                "session_uid": self.session_uid,
                "sensor_id": self.config.sensor_id,
                "interface": self._interface,
                "bpf_filter": self._bpf_filter,
                "config": self.config.as_dict(),
                "started_at": self._started_at,
                "started_at_iso": _iso(self._started_at),
                "uptime_s": uptime,
                "capture_running": capture_running,
                "capture_error": self._capture_error,
                "last_error": self._last_error,
                "errors": list(self._errors)[-10:],
                "counters": counters,
                "rates": self.rates(),
                "queue": {
                    "depth": queue_depth,
                    "max": queue_max,
                    "utilization": (queue_depth / queue_max) if queue_max else 0.0,
                    "dropped_flows": counters["dropped_flows"],
                },
                "flows": table.stats() if table is not None else {"active": 0, "created": 0, "finalized": 0, "evicted": 0},
                "latency": self.latency_stats(),
                "last_prediction_at": self._last_prediction_at,
                "last_prediction_iso": _iso(self._last_prediction_at),
                "predictor": {
                    "loaded": predictor is not None,
                    "error": self._predictor_error,
                    "estimator": getattr(predictor, "estimator", None),
                    "version": getattr(predictor, "version", None),
                    "classes": list(getattr(predictor, "classes", []) or []),
                    "features_in": len(getattr(predictor, "feature_order", []) or []),
                    "features_model": len(getattr(predictor, "model_features", []) or []),
                },
                "demo": demo,
                "cpu_pct": self._cpu_pct(),
                "rss_mb": self._rss_mb(),
                "store": self.store.health(),
                "platform": platform_capture_notes(),
                "interfaces": interfaces_for_ui(),
                "dropped_packets": None,
                "dropped_packets_note": (
                    "Kernel/libpcap drop counters are not observable through portable Scapy; "
                    "engine-level drops (queue overflow, parse failures) are recorded instead."
                ),
            }
            return status

    def metrics(self, *, source: str | None = None, window_s: int = 900, bucket_s: int = 10) -> dict[str, Any]:
        return {
            "status": self.status(),
            "summary": self.store.summary(source=source, window_s=window_s),
            "series": self.store.metrics_series(source=source, window_s=window_s, bucket_s=bucket_s),
            "system": self.store.system_series(source=source, window_s=window_s),
            "recent": self.recent_events(50) if source is None else [
                event for event in self.recent_events(200) if event.get("source") == source
            ][:50],
        }

    def clear_events(self, *, source: str | None = None) -> int:
        with self._recent_lock:
            if source is None:
                self._recent.clear()
            else:
                self._recent = deque(
                    (event for event in self._recent if event.get("source") != source), maxlen=500
                )
        return self.store.clear_events(source=source)
