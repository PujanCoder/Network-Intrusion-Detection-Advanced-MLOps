"""Zeek ingestion API: sensor heartbeats, record push, and ingestion diagnostics.

Everything here is authenticated with ``X-API-Key`` (never a browser cookie): a
cookie is for reading dashboards, not for writing events. The key check runs as a
router dependency so it happens before the body is validated — a sensor with the
wrong key gets ``401 invalid_api_key`` rather than a misleading schema error.

A remote sensor has two calls:

``POST /api/v1/zeek/sensors/heartbeat``
    "I am alive and I can reach you." Registers the sensor and refreshes
    ``last_heartbeat_at``; it never invents events.

``POST /api/v1/zeek/ingest/records``
    Raw Zeek JSON records. The server normalises, stores, scores and broadcasts
    them. ``dry_run`` validates and scores without writing, which is how a sensor
    proves the whole path works on a deployment with no traffic yet.
"""

from __future__ import annotations

import json
import logging
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, ValidationError

from src.ingestion.zeek.normalizers.base import normalize_record
from src.ingestion.zeek.schema import ZeekEventEnvelope
from src.ingestion.zeek.service import ZeekIngestionService
from src.serving.security import recent_auth_failures, require_key_dependency
from src.serving.soc import broadcast_detection
from src.serving.status import ingestion_state
from src.serving.zeek_predictor import UNCLASSIFIED, predict_zeek_event, zeek_model_state

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/zeek", dependencies=[Depends(require_key_dependency)])

SENSOR_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
MAX_RECORDS = 500


class IngestDirRequest(BaseModel):
    log_dir: str = Field(..., min_length=1)
    sensor_id: str | None = None


class ZeekEventBatch(BaseModel):
    # Items are validated one by one in the handler so a single malformed record
    # is rejected (and dead-lettered) instead of failing the whole batch.
    events: list[Any] = Field(..., min_length=1, max_length=2000)
    sensor_id: str | None = None
    dry_run: bool = False


class ZeekRecordsBatch(BaseModel):
    records: list[Any] = Field(..., min_length=1, max_length=MAX_RECORDS)
    sensor_id: str | None = None
    log_type: str | None = Field(default=None, description="Zeek log type; auto-detected when omitted")
    dry_run: bool = Field(
        default=False,
        description="Validate and score without persisting. Used by `zeek_forward.py --self-test`.",
    )


class HeartbeatRequest(BaseModel):
    sensor_id: str = Field(..., min_length=1, max_length=128)
    hostname: str | None = Field(default=None, max_length=200)
    agent_version: str | None = Field(default=None, max_length=100)
    log_paths: list[str] | None = Field(default=None, max_length=50)
    state: str | None = Field(default=None, max_length=500)


def _sensor_id(value: str | None, fallback: str) -> str:
    sensor_id = (value or fallback or "").strip()
    if not SENSOR_ID_PATTERN.match(sensor_id):
        raise HTTPException(
            status_code=422,
            detail={
                "code": "invalid_sensor_id",
                "message": "sensor_id must be 1-128 characters of A-Z a-z 0-9 . _ : -",
            },
        )
    return sensor_id


def _client(request: Request) -> str | None:
    return request.client.host if request.client else None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _predict(event: dict[str, Any], sensor_id: str) -> dict[str, Any]:
    try:
        return predict_zeek_event(event)
    except Exception as exc:  # noqa: BLE001 - dry run reports instead of failing
        log.exception("zeek scoring failed during validation (sensor=%s)", sensor_id)
        return {
            "label": UNCLASSIFIED,
            "status": "error",
            "reason": f"scoring failed: {type(exc).__name__}: {exc}"[:500],
            "is_attack": False,
            "confidence": None,
        }


def _score_and_store(
    state: Any, event: dict[str, Any], *, sensor_id: str
) -> tuple[bool, dict[str, Any], int]:
    """Atomically store a new event + detection, then broadcast it.

    A scoring exception is contained: the event is still recorded as UNCLASSIFIED
    with the failure as its reason, so a broken model shows up in the UI instead
    of silently dropping traffic. Duplicate events return ``(False, ...)`` and are
    never rescored or rebroadcast.
    """

    exists = getattr(state.zeek_store, "event_exists", None)
    if callable(exists) and exists(event["event_id"]):
        return False, {}, 0

    prediction = _predict(event, sensor_id)
    inserted, det_id = state.zeek_store.insert_event_and_detection(event, prediction)
    if inserted and det_id:
        broadcast_detection(state, "zeek", det_id)
    return inserted, prediction, det_id


def _tally(counts: dict[str, int], prediction: dict[str, Any]) -> None:
    counts["scored" if prediction.get("status") == "scored" else "unclassified"] += 1


def _reject(
    state: Any,
    *,
    sensor_id: str,
    index: int,
    log_type: str | None,
    record: Any,
    error: str,
    kind: str,
) -> dict[str, Any]:
    """Record a rejected record in the dead-letter table and the hosting log."""

    payload = record if isinstance(record, str) else json.dumps(record, default=str)
    log.warning(
        "zeek record rejected: sensor=%s index=%d kind=%s error=%s record=%.300s",
        sensor_id,
        index,
        kind,
        error,
        payload,
    )
    try:
        state.zeek_store.insert_dead_letter(
            sensor_id=sensor_id,
            source_file=f"remote:{sensor_id}:{log_type or 'auto'}.log",
            source_offset=index,
            source_inode=None,
            error=f"{kind}: {error}",
            raw_line=payload[:4000],
        )
    except Exception:  # noqa: BLE001 - never let bookkeeping break the batch
        log.exception("failed to persist dead letter for sensor %s record %d", sensor_id, index)
    return {"index": index, "kind": kind, "error": error[:500]}


legacy_router = APIRouter()


@legacy_router.post("/api/ingest/zeek", include_in_schema=False)
@legacy_router.post("/api/ingest/zeek/", include_in_schema=False)
def legacy_ingest_path():
    """The prototype path from the v1 docs. Say so instead of returning a bare 404."""

    raise HTTPException(
        status_code=410,
        detail={
            "code": "endpoint_moved",
            "message": "POST /api/ingest/zeek was replaced by the /api/v1/zeek ingestion API",
            "use": ["POST /api/v1/zeek/sensors/heartbeat", "POST /api/v1/zeek/ingest/records"],
            "agent": "python scripts/zeek_forward.py --url <service-url> --log-dir <zeek-logs> --self-test",
        },
    )


@router.get("/status")
def zeek_status(request: Request):
    store = request.app.state.zeek_store
    registry = request.app.state.sensor_registry
    return {
        "status": "ok",
        "counts": store.counts(),
        "sensors": store.status(),
        "registry": registry.totals(),
        "ingestion": ingestion_state(request.app.state),
        "zeek_model": zeek_model_state(),
        "threshold": zeek_model_state()["threshold"],
    }


@router.get("/events")
def zeek_events(
    request: Request,
    limit: int = Query(default=100, ge=1, le=1000),
    log_type: str | None = Query(default=None),
):
    store = request.app.state.zeek_store
    return {"events": store.recent_events(limit=limit, log_type=log_type)}


@router.get("/detections")
def zeek_detections(
    request: Request,
    limit: int = Query(default=100, ge=1, le=1000),
    only_attacks: bool = Query(default=False),
):
    store = request.app.state.zeek_store
    return {"detections": store.recent_detections(limit=limit, only_attacks=only_attacks)}


# --------------------------------------------------------------------- sensors


@router.post("/sensors/heartbeat")
def sensor_heartbeat(body: HeartbeatRequest, request: Request):
    """Register a sensor and refresh its liveness timestamp."""

    sensor_id = _sensor_id(body.sensor_id, "")
    registry = request.app.state.sensor_registry
    row = registry.heartbeat(
        sensor_id=sensor_id,
        payload={
            "hostname": body.hostname,
            "agent_version": body.agent_version,
            "log_paths": body.log_paths,
            "state": body.state,
        },
        remote_ip=_client(request),
    )
    log.info(
        "sensor heartbeat: sensor=%s client=%s host=%s heartbeats=%s state=%s",
        sensor_id,
        _client(request),
        body.hostname,
        row.get("heartbeats"),
        body.state,
    )
    return {
        "status": "ok",
        "sensor_id": sensor_id,
        "received_at": row.get("last_heartbeat_at"),
        "heartbeats": row.get("heartbeats"),
        "server": {
            "stale_after_s": request.app.state.settings.sensor_stale_after_s,
            "records_endpoint": "/api/v1/zeek/ingest/records",
            "max_records_per_batch": MAX_RECORDS,
            "zeek_model_loaded": zeek_model_state()["loaded"],
        },
    }


@router.get("/sensors")
def sensor_registry_list(request: Request):
    registry = request.app.state.sensor_registry
    return {"sensors": registry.list(), "totals": registry.totals()}


# ------------------------------------------------------------------- ingestion


@router.post("/ingest/dir")
def ingest_dir(body: IngestDirRequest, request: Request):
    """Ingest Zeek JSON logs from a directory once. Restricted to configured allowed roots."""

    state = request.app.state
    settings = state.settings
    requested = Path(body.log_dir).resolve()
    allowed_roots = [
        Path(settings.zeek_log_dir).resolve(),
        Path(settings.zeek_conn_log_path).resolve().parent if settings.zeek_conn_log_path else Path(settings.zeek_log_dir).resolve(),
        Path(settings.zeek_run_dir).resolve(),
        Path(settings.zeek_pcap_dir).resolve(),
        Path("data/interim/zeek").resolve(),
    ]
    if not any(requested == root or root in requested.parents for root in allowed_roots):
        raise HTTPException(status_code=403, detail="log_dir not allowed")

    if not requested.exists() or not requested.is_dir():
        raise HTTPException(status_code=404, detail="log_dir not found")

    service = getattr(state, "zeek_service", None)
    if service is not None and Path(service.log_dir).resolve() == requested:
        # Reuse the running tailer so its checkpoints, counters, registry and
        # WebSocket publisher stay consistent with the background poll.
        counts = service.ingest_once()
    else:
        svc = ZeekIngestionService(
            db_path=settings.db_path,
            log_dir=requested,
            sensor_id=body.sensor_id or settings.zeek_sensor_id,
            log_types=settings.zeek_log_types,
            publisher=lambda det_id: broadcast_detection(state, "zeek", det_id),
            registry=getattr(state, "sensor_registry", None),
        )
        counts = svc.ingest_once()
    return {"status": "ok", "log_dir": str(requested), "counts": counts}


@router.post("/ingest/events")
def ingest_events(batch: ZeekEventBatch, request: Request):
    """Push pre-normalized Zeek event envelopes (remote sensor mode). Idempotent by event_id."""

    state = request.app.state
    store = state.zeek_store
    sensor_id = _sensor_id(batch.sensor_id, state.settings.zeek_sensor_id)
    request_id = uuid.uuid4().hex[:8]
    started = time.perf_counter()
    counts = {
        "received": len(batch.events),
        "inserted": 0,
        "duplicate": 0,
        "scored": 0,
        "unclassified": 0,
        "rejected": 0,
    }
    errors: list[dict[str, Any]] = []

    for index, raw in enumerate(batch.events):
        try:
            event = ZeekEventEnvelope.model_validate(raw).model_dump()
        except ValidationError as exc:
            counts["rejected"] += 1
            errors.append(
                _reject(state, sensor_id=sensor_id, index=index, log_type=None, record=raw, error=str(exc), kind="invalid_envelope")
            )
            continue

        if batch.dry_run:
            _tally(counts, _predict(event, sensor_id))
            continue

        try:
            inserted, prediction, _ = _score_and_store(state, event, sensor_id=sensor_id)
            if inserted:
                counts["inserted"] += 1
                _tally(counts, prediction)
            else:
                counts["duplicate"] += 1
        except Exception as exc:  # noqa: BLE001 - per-record isolation
            counts["rejected"] += 1
            errors.append(
                _reject(state, sensor_id=sensor_id, index=index, log_type=None, record=raw, error=f"{type(exc).__name__}: {exc}", kind="storage_error")
            )

    return _finish_batch(
        state,
        sensor_id=sensor_id,
        request=request,
        request_id=request_id,
        started=started,
        counts=counts,
        errors=errors,
        dry_run=batch.dry_run,
    )


@router.post("/ingest/records")
def ingest_records(batch: ZeekRecordsBatch, request: Request):
    """Push raw Zeek JSON records; the server normalises, stores and scores them.

    This is the endpoint a remote sensor uses: it accepts the same objects Zeek
    writes to ``conn.log``/``dns.log`` with ``LogAscii::use_json = T``.
    """

    state = request.app.state
    settings = state.settings
    store = state.zeek_store
    sensor_id = _sensor_id(batch.sensor_id, settings.zeek_sensor_id)
    request_id = uuid.uuid4().hex[:8]
    started = time.perf_counter()
    counts = {
        "received": len(batch.records),
        "inserted": 0,
        "duplicate": 0,
        "scored": 0,
        "unclassified": 0,
        "rejected": 0,
    }
    errors: list[dict[str, Any]] = []

    log.info(
        "zeek batch received: request=%s sensor=%s client=%s records=%d log_type=%s dry_run=%s",
        request_id,
        sensor_id,
        _client(request),
        len(batch.records),
        batch.log_type or "auto",
        batch.dry_run,
    )

    for index, record in enumerate(batch.records):
        if not isinstance(record, dict):
            counts["rejected"] += 1
            errors.append(
                _reject(state, sensor_id=sensor_id, index=index, log_type=batch.log_type, record=record, error="record is not a JSON object", kind="invalid_record")
            )
            continue
        try:
            env = normalize_record(
                record=record,
                source_file=f"remote:{sensor_id}:{batch.log_type or 'auto'}.log",
                source_offset=index,
                source_inode=None,
                sensor_id=sensor_id,
                log_type_hint=batch.log_type,
            )
        except Exception as exc:  # noqa: BLE001 - per-record isolation
            counts["rejected"] += 1
            errors.append(
                _reject(state, sensor_id=sensor_id, index=index, log_type=batch.log_type, record=record, error=f"{type(exc).__name__}: {exc}", kind="invalid_record")
            )
            continue

        event = env.model_dump()
        if batch.dry_run:
            _tally(counts, _predict(event, sensor_id))
            continue

        try:
            inserted, prediction, _ = _score_and_store(state, event, sensor_id=sensor_id)
            if inserted:
                counts["inserted"] += 1
                _tally(counts, prediction)
            else:
                counts["duplicate"] += 1
        except Exception as exc:  # noqa: BLE001 - per-record isolation
            counts["rejected"] += 1
            errors.append(
                _reject(state, sensor_id=sensor_id, index=index, log_type=batch.log_type, record=record, error=f"{type(exc).__name__}: {exc}", kind="storage_error")
            )

    return _finish_batch(
        state,
        sensor_id=sensor_id,
        request=request,
        request_id=request_id,
        started=started,
        counts=counts,
        errors=errors,
        dry_run=batch.dry_run,
    )


def _finish_batch(
    state: Any,
    *,
    sensor_id: str,
    request: Request,
    request_id: str,
    started: float,
    counts: dict[str, int],
    errors: list[dict[str, Any]],
    dry_run: bool,
) -> dict[str, Any]:
    """Shared bookkeeping for both ingest flavours: registry, batch log, response."""

    duration_ms = round((time.perf_counter() - started) * 1000, 2)
    registry = state.sensor_registry
    client = _client(request)

    if dry_run:
        # A dry run proves contact and payload compatibility, not traffic.
        registry.heartbeat(
            sensor_id=sensor_id,
            payload={"state": f"dry-run probe via {request.url.path}"},
            remote_ip=client,
        )
    else:
        registry.touch_ingest(
            sensor_id=sensor_id, sent=counts["inserted"], rejected=counts["rejected"], remote_ip=client
        )
        if errors:
            registry.record_error(sensor_id=sensor_id, error=f"{errors[0]['kind']}: {errors[0]['error']}")

    registry.record_batch(
        sensor_id=sensor_id,
        received=counts["received"],
        inserted=counts["inserted"],
        duplicate=counts["duplicate"],
        scored=counts["scored"],
        unclassified=counts["unclassified"],
        rejected=counts["rejected"],
        dry_run=dry_run,
        duration_ms=duration_ms,
        errors=errors,
    )

    log.info(
        "zeek batch done: request=%s sensor=%s inserted=%d duplicate=%d scored=%d unclassified=%d rejected=%d dry_run=%s duration_ms=%.2f",
        request_id,
        sensor_id,
        counts["inserted"],
        counts["duplicate"],
        counts["scored"],
        counts["unclassified"],
        counts["rejected"],
        dry_run,
        duration_ms,
    )
    return {
        "status": "ok",
        "request_id": request_id,
        "sensor_id": sensor_id,
        "dry_run": dry_run,
        **counts,
        "errors": errors[:20],
        "duration_ms": duration_ms,
    }


@router.get("/ingest/status")
def ingest_status(request: Request, limit: int = Query(default=10, ge=1, le=100)):
    """Why is (or isn't) traffic arriving? Every statement here is a measurement."""

    state = request.app.state
    registry = state.sensor_registry
    sensors = state.soc_store.sensors(stale_after_s=state.settings.sensor_stale_after_s)
    batches = registry.recent_batches(limit=limit)
    counts = state.zeek_store.counts()
    model = zeek_model_state()

    hints: list[str] = []
    if not sensors:
        hints.append(
            "No sensor has ever contacted this deployment. Run scripts/zeek_forward.py on the "
            "sensor host (docs/INGESTION.md) and check the URL it reports at startup."
        )
    else:
        if all(sensor["status"] == "degraded" for sensor in sensors):
            hints.append(
                "Agents are heartbeating but no events have landed: check that Zeek writes JSON "
                "(LogAscii::use_json = T) and that the agent is tailing the live conn.log."
            )
        silent = [s["sensor_id"] for s in sensors if s["status"] in ("offline", "unknown")]
        if silent:
            hints.append(f"Sensors without recent contact: {', '.join(silent)}. Check that the agent process is running.")
        failing = [s["sensor_id"] for s in sensors if s.get("last_error")]
        if failing:
            hints.append(f"Sensors reported ingestion errors: {', '.join(failing)}. Inspect the rejected records below.")
    if counts["detections_total"] and not counts["detections_scored"]:
        hints.append(
            "Records are stored but none score: only conn.log carries the flow features the Zeek model needs "
            "(dns/http/ssl/files/notice are stored and marked unclassified by design)."
        )
    if not model["loaded"]:
        hints.append(f"Zeek model not loaded: {model['error']}")

    return {
        "status": "ok",
        "generated_at": _now(),
        "counts": counts,
        "registry": registry.totals(),
        "sensors": sensors,
        "batches": batches,
        "auth_failures": recent_auth_failures(10),
        "ingestion": ingestion_state(state),
        "zeek_model": model,
        "hints": hints,
    }
