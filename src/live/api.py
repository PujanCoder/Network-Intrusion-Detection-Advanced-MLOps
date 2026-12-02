"""HTTP and WebSocket API for the local live sensor.

The sensor owns the capture interface and the SQLite event history. A dashboard
(Streamlit, a browser, or another service) reads it with ``X-API-Key``; writes
and operator controls also require the key. The API never exposes the network
interface itself, only the events it produced.

Health is public on purpose (load balancers and the Streamlit connection badge
need it); every data endpoint fails closed when no key is configured.
"""

from __future__ import annotations

import asyncio
import logging
import queue
import time
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from src.live.alerts import build_alert
from src.live.engine import LiveEngine
from src.live.packets import CaptureUnavailable, platform_capture_notes
from src.serving.config import Settings
from src.serving.security import require_access, require_key, require_key_dependency

log = logging.getLogger(__name__)

Source = Literal["live", "demo", "pcap"]


class CaptureStartRequest(BaseModel):
    interface: str | None = None
    bpf_filter: str | None = Field(default=None, max_length=256)


class CaptureRestartRequest(CaptureStartRequest):
    pass


class DemoStartRequest(BaseModel):
    path: str | None = None
    rate: float | None = Field(default=None, ge=0.1, le=5000)
    loop: bool | None = None


class AckRequest(BaseModel):
    acknowledged: bool = True


class ClearRequest(BaseModel):
    source: Source | None = None


class ConfigRequest(BaseModel):
    idle_timeout_s: float | None = Field(default=None, ge=1, le=86400)
    flow_timeout_s: float | None = Field(default=None, ge=1, le=86400)


class IngestRequest(BaseModel):
    events: list[dict[str, Any]] = Field(..., min_length=1, max_length=500)
    sensor_id: str | None = Field(default=None, max_length=128)


def _engine(request: Request) -> LiveEngine:
    engine = getattr(request.app.state, "live_engine", None)
    if engine is None:
        raise HTTPException(
            status_code=503,
            detail={"code": "live_engine_unavailable", "message": "This app has no live capture engine."},
        )
    return engine


def _read_auth(request: Request, x_api_key: str | None) -> str:
    # The sensor API is a machine-to-machine surface: key only, never a browser cookie.
    return require_access(request.app.state.settings, x_api_key, request, allow_cookie=False)


def _parse_ts(value: str | None, name: str) -> float | None:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"{name} must be ISO-8601 or epoch seconds") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _limit(limit: int, maximum: int = 1000) -> int:
    return max(1, min(int(limit), maximum))


def build_live_router(*, allow_controls: bool = True, allow_ingest: bool = True) -> APIRouter:
    router = APIRouter(prefix="/api/v1/live")

    @router.get("/health")
    def health(request: Request) -> dict[str, Any]:
        engine = getattr(request.app.state, "live_engine", None)
        settings: Settings = request.app.state.settings
        return {
            "ok": True,
            "service": "ndr-live-sensor",
            "mode": engine.mode if engine is not None else "unavailable",
            "sensor_id": engine.config.sensor_id if engine is not None else None,
            "auth_configured": bool((settings.api_key or "").strip()),
            "time": time.time(),
        }

    @router.get("/status")
    def status(request: Request, x_api_key: str | None = Header(default=None)) -> dict[str, Any]:
        _read_auth(request, x_api_key)
        return _engine(request).status()

    @router.get("/interfaces")
    def interfaces(request: Request, x_api_key: str | None = Header(default=None)) -> dict[str, Any]:
        _read_auth(request, x_api_key)
        status = _engine(request).status()
        return {"interfaces": status.get("interfaces", []), "platform": status.get("platform", {})}

    @router.get("/events")
    def events(
        request: Request,
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
        source: Source | None = Query(default=None),
        only_attacks: bool = Query(default=False),
        label: str | None = Query(default=None, max_length=64),
        start: str | None = Query(default=None),
        end: str | None = Query(default=None),
        q: str | None = Query(default=None, max_length=128),
        include_features: bool = Query(default=False),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _read_auth(request, x_api_key)
        store = _engine(request).store
        start_ts, end_ts = _parse_ts(start, "start"), _parse_ts(end, "end")
        if start_ts and end_ts and start_ts > end_ts:
            raise HTTPException(status_code=422, detail="start must be before end")
        items = store.list_events(
            limit=_limit(limit),
            offset=offset,
            source=source,
            only_attacks=only_attacks,
            label=label,
            start=start_ts,
            end=end_ts,
            search=q,
            include_features=include_features,
        )
        total = store.count_events(
            source=source, only_attacks=only_attacks, label=label, start=start_ts, end=end_ts, search=q
        )
        return {"events": items, "total": total, "limit": _limit(limit), "offset": offset, "source": source}

    @router.get("/events/{flow_uid}")
    def event_detail(request: Request, flow_uid: str, x_api_key: str | None = Header(default=None)) -> dict[str, Any]:
        _read_auth(request, x_api_key)
        item = _engine(request).store.get_event(flow_uid)
        if item is None:
            raise HTTPException(status_code=404, detail="flow not found")
        return item

    @router.get("/alerts")
    def alerts(
        request: Request,
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
        source: Source | None = Query(default=None),
        acknowledged: bool | None = Query(default=None),
        severity: str | None = Query(default=None, max_length=16),
        start: str | None = Query(default=None),
        end: str | None = Query(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _read_auth(request, x_api_key)
        store = _engine(request).store
        start_ts, end_ts = _parse_ts(start, "start"), _parse_ts(end, "end")
        items = store.list_alerts(
            limit=_limit(limit),
            offset=offset,
            source=source,
            acknowledged=acknowledged,
            severity=severity,
            start=start_ts,
            end=end_ts,
        )
        total = store.count_alerts(
            source=source, acknowledged=acknowledged, severity=severity, start=start_ts, end=end_ts
        )
        return {"alerts": items, "total": total, "limit": _limit(limit), "offset": offset}

    @router.get("/summary")
    def summary(
        request: Request,
        source: Source | None = Query(default=None),
        window_s: int | None = Query(default=None, ge=60, le=86400),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _read_auth(request, x_api_key)
        return _engine(request).store.summary(source=source, window_s=window_s)

    @router.get("/metrics")
    def metrics(
        request: Request,
        source: Source | None = Query(default=None),
        window_s: int = Query(default=900, ge=60, le=86400),
        bucket_s: int = Query(default=10, ge=1, le=600),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _read_auth(request, x_api_key)
        return _engine(request).metrics(source=source, window_s=window_s, bucket_s=bucket_s)

    @router.get("/sessions")
    def sessions(
        request: Request,
        limit: int = Query(default=20, ge=1, le=200),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _read_auth(request, x_api_key)
        return {"sessions": _engine(request).store.sessions(limit=limit)}

    @router.post("/alerts/{alert_id}/ack", dependencies=[Depends(require_key_dependency)])
    def acknowledge(request: Request, alert_id: int, payload: AckRequest) -> dict[str, Any]:
        changed = _engine(request).store.acknowledge_alert(alert_id, acknowledged=payload.acknowledged)
        if not changed:
            raise HTTPException(status_code=404, detail="alert not found")
        return {"ok": True, "alert_id": alert_id, "acknowledged": payload.acknowledged}

    @router.post("/events/clear", dependencies=[Depends(require_key_dependency)])
    def clear_events(request: Request, payload: ClearRequest) -> dict[str, Any]:
        deleted = _engine(request).clear_events(source=payload.source)
        return {"ok": True, "deleted": deleted, "source": payload.source}

    if allow_controls:

        @router.post("/config", dependencies=[Depends(require_key_dependency)])
        def configure(request: Request, payload: ConfigRequest) -> dict[str, Any]:
            return _engine(request).configure(
                idle_timeout_s=payload.idle_timeout_s, flow_timeout_s=payload.flow_timeout_s
            )

        @router.post("/capture/start", dependencies=[Depends(require_key_dependency)])
        def capture_start(request: Request, payload: CaptureStartRequest) -> dict[str, Any]:
            engine = _engine(request)
            try:
                return engine.start_capture(payload.interface, payload.bpf_filter)
            except CaptureUnavailable as exc:
                raise HTTPException(
                    status_code=503,
                    detail={
                        "code": "capture_unavailable",
                        "message": str(exc),
                        "platform": platform_capture_notes(),
                    },
                ) from exc
            except RuntimeError as exc:
                raise HTTPException(status_code=409, detail={"code": "already_running", "message": str(exc)}) from exc
            except Exception as exc:  # noqa: BLE001
                raise HTTPException(status_code=500, detail={"code": "capture_start_failed", "message": str(exc)}) from exc

        @router.post("/capture/stop", dependencies=[Depends(require_key_dependency)])
        def capture_stop(request: Request) -> dict[str, Any]:
            return _engine(request).stop()

        @router.post("/capture/restart", dependencies=[Depends(require_key_dependency)])
        def capture_restart(request: Request, payload: CaptureRestartRequest) -> dict[str, Any]:
            engine = _engine(request)
            try:
                return engine.restart_capture(payload.interface, payload.bpf_filter)
            except CaptureUnavailable as exc:
                raise HTTPException(
                    status_code=503,
                    detail={"code": "capture_unavailable", "message": str(exc), "platform": platform_capture_notes()},
                ) from exc

        @router.post("/demo/start", dependencies=[Depends(require_key_dependency)])
        def demo_start(request: Request, payload: DemoStartRequest) -> dict[str, Any]:
            engine = _engine(request)
            try:
                return engine.start_demo(payload.path, rate=payload.rate, loop=payload.loop)
            except FileNotFoundError as exc:
                raise HTTPException(status_code=404, detail={"code": "demo_csv_missing", "message": str(exc)}) from exc
            except RuntimeError as exc:
                raise HTTPException(status_code=409, detail={"code": "already_running", "message": str(exc)}) from exc
            except Exception as exc:  # noqa: BLE001
                raise HTTPException(status_code=500, detail={"code": "demo_start_failed", "message": str(exc)}) from exc

        @router.post("/demo/{action}", dependencies=[Depends(require_key_dependency)])
        def demo_action(request: Request, action: Literal["pause", "resume", "restart", "stop"]) -> dict[str, Any]:
            engine = _engine(request)
            if action == "pause":
                return engine.pause_demo()
            if action == "resume":
                return engine.resume_demo()
            if action == "restart":
                return engine.restart_demo()
            return engine.stop()

    if allow_ingest:

        @router.post("/ingest", dependencies=[Depends(require_key_dependency)])
        def ingest(request: Request, payload: IngestRequest) -> dict[str, Any]:
            """Accept events from a sensor that cannot be reached by the dashboard.

            The hosted dashboard is the usual caller's peer: a local sensor pushes
            here over HTTPS when the public deployment cannot pull from it.
            """

            store = _engine(request).store
            inserted = duplicates = rejected = 0
            errors: list[dict[str, Any]] = []
            for index, event in enumerate(payload.events):
                try:
                    flow_uid = str(event.get("flow_id") or "").strip()
                    if not flow_uid:
                        raise ValueError("flow_id is required")
                    source = str(event.get("source") or "live")
                    if source not in {"live", "demo", "pcap"}:
                        raise ValueError("source must be live, demo or pcap")
                    flow = {
                        "flow_id": flow_uid,
                        "source": source,
                        "demo": bool(event.get("demo")),
                        "ts": float(event.get("ts") or time.time()),
                        "start_ts": float(event.get("start_ts") or 0.0),
                        "end_ts": float(event.get("end_ts") or 0.0),
                        "src_ip": event.get("src_ip"),
                        "dst_ip": event.get("dst_ip"),
                        "src_port": int(event.get("src_port") or 0),
                        "dst_port": int(event.get("dst_port") or 0),
                        "protocol": event.get("protocol"),
                        "packet_count": int(event.get("packet_count") or 0),
                        "byte_count": int(event.get("byte_count") or 0),
                        "duration_us": float(event.get("duration_us") or 0.0),
                        "features": event.get("features") or {},
                    }
                    prediction = {
                        "ts": float(event.get("ts") or time.time()),
                        "label": event.get("label"),
                        "is_attack": bool(event.get("is_attack")),
                        "confidence": event.get("confidence"),
                        "proba_attack": event.get("proba_attack"),
                        "status": event.get("status") or "scored",
                        "error": event.get("error"),
                        "latency_ms": event.get("latency_ms"),
                        "end_to_end_ms": event.get("end_to_end_ms"),
                        "batch_size": event.get("batch_size"),
                        "model_name": event.get("model_name"),
                        "model_version": event.get("model_version"),
                        "actual_label": event.get("actual_label"),
                    }
                    alert = build_alert({**flow, "flow_id": flow_uid}, prediction)
                    outcome = store.insert_detection(flow, prediction, alert)
                    if outcome.get("duplicate"):
                        duplicates += 1
                    elif outcome.get("inserted"):
                        inserted += 1
                    else:
                        rejected += 1
                except Exception as exc:  # noqa: BLE001 - per-record isolation
                    rejected += 1
                    errors.append({"index": index, "error": f"{type(exc).__name__}: {exc}"[:300]})
            return {
                "ok": True,
                "received": len(payload.events),
                "inserted": inserted,
                "duplicates": duplicates,
                "rejected": rejected,
                "errors": errors[:50],
                "sensor_id": payload.sensor_id,
            }

    return router


def build_live_ws_router() -> APIRouter:
    router = APIRouter()

    @router.websocket("/ws/live")
    async def live_socket(websocket: WebSocket, api_key: str | None = Query(default=None)) -> None:
        settings: Settings = websocket.app.state.settings
        try:
            require_key(settings, api_key)
        except HTTPException:
            await websocket.close(code=1008)
            return
        engine: LiveEngine | None = getattr(websocket.app.state, "live_engine", None)
        if engine is None:
            await websocket.close(code=1011)
            return
        await websocket.accept()
        subscriber = engine.subscribe()
        try:
            await websocket.send_json({"type": "snapshot", "events": engine.recent_events(50)})
            last_heartbeat = time.time()
            while True:
                try:
                    event = subscriber.get_nowait()
                except queue.Empty:
                    if time.time() - last_heartbeat >= 10:
                        await websocket.send_json({"type": "heartbeat", "ts": time.time()})
                        last_heartbeat = time.time()
                    await asyncio.sleep(0.2)
                    continue
                await websocket.send_json({"type": "event", "event": event})
        except WebSocketDisconnect:
            pass
        except Exception:  # noqa: BLE001 - a dead socket must not leak the subscriber
            log.debug("live websocket closed", exc_info=True)
        finally:
            engine.unsubscribe(subscriber)

    return router


def create_live_app(
    engine: LiveEngine,
    *,
    settings: Settings | None = None,
    allow_controls: bool = True,
    allow_ingest: bool = True,
) -> FastAPI:
    app = FastAPI(title="NDR Live Sensor", version="1.0.0")
    app.state.live_engine = engine
    app.state.settings = settings or Settings()
    app.include_router(build_live_router(allow_controls=allow_controls, allow_ingest=allow_ingest))
    app.include_router(build_live_ws_router())
    return app
