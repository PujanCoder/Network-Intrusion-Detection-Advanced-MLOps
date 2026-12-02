"""Bridge between the Streamlit console and the live sensor.

Local mode runs :class:`src.live.engine.LiveEngine` inside the Streamlit server
process. Remote mode talks to a sensor API over HTTPS with an API key held
server-side. Demo mode is the local engine replaying real CICIDS rows.

Nothing here fabricates a metric: a missing engine or a failed request returns
an error string that the page displays.
"""

from __future__ import annotations

import io
import math
import os
import struct
import tempfile
import time
import wave
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from app.services import config

_LIVE_IMPORT_ERROR: str | None = None


@st.cache_resource(show_spinner=False)
def local_engine() -> tuple[Any | None, str | None]:
    """Create (once) the in-process live engine.

    Returns ``(engine, note)``. The note explains a fallback (for example an
    ephemeral database on a read-only deployment) or the failure reason.
    """

    global _LIVE_IMPORT_ERROR
    try:
        from src.live.config import LiveConfig
        from src.live.engine import LiveEngine
        from src.live.store import LiveStoreError
    except Exception as exc:  # noqa: BLE001 - report, never crash the page
        _LIVE_IMPORT_ERROR = f"{type(exc).__name__}: {exc}"
        return None, _LIVE_IMPORT_ERROR

    cfg = LiveConfig()
    cfg.db_path = Path(os.getenv("NDR_LIVE_DB_PATH", str(config.LIVE_DB_PATH)))
    cfg.demo_csv = Path(os.getenv("NDR_LIVE_DEMO_CSV", str(config.DEMO_FLOWS_PATH)))
    try:
        return LiveEngine(cfg), None
    except LiveStoreError as exc:
        fallback = Path(tempfile.gettempdir()) / "ndr-live" / "live.db"
        cfg.db_path = fallback
        try:
            return LiveEngine(cfg), (
                f"The configured database was not writable ({exc}); using the ephemeral "
                f"path {fallback}. History will not survive a restart."
            )
        except Exception as fallback_exc:  # noqa: BLE001
            return None, f"{type(fallback_exc).__name__}: {fallback_exc}"
    except Exception as exc:  # noqa: BLE001
        return None, f"{type(exc).__name__}: {exc}"


def _secret(name: str, default: str = "") -> str:
    value = os.getenv(name)
    if value:
        return value.strip()
    try:
        return str(st.secrets.get(name, default)).strip()
    except Exception:  # noqa: BLE001 - no secrets.toml in local/offline mode
        return default


def remote_settings() -> tuple[str, str, bool]:
    return (
        _secret("NDR_SENSOR_URL"),
        _secret("NDR_SENSOR_KEY"),
        _secret("NDR_SENSOR_ALLOW_INSECURE").lower() in {"1", "true", "yes", "on"},
    )


def make_remote_client(url: str, key: str, allow_insecure: bool = False) -> tuple[Any | None, str | None]:
    if not url or not key:
        return None, "Remote mode needs both a sensor URL and an API key."
    try:
        from src.live.remote import RemoteSensorClient

        return RemoteSensorClient(url, key, allow_insecure=allow_insecure), None
    except Exception as exc:  # noqa: BLE001
        return None, f"{type(exc).__name__}: {exc}"


def source_of(status: dict[str, Any] | None) -> str:
    mode = str((status or {}).get("mode") or "live")
    if mode == "demo":
        return "demo"
    if mode == "pcap":
        return "pcap"
    return "live"


def event_frame(events: list[dict[str, Any]]) -> pd.DataFrame:
    columns = [
        "Timestamp",
        "Source IP",
        "Destination IP",
        "Protocol",
        "Source Port",
        "Destination Port",
        "Prediction",
        "Confidence",
        "Status",
        "Severity",
        "Latency ms",
    ]
    if not events:
        return pd.DataFrame(columns=columns)
    rows = []
    for event in events:
        label = event.get("label") or "UNCLASSIFIED"
        status = event.get("status") or "unknown"
        if event.get("is_attack") and status == "scored":
            status = "ATTACK"
        rows.append(
            {
                "Timestamp": event.get("ts_iso") or format_ts(event.get("ts")),
                "Source IP": event.get("src_ip") or "—",
                "Destination IP": event.get("dst_ip") or "—",
                "Protocol": str(event.get("protocol") or "—").upper(),
                "Source Port": event.get("src_port") if event.get("src_port") else "—",
                "Destination Port": event.get("dst_port") if event.get("dst_port") else "—",
                "Prediction": label,
                "Confidence": (
                    f"{float(event['confidence']):.3f}"
                    if event.get("confidence") is not None
                    else "—"
                ),
                "Status": status,
                "Severity": event.get("severity") or "—",
                "Latency ms": (
                    f"{float(event['latency_ms']):.2f}"
                    if event.get("latency_ms") is not None
                    else "—"
                ),
            }
        )
    return pd.DataFrame(rows, columns=columns)


def alert_frame(alerts: list[dict[str, Any]]) -> pd.DataFrame:
    columns = ["ID", "Timestamp", "Severity", "Label", "Confidence", "Source IP", "Destination", "Acknowledged", "Message"]
    if not alerts:
        return pd.DataFrame(columns=columns)
    rows = []
    for alert in alerts:
        rows.append(
            {
                "ID": alert.get("id"),
                "Timestamp": format_ts(alert.get("ts")),
                "Severity": alert.get("severity") or "—",
                "Label": alert.get("label") or "—",
                "Confidence": (
                    f"{float(alert['confidence']):.3f}" if alert.get("confidence") is not None else "—"
                ),
                "Source IP": alert.get("src_ip") or "—",
                "Destination": (
                    f"{alert.get('dst_ip') or '—'}:{alert.get('dst_port') or '—'}"
                ),
                "Acknowledged": "yes" if alert.get("acknowledged") else "no",
                "Message": alert.get("message") or "",
            }
        )
    return pd.DataFrame(rows, columns=columns)


def format_ts(value: Any) -> str:
    if value in (None, ""):
        return "—"
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(value)))
    except (TypeError, ValueError, OSError):
        return str(value)


def format_uptime(seconds: Any) -> str:
    try:
        total = int(float(seconds))
    except (TypeError, ValueError):
        return "—"
    if total <= 0:
        return "0s"
    days, remainder = divmod(total, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, secs = divmod(remainder, 60)
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def format_bytes(value: Any) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(number) < 1024.0 or unit == "TB":
            return f"{number:,.1f} {unit}" if unit != "B" else f"{int(number):,} B"
        number /= 1024.0
    return f"{number:,.1f} TB"


def format_rate(value: Any, unit: str) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "—"
    return f"{format_bytes(number)}/s" if unit == "bytes" else f"{number:,.1f}/s"


def format_ms(value: Any) -> str:
    try:
        return f"{float(value):.1f} ms"
    except (TypeError, ValueError):
        return "—"


def format_pct(value: Any) -> str:
    try:
        return f"{float(value) * 100:.0f}%"
    except (TypeError, ValueError):
        return "—"


def severity_state(severity: str | None) -> str:
    return {
        "CRITICAL": "bad",
        "HIGH": "attack",
        "MEDIUM": "warn",
        "LOW": "info",
        "INFO": "ok",
        "UNKNOWN": "muted",
    }.get(str(severity or "").upper(), "muted")


def beep_wav(*, frequency: float = 880.0, duration_s: float = 0.18, rate: int = 16_000) -> bytes:
    """A short local tone; no CDN or external asset is involved."""

    frames = int(rate * duration_s)
    amplitude = 0.28
    data = bytearray()
    for index in range(frames):
        envelope = min(1.0, index / max(1, frames * 0.1), (frames - index) / max(1, frames * 0.2))
        sample = int(32767 * amplitude * envelope * math.sin(2 * math.pi * frequency * index / rate))
        data.extend(struct.pack("<h", sample))
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(rate)
        handle.writeframes(bytes(data))
    return buffer.getvalue()


class LocalBackend:
    """Uniform interface over the in-process engine."""

    kind = "local"

    def __init__(self, engine: Any) -> None:
        self.engine = engine

    def status(self) -> dict[str, Any]:
        return self.engine.status()

    def health(self) -> dict[str, Any]:
        status = self.engine.status()
        return {"ok": True, "mode": status.get("mode"), "sensor_id": status.get("sensor_id")}

    def events(self, **params: Any) -> dict[str, Any]:
        store = self.engine.store
        items = store.list_events(**params)
        total = store.count_events(
            source=params.get("source"),
            only_attacks=params.get("only_attacks", False),
            label=params.get("label"),
            start=params.get("start"),
            end=params.get("end"),
            search=params.get("search") or params.get("q"),
        )
        return {"events": items, "total": total}

    def alerts(self, **params: Any) -> dict[str, Any]:
        store = self.engine.store
        items = store.list_alerts(**params)
        total = store.count_alerts(
            source=params.get("source"),
            acknowledged=params.get("acknowledged"),
            severity=params.get("severity"),
            start=params.get("start"),
            end=params.get("end"),
        )
        return {"alerts": items, "total": total}

    def summary(self, **params: Any) -> dict[str, Any]:
        return self.engine.store.summary(**params)

    def metrics(self, **params: Any) -> dict[str, Any]:
        return self.engine.metrics(**params)

    def sessions(self, limit: int = 20) -> dict[str, Any]:
        return {"sessions": self.engine.store.sessions(limit=limit)}

    def acknowledge_alert(self, alert_id: int, acknowledged: bool = True) -> dict[str, Any]:
        changed = self.engine.store.acknowledge_alert(alert_id, acknowledged=acknowledged)
        return {"ok": changed, "alert_id": alert_id}

    def clear_events(self, source: str | None = None) -> dict[str, Any]:
        return {"deleted": self.engine.clear_events(source=source)}

    def configure(self, idle_timeout_s: float | None = None, flow_timeout_s: float | None = None) -> dict[str, Any]:
        return self.engine.configure(idle_timeout_s=idle_timeout_s, flow_timeout_s=flow_timeout_s)

    def start_capture(self, interface: str, bpf_filter: str | None = None) -> dict[str, Any]:
        return self.engine.start_capture(interface, bpf_filter)

    def stop(self) -> dict[str, Any]:
        return self.engine.stop()

    def restart_capture(self, interface: str | None = None, bpf_filter: str | None = None) -> dict[str, Any]:
        return self.engine.restart_capture(interface, bpf_filter)

    def start_demo(self, path: str | None = None, rate: float | None = None, loop: bool | None = None) -> dict[str, Any]:
        return self.engine.start_demo(path, rate=rate, loop=loop)

    def demo_action(self, action: str) -> dict[str, Any]:
        if action == "pause":
            return self.engine.pause_demo()
        if action == "resume":
            return self.engine.resume_demo()
        if action == "restart":
            return self.engine.restart_demo()
        return self.engine.stop()


class RemoteBackend:
    """Uniform interface over an authenticated remote sensor."""

    kind = "remote"

    def __init__(self, client: Any) -> None:
        self.client = client

    def status(self) -> dict[str, Any]:
        return self.client.status()

    def health(self) -> dict[str, Any]:
        return self.client.health()

    def events(self, **params: Any) -> dict[str, Any]:
        return self.client.events(**params)

    def alerts(self, **params: Any) -> dict[str, Any]:
        return self.client.alerts(**params)

    def summary(self, **params: Any) -> dict[str, Any]:
        return self.client.summary(**params)

    def metrics(self, **params: Any) -> dict[str, Any]:
        return self.client.metrics(**params)

    def sessions(self, limit: int = 20) -> dict[str, Any]:
        return self.client.sessions(limit=limit)

    def acknowledge_alert(self, alert_id: int, acknowledged: bool = True) -> dict[str, Any]:
        return self.client.acknowledge_alert(alert_id, acknowledged=acknowledged)

    def clear_events(self, source: str | None = None) -> dict[str, Any]:
        return self.client.clear_events(source=source)

    def configure(self, idle_timeout_s: float | None = None, flow_timeout_s: float | None = None) -> dict[str, Any]:
        return self.client.configure(idle_timeout_s=idle_timeout_s, flow_timeout_s=flow_timeout_s)

    def start_capture(self, interface: str, bpf_filter: str | None = None) -> dict[str, Any]:
        return self.client.start_capture(interface, bpf_filter)

    def stop(self) -> dict[str, Any]:
        return self.client.stop_capture()

    def restart_capture(self, interface: str | None = None, bpf_filter: str | None = None) -> dict[str, Any]:
        return self.client.restart_capture(interface, bpf_filter)

    def start_demo(self, path: str | None = None, rate: float | None = None, loop: bool | None = None) -> dict[str, Any]:
        return self.client.start_demo(path=path, rate=rate, loop=loop)

    def demo_action(self, action: str) -> dict[str, Any]:
        return self.client.demo_action(action)
