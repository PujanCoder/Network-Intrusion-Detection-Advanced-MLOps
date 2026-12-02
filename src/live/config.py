"""Configuration for the live packet-capture NIDS.

Every value has an environment override so the same code runs from the
Streamlit page, the local sensor CLI and tests. Names are intentionally
``NDR_LIVE_*`` to avoid colliding with the Zeek settings in ``src.serving``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = ROOT / "data" / "live" / "live.db"
DEFAULT_DEMO_CSV = ROOT / "app" / "data" / "demo_flows.csv"
FALLBACK_DEMO_CSV = ROOT / "app" / "data" / "sample_flows.csv"


def _env(name: str, default: str | None = None) -> str | None:
    value = os.getenv(name)
    return value if value not in (None, "") else default


def _env_float(name: str, default: float) -> float:
    try:
        return float(_env(name, str(default)) or default)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)) or default)
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    value = _env(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def api_key_from_env() -> str:
    """The platform key, accepting both names used by the existing apps."""

    return (_env("NDR_API_KEY") or _env("IDS_API_KEY") or "").strip()


@dataclass
class LiveConfig:
    """Tunables for capture, flow assembly, inference and persistence.

    The flow timeouts mirror CICFlowMeter's defaults where it matters for
    feature compatibility (activity 5 s, subflow 1 s, bulk 1 s) and shorten the
    idle timeout to 30 s so a dashboard sees completed flows promptly. Every
    timeout is configurable and recorded in the session row.
    """

    sensor_id: str = field(default_factory=lambda: _env("NDR_LIVE_SENSOR_ID", "local-sensor") or "local-sensor")
    db_path: Path = field(
        default_factory=lambda: Path(_env("NDR_LIVE_DB_PATH", str(DEFAULT_DB_PATH)) or DEFAULT_DB_PATH)
    )
    interface: str | None = field(default_factory=lambda: _env("NDR_LIVE_INTERFACE"))
    bpf_filter: str | None = field(default_factory=lambda: _env("NDR_LIVE_FILTER", "tcp or udp") or "tcp or udp")
    promiscuous: bool = field(default_factory=lambda: _env_bool("NDR_LIVE_PROMISC", True))

    idle_timeout_s: float = field(default_factory=lambda: _env_float("NDR_LIVE_IDLE_TIMEOUT", 30.0))
    flow_timeout_s: float = field(default_factory=lambda: _env_float("NDR_LIVE_FLOW_TIMEOUT", 120.0))
    tcp_close_grace_s: float = field(default_factory=lambda: _env_float("NDR_LIVE_TCP_CLOSE_GRACE", 2.0))
    active_timeout_s: float = field(default_factory=lambda: _env_float("NDR_LIVE_ACTIVE_TIMEOUT", 5.0))
    subflow_timeout_s: float = field(default_factory=lambda: _env_float("NDR_LIVE_SUBFLOW_TIMEOUT", 1.0))
    bulk_timeout_s: float = field(default_factory=lambda: _env_float("NDR_LIVE_BULK_TIMEOUT", 1.0))

    max_flows: int = field(default_factory=lambda: _env_int("NDR_LIVE_MAX_FLOWS", 50_000))
    queue_size: int = field(default_factory=lambda: _env_int("NDR_LIVE_QUEUE_SIZE", 10_000))
    batch_size: int = field(default_factory=lambda: _env_int("NDR_LIVE_BATCH_SIZE", 16))
    sweep_interval_s: float = field(default_factory=lambda: _env_float("NDR_LIVE_SWEEP_INTERVAL", 1.0))
    metrics_interval_s: float = field(default_factory=lambda: _env_float("NDR_LIVE_METRICS_INTERVAL", 5.0))

    retention_days: int = field(default_factory=lambda: _env_int("NDR_LIVE_RETENTION_DAYS", 7))
    max_events_returned: int = field(default_factory=lambda: _env_int("NDR_LIVE_MAX_EVENTS", 500))

    demo_csv: Path = field(
        default_factory=lambda: Path(_env("NDR_LIVE_DEMO_CSV", str(DEFAULT_DEMO_CSV)) or DEFAULT_DEMO_CSV)
    )
    demo_rate: float = field(default_factory=lambda: _env_float("NDR_LIVE_DEMO_RATE", 2.0))
    demo_loop: bool = field(default_factory=lambda: _env_bool("NDR_LIVE_DEMO_LOOP", True))

    api_key: str = field(default_factory=api_key_from_env)
    api_host: str = field(default_factory=lambda: _env("NDR_LIVE_API_HOST", "127.0.0.1") or "127.0.0.1")
    api_port: int = field(default_factory=lambda: _env_int("NDR_LIVE_API_PORT", 8010))

    @property
    def demo_path(self) -> Path:
        """The configured demo file, falling back to the committed 20-row sample."""

        return self.demo_csv if self.demo_csv.is_file() else FALLBACK_DEMO_CSV

    def as_dict(self) -> dict[str, object]:
        """Serialisable configuration recorded on each capture session."""

        return {
            "sensor_id": self.sensor_id,
            "interface": self.interface,
            "bpf_filter": self.bpf_filter,
            "promiscuous": self.promiscuous,
            "idle_timeout_s": self.idle_timeout_s,
            "flow_timeout_s": self.flow_timeout_s,
            "tcp_close_grace_s": self.tcp_close_grace_s,
            "active_timeout_s": self.active_timeout_s,
            "subflow_timeout_s": self.subflow_timeout_s,
            "bulk_timeout_s": self.bulk_timeout_s,
            "max_flows": self.max_flows,
            "queue_size": self.queue_size,
            "retention_days": self.retention_days,
        }
