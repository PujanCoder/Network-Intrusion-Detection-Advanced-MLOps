import os
from pathlib import Path

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="IDS_", extra="ignore", populate_by_name=True)

    # The platform secret is called NDR_API_KEY; this app historically used
    # IDS_API_KEY. Accepting both lets one Render secret configure both apps.
    api_key: str = Field(default="", validation_alias=AliasChoices("IDS_API_KEY", "NDR_API_KEY"))
    # Declared for operators who set IDS_MODEL_PATH; src.serving.predictor owns the
    # actual resolution (repository-root relative, env overridable).
    # The deployment blueprints and every guide spell these NDR_*, so both
    # spellings are accepted. A key that is silently ignored is worse than a
    # missing one: render.yaml once pointed the database at the persistent disk
    # with NDR_DB_PATH while this app read IDS_DB_PATH, so state was written to
    # the ephemeral container path and every deploy wiped the console back to 0.
    model_path: Path = Field(
        default=Path("models/best_model.joblib"),
        validation_alias=AliasChoices("IDS_MODEL_PATH", "NDR_MODEL_PATH"),
    )
    preprocessor_path: Path = Field(
        default=Path("models/preprocessor.joblib"),
        validation_alias=AliasChoices("IDS_PREPROCESSOR_PATH", "NDR_PREPROCESSOR_PATH"),
    )
    db_path: Path = Field(
        default=Path("data/ids.db"),
        validation_alias=AliasChoices("IDS_DB_PATH", "NDR_DB_PATH"),
    )

    # Zeek ingestion (Phase 2+)
    zeek_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("IDS_ZEEK_ENABLED", "NDR_ZEEK_ENABLED"),
    )
    zeek_model_path: Path = Field(
        default=Path("models/zeek/zeek_model.joblib"),
        validation_alias=AliasChoices("IDS_ZEEK_MODEL_PATH", "NDR_ZEEK_MODEL_PATH"),
    )
    zeek_log_dir: Path = Field(
        default=Path("data/interim/zeek/current"),
        validation_alias=AliasChoices("IDS_ZEEK_LOG_DIR", "NDR_ZEEK_LOG_DIR"),
    )
    zeek_poll_interval: float = 1.0
    zeek_sensor_id: str = Field(
        default="local-sensor",
        validation_alias=AliasChoices("IDS_ZEEK_SENSOR_ID", "NDR_SENSOR_ID"),
    )
    zeek_log_types: str = "conn,dns,http,ssl,files,notice"
    zeek_retention_days: int = Field(
        default=14,
        validation_alias=AliasChoices("IDS_ZEEK_RETENTION_DAYS", "NDR_RETENTION_DAYS"),
    )
    zeek_pcap_dir: Path = Path("data/raw/pcap")
    zeek_run_dir: Path = Path("data/interim/zeek/runs")
    zeek_bin: str = "zeek"

    # Dashboard session. The token is derived from the API key unless an explicit
    # secret is set; it never leaves the server except as an HttpOnly cookie.
    session_secret: str = Field(default="", validation_alias=AliasChoices("IDS_SESSION_SECRET", "NDR_SESSION_SECRET"))
    session_ttl_s: int = 8 * 3600
    # Secure cookies require HTTPS. Unset means "decide per request" (https or
    # X-Forwarded-Proto: https), which is right for Render and for local uvicorn.
    session_cookie_secure: bool | None = Field(
        default=None, validation_alias=AliasChoices("IDS_SESSION_COOKIE_SECURE", "NDR_SESSION_COOKIE_SECURE")
    )
    session_samesite: str = "lax"

    # React dashboard bundle. Built into the repository checkout so the hosting
    # build command stays unchanged; NDR_FRONTEND_DIST can point elsewhere.
    frontend_dist: Path = Field(
        default=Path("frontend/dist"), validation_alias=AliasChoices("IDS_FRONTEND_DIST", "NDR_FRONTEND_DIST")
    )

    # Dashboard data windows and liveness thresholds.
    metrics_window_s: int = 3600
    rate_window_s: int = 300
    sensor_stale_after_s: int = 300
    max_ws_clients: int = 64
    # Extra origins allowed to open the alert WebSocket, comma separated. The
    # dashboard is same-origin and needs no entry; this exists for a separate
    # front-end host. Browsers attach cookies to cross-site handshakes, so an
    # empty list must mean "same-origin only", never "no check".
    ws_allowed_origins: str = ""
    # Escape hatch for a proxy that rewrites Host. Leave true.
    ws_origin_check: bool = True

    @property
    def api_key_source(self) -> str | None:
        """Environment variable that supplied the API key, if any."""

        for name in ("IDS_API_KEY", "NDR_API_KEY"):
            if os.getenv(name):
                return name
        return None

    @property
    def auth_configured(self) -> bool:
        return bool(self.api_key.strip())
