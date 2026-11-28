"""Every environment variable a deployment blueprint sets must reach Settings.

This is a regression guard for a bug that reached production twice: the blueprint
pointed the SQLite file at the mounted disk with ``NDR_DB_PATH`` while
``src.serving`` read ``IDS_DB_PATH``, so state was written to the ephemeral
container path and each deploy wiped the console back to zeros. Nothing warned —
an unrecognised key is silently ignored.

The tests read the real blueprint files and the real ``Settings`` model.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import AliasChoices

from src.serving.config import Settings

ROOT = Path(__file__).resolve().parents[1]
BLUEPRINTS = (ROOT / "render.yaml", ROOT / "deploy/render.serving.yaml")

# Injected by the platform, not consumed by the application.
PLATFORM_KEYS = {
    "PORT",
    "PYTHON_VERSION",
    "PYTHONUNBUFFERED",
    "RENDER",
    "RENDER_SERVICE_NAME",
    "RENDER_EXTERNAL_HOSTNAME",
    "RENDER_GIT_COMMIT",
    "RENDER_GIT_BRANCH",
    "RENDER_INSTANCE_ID",
}
# Read by the build scripts (fetch/verify artefacts), not by the running app.
BUILD_KEYS = {"DAGSHUB_USER_TOKEN", "DAGSHUB_USERNAME", "MODEL_ARTIFACTS_URL", "MODEL_ARTIFACTS_TOKEN"}


def accepted_env_names() -> set[str]:
    names: set[str] = set()
    for field_name, field in Settings.model_fields.items():
        alias = field.validation_alias
        if isinstance(alias, AliasChoices):
            names.update(item for item in alias.choices if isinstance(item, str))
        else:
            names.add(f"IDS_{field_name.upper()}")
    return names


def blueprint_keys() -> list[tuple[str, str]]:
    keys = []
    for path in BLUEPRINTS:
        blueprint = yaml.safe_load(path.read_text(encoding="utf-8"))
        for service in blueprint["services"]:
            for entry in service.get("envVars", []):
                keys.append((path.name, entry["key"]))
    return keys


def test_every_blueprint_key_is_read_by_the_application() -> None:
    accepted = accepted_env_names()
    ignored = [
        (blueprint, key)
        for blueprint, key in blueprint_keys()
        if key not in accepted and key not in PLATFORM_KEYS and key not in BUILD_KEYS
    ]
    assert ignored == [], f"blueprint keys no code reads: {ignored}"


@pytest.mark.parametrize(
    ("env", "attr", "value", "expected"),
    [
        ("NDR_DB_PATH", "db_path", "/var/data/ndr.db", Path("/var/data/ndr.db")),
        ("IDS_DB_PATH", "db_path", "/tmp/ids.db", Path("/tmp/ids.db")),
        ("NDR_ZEEK_LOG_DIR", "zeek_log_dir", "/var/data/zeek", Path("/var/data/zeek")),
        ("NDR_ZEEK_ENABLED", "zeek_enabled", "true", True),
        ("NDR_RETENTION_DAYS", "zeek_retention_days", "30", 30),
        ("NDR_SENSOR_ID", "zeek_sensor_id", "edge-zeek-01", "edge-zeek-01"),
        ("NDR_MODEL_PATH", "model_path", "/app/models/best_model.joblib", Path("/app/models/best_model.joblib")),
    ],
)
def test_documented_names_are_honoured(monkeypatch, env, attr, value, expected) -> None:
    monkeypatch.setenv(env, value)
    assert getattr(Settings(), attr) == expected


def test_ids_spelling_wins_when_both_are_set(monkeypatch) -> None:
    monkeypatch.setenv("IDS_DB_PATH", "/tmp/ids.db")
    monkeypatch.setenv("NDR_DB_PATH", "/var/data/ndr.db")
    assert Settings().db_path == Path("/tmp/ids.db")


def test_defaults_are_unchanged(monkeypatch) -> None:
    for key in (
        "NDR_DB_PATH",
        "IDS_DB_PATH",
        "NDR_ZEEK_LOG_DIR",
        "IDS_ZEEK_LOG_DIR",
        "NDR_RETENTION_DAYS",
        "IDS_ZEEK_RETENTION_DAYS",
        "NDR_SENSOR_ID",
        "IDS_ZEEK_SENSOR_ID",
    ):
        monkeypatch.delenv(key, raising=False)
    settings = Settings()
    assert settings.db_path == Path("data/ids.db")
    assert settings.zeek_retention_days == 14
    assert settings.zeek_enabled is False
    assert settings.zeek_sensor_id == "local-sensor"


def test_the_blueprint_points_state_at_the_persistent_disk() -> None:
    blueprint = yaml.safe_load((ROOT / "render.yaml").read_text(encoding="utf-8"))
    service = blueprint["services"][0]
    keys = {entry["key"]: entry.get("value") for entry in service["envVars"]}
    assert keys["NDR_DB_PATH"].startswith(service["disk"]["mountPath"])


def test_web_the_app_probes_is_the_one_it_serves() -> None:
    """render.yaml's health check must match a route the app defines."""

    blueprint = yaml.safe_load((ROOT / "render.yaml").read_text(encoding="utf-8"))
    service = blueprint["services"][0]
    assert service["healthCheckPath"] == "/api/v1/health"

    from fastapi.testclient import TestClient

    from src.serving.app import create_app

    client = TestClient(create_app())
    response = client.get(service["healthCheckPath"])
    assert response.status_code == 200
