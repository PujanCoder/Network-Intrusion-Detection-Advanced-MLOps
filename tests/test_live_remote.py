"""Remote sensor client security and error tests (no network access)."""

from __future__ import annotations

import pytest

from src.live.remote import RemoteSensorClient, RemoteSensorError


def test_plain_http_to_a_remote_host_is_refused():
    with pytest.raises(RemoteSensorError):
        RemoteSensorClient("http://sensor.example.com", "key")
    client = RemoteSensorClient("http://sensor.example.com", "key", allow_insecure=True)
    assert client.configured is True


def test_loopback_http_is_allowed_for_local_development():
    client = RemoteSensorClient("http://127.0.0.1:8010", "key")
    assert client.configured is True


def test_invalid_url_and_missing_key_are_explicit():
    with pytest.raises(RemoteSensorError):
        RemoteSensorClient("not-a-url", "key")
    client = RemoteSensorClient("https://sensor.example.com", "")
    assert client.configured is False
    with pytest.raises(RemoteSensorError) as exc:
        client.status()
    assert exc.value.code == "missing_key"


def test_unreachable_sensor_returns_a_typed_error():
    client = RemoteSensorClient("http://127.0.0.1:9", "key", timeout=0.2)
    with pytest.raises(RemoteSensorError):
        client.status()
