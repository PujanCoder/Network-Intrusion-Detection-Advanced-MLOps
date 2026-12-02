"""Streamlit live-page wiring and display-format tests."""

from __future__ import annotations

import io
import wave

import pandas as pd
import pytest

from app.services import live_service


def test_live_page_renders_without_starting_capture():
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_string("import app.views.live as view\nview.render()\n", default_timeout=180)
    app.run()
    assert not app.exception, [e.value for e in app.exception]
    labels = [button.label for button in app.button]
    assert "Start capture" in labels
    assert "Stop capture" in labels
    assert "Start demo" in labels
    infos = [item.value for item in app.info]
    assert any("No new network events received" in value for value in infos)


def test_event_frame_has_the_requested_columns():
    frame = live_service.event_frame(
        [
            {
                "ts": 1_700_000_000.0,
                "src_ip": "10.0.0.5",
                "dst_ip": "93.184.216.34",
                "protocol": "tcp",
                "src_port": 50000,
                "dst_port": 80,
                "label": "DDoS",
                "is_attack": True,
                "confidence": 0.99,
                "status": "scored",
                "severity": "CRITICAL",
                "latency_ms": 3.2,
            }
        ]
    )
    assert list(frame.columns) == [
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
    assert frame.iloc[0]["Status"] == "ATTACK"
    assert frame.iloc[0]["Prediction"] == "DDoS"


def test_event_frame_handles_demo_rows_without_ips():
    frame = live_service.event_frame(
        [
            {
                "ts": 1_700_000_000.0,
                "src_ip": None,
                "dst_ip": None,
                "src_port": 0,
                "dst_port": 80,
                "protocol": "tcp",
                "label": "BENIGN",
                "is_attack": False,
                "confidence": 1.0,
                "status": "scored",
            }
        ]
    )
    assert frame.iloc[0]["Source IP"] == "—"
    assert frame.iloc[0]["Source Port"] == "—"


def test_alert_frame_and_empty_frames():
    assert live_service.alert_frame([]).empty
    frame = live_service.alert_frame(
        [
            {
                "id": 1,
                "ts": 1_700_000_000.0,
                "severity": "CRITICAL",
                "label": "DDoS",
                "confidence": 0.99,
                "src_ip": "10.0.0.5",
                "dst_ip": "10.0.0.6",
                "dst_port": 80,
                "acknowledged": 0,
                "message": "test",
            }
        ]
    )
    assert frame.iloc[0]["Acknowledged"] == "no"
    assert frame.iloc[0]["Severity"] == "CRITICAL"


def test_beep_is_a_valid_wav_without_external_assets():
    payload = live_service.beep_wav()
    assert payload[:4] == b"RIFF"
    with wave.open(io.BytesIO(payload), "rb") as handle:
        assert handle.getnchannels() == 1
        assert handle.getframerate() == 16_000
        assert handle.getnframes() > 0


def test_local_engine_is_created_once():
    engine, note = live_service.local_engine()
    assert engine is not None, note
    again, _ = live_service.local_engine()
    assert again is engine


def test_format_helpers_are_explicit_about_unknowns():
    assert live_service.format_uptime(None) == "—"
    assert live_service.format_uptime(3661) == "1h 1m"
    assert live_service.format_bytes(1536) == "1.5 KB"
    assert live_service.format_ms(None) == "—"
    assert live_service.format_pct(0.5) == "50%"
