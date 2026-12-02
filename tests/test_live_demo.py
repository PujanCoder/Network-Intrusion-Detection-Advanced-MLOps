"""Demonstration replay tests (real CICIDS rows, never live traffic)."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pandas as pd
import pytest

from src.live.demo import DemoReplay, load_demo_rows, row_to_record
from src.live.features import FeatureContractError

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "app" / "data" / "demo_flows.csv"


def wait_for(predicate, timeout: float = 10.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def test_demo_rows_are_real_labelled_cicids_rows():
    rows = load_demo_rows(DEMO)
    assert len(rows) == 600
    labels = {row["actual_label"] for row in rows}
    assert labels == {"BENIGN", "DDoS"}
    assert all(len(row["features"]) == 78 for row in rows)
    assert {row["protocol"] for row in rows} <= {"tcp", "udp"}


def test_demo_record_marks_unavailable_fields_instead_of_fabricating_them():
    row = load_demo_rows(DEMO, max_rows=1)[0]
    record = row_to_record(row, index=1, session_uid="demo-test")
    assert record.source == "demo" and record.demo is True
    assert record.src_ip == "" and record.dst_ip == ""
    assert record.src_port == 0
    assert record.meta["ip_available"] is False
    assert record.meta["src_port_available"] is False
    assert record.meta["protocol_derived"] is True
    assert record.features is not None and len(record.features) == 78


def test_demo_csv_missing_features_is_rejected(tmp_path: Path):
    path = tmp_path / "bad.csv"
    pd.DataFrame({"Destination Port": [80], "Label": ["BENIGN"]}).to_csv(path, index=False)
    with pytest.raises(FeatureContractError):
        load_demo_rows(path)


def test_replay_can_pause_resume_restart_and_stop():
    submitted = []
    lock = threading.Lock()

    def submit(record):
        with lock:
            submitted.append(record)
        return True

    replay = DemoReplay(DEMO, submit, session_uid="demo-test", rate=200.0, loop=True)
    replay.load()
    replay.start()
    assert wait_for(lambda: len(submitted) >= 5)
    replay.pause()
    time.sleep(0.15)
    paused_count = len(submitted)
    time.sleep(0.2)
    assert len(submitted) <= paused_count + 1, "pause must stop advancing rows"
    replay.resume()
    assert wait_for(lambda: len(submitted) >= paused_count + 2)
    replay.restart()
    assert replay.index == 0 or replay.index <= 2
    replay.stop()
    assert replay.running is False
    assert replay.status()["rows_loaded"] == 600
    assert replay.status()["errors"] == 0


def test_non_looping_replay_finishes():
    submitted = []

    def submit(record):
        submitted.append(record)
        return True

    replay = DemoReplay(DEMO, submit, session_uid="demo-test", rate=1000.0, loop=False)
    replay.load()
    replay.start()
    assert wait_for(lambda: not replay.running, timeout=20.0)
    assert len(submitted) == 600


def test_submit_failure_is_counted_not_raised():
    replay = DemoReplay(DEMO, lambda record: False, session_uid="demo-test", rate=1000.0, loop=False)
    replay.load()
    replay.start()
    assert wait_for(lambda: not replay.running, timeout=20.0)
    assert replay.status()["errors"] == 600
