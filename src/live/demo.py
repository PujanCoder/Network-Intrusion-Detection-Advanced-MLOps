"""Demonstration replay of real CICIDS2017 rows.

Demo mode exists so a public Streamlit deployment can show continuous updates
without claiming to see a visitor's network. It replays rows from a real,
labelled CICIDS2017 file, sends them through the same inference/event/alert
path, and marks every row ``source="demo"``. The UI must never mix these rows
with ``source="live"`` rows.

The CICIDS flow CSV does not contain IP addresses or source ports. Those fields
are left empty and the UI shows ``—``; they are not synthesised. Protocol is
derived from the TCP flag counts present in the row and marked as derived.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

import numpy as np
import pandas as pd

from src.live.features import FEATURE_ORDER, FeatureContractError, validate_features
from src.live.flows import FlowRecord

log = logging.getLogger(__name__)


def load_demo_rows(path: str | Path, *, max_rows: int = 20_000) -> list[dict[str, Any]]:
    """Read and validate a CICIDS CSV, returning only complete numeric rows."""

    frame = pd.read_csv(path, skipinitialspace=True, low_memory=False)
    frame.columns = [str(column).replace("\ufeff", "").strip() for column in frame.columns]
    missing = [name for name in FEATURE_ORDER if name not in frame.columns]
    if missing:
        raise FeatureContractError(
            f"demo CSV {path} is missing {len(missing)} model features "
            f"(first: {', '.join(missing[:5])})",
            missing=missing,
        )
    label_column = "Label" if "Label" in frame.columns else None
    frame = frame.head(max(1, int(max_rows))).copy()
    for column in FEATURE_ORDER:
        frame[column] = pd.to_numeric(frame[column], errors="coerce")
    frame = frame.replace([np.inf, -np.inf], np.nan)
    frame = frame.dropna(subset=list(FEATURE_ORDER))
    rows: list[dict[str, Any]] = []
    for _, row in frame.iterrows():
        values = {name: float(row[name]) for name in FEATURE_ORDER}
        tcp_flags = sum(
            float(values.get(name, 0.0))
            for name in ("FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count")
        )
        rows.append(
            {
                "features": values,
                "actual_label": str(row[label_column]) if label_column else None,
                "protocol": "tcp" if tcp_flags > 0 else "udp",
            }
        )
    return rows


def row_to_record(row: dict[str, Any], *, index: int, session_uid: str) -> FlowRecord:
    features = validate_features(row["features"], FEATURE_ORDER)
    fwd_packets = int(features["Total Fwd Packets"])
    bwd_packets = int(features["Total Backward Packets"])
    fwd_bytes = int(features["Total Length of Fwd Packets"])
    bwd_bytes = int(features["Total Length of Bwd Packets"])
    duration_us = float(features["Flow Duration"])
    now = time.time()
    return FlowRecord(
        flow_id=f"demo-{index:07d}-{uuid.uuid4().hex[:10]}",
        protocol=str(row.get("protocol") or "unknown"),
        src_ip="",
        src_port=0,
        dst_ip="",
        dst_port=int(features["Destination Port"]),
        start_ts=now - max(0.0, duration_us / 1_000_000),
        end_ts=now,
        last_seen=now,
        packet_count=fwd_packets + bwd_packets,
        byte_count=fwd_bytes + bwd_bytes,
        fwd_packets=fwd_packets,
        bwd_packets=bwd_packets,
        fwd_bytes=fwd_bytes,
        bwd_bytes=bwd_bytes,
        fwd_payload_bytes=0,
        bwd_payload_bytes=0,
        fwd_header_bytes=int(features["Fwd Header Length"]),
        bwd_header_bytes=int(features["Bwd Header Length"]),
        fwd_lens={"max": features["Fwd Packet Length Max"], "min": features["Fwd Packet Length Min"], "mean": features["Fwd Packet Length Mean"], "std": features["Fwd Packet Length Std"], "variance": 0.0, "count": float(fwd_packets), "total": float(fwd_bytes)},
        bwd_lens={"max": features["Bwd Packet Length Max"], "min": features["Bwd Packet Length Min"], "mean": features["Bwd Packet Length Mean"], "std": features["Bwd Packet Length Std"], "variance": 0.0, "count": float(bwd_packets), "total": float(bwd_bytes)},
        all_lens={"max": features["Max Packet Length"], "min": features["Min Packet Length"], "mean": features["Packet Length Mean"], "std": features["Packet Length Std"], "variance": features["Packet Length Variance"], "count": float(fwd_packets + bwd_packets), "total": float(fwd_bytes + bwd_bytes)},
        fwd_iat={"mean": features["Fwd IAT Mean"], "std": features["Fwd IAT Std"], "max": features["Fwd IAT Max"], "min": features["Fwd IAT Min"], "count": 0.0, "total": 0.0, "variance": 0.0},
        bwd_iat={"mean": features["Bwd IAT Mean"], "std": features["Bwd IAT Std"], "max": features["Bwd IAT Max"], "min": features["Bwd IAT Min"], "count": 0.0, "total": 0.0, "variance": 0.0},
        all_iat={"mean": features["Flow IAT Mean"], "std": features["Flow IAT Std"], "max": features["Flow IAT Max"], "min": features["Flow IAT Min"], "count": 0.0, "total": 0.0, "variance": 0.0},
        fwd_iat_total_us=features["Fwd IAT Total"],
        bwd_iat_total_us=features["Bwd IAT Total"],
        flag_counts={
            "FIN": int(features["FIN Flag Count"]),
            "SYN": int(features["SYN Flag Count"]),
            "RST": int(features["RST Flag Count"]),
            "PSH": int(features["PSH Flag Count"]),
            "ACK": int(features["ACK Flag Count"]),
            "URG": int(features["URG Flag Count"]),
            "CWE": int(features["CWE Flag Count"]),
            "ECE": int(features["ECE Flag Count"]),
        },
        fwd_psh=int(features["Fwd PSH Flags"]),
        bwd_psh=int(features["Bwd PSH Flags"]),
        fwd_urg=int(features["Fwd URG Flags"]),
        bwd_urg=int(features["Bwd URG Flags"]),
        fwd_win_init=int(features["Init_Win_bytes_forward"]),
        bwd_win_init=int(features["Init_Win_bytes_backward"]),
        act_data_pkt_fwd=int(features["act_data_pkt_fwd"]),
        min_seg_size_forward=int(features["min_seg_size_forward"]),
        fwd_bulk={"avg_bytes": features["Fwd Avg Bytes/Bulk"], "avg_packets": features["Fwd Avg Packets/Bulk"], "rate_bytes_s": features["Fwd Avg Bulk Rate"], "count": 0.0, "total_bytes": 0.0, "total_packets": 0.0, "total_duration_us": 0.0},
        bwd_bulk={"avg_bytes": features["Bwd Avg Bytes/Bulk"], "avg_packets": features["Bwd Avg Packets/Bulk"], "rate_bytes_s": features["Bwd Avg Bulk Rate"], "count": 0.0, "total_bytes": 0.0, "total_packets": 0.0, "total_duration_us": 0.0},
        subflows={"count": 1.0, "avg_fwd_packets": features["Subflow Fwd Packets"], "avg_fwd_bytes": features["Subflow Fwd Bytes"], "avg_bwd_packets": features["Subflow Bwd Packets"], "avg_bwd_bytes": features["Subflow Bwd Bytes"]},
        activity={
            "active": {"mean": features["Active Mean"], "std": features["Active Std"], "max": features["Active Max"], "min": features["Active Min"], "count": 1.0, "total": features["Active Mean"], "variance": 0.0},
            "idle": {"mean": features["Idle Mean"], "std": features["Idle Std"], "max": features["Idle Max"], "min": features["Idle Min"], "count": 1.0, "total": features["Idle Mean"], "variance": 0.0},
        },
        is_tcp=str(row.get("protocol")) == "tcp",
        is_udp=str(row.get("protocol")) == "udp",
        source="demo",
        demo=True,
        features=features,
        meta={
            "session_uid": session_uid,
            "actual_label": row.get("actual_label"),
            "dataset": "CICIDS2017",
            "ip_available": False,
            "src_port_available": False,
            "protocol_derived": True,
            "row_index": index,
        },
    )


class DemoReplay:
    """Threaded, pausable replay of real rows through the live engine."""

    def __init__(
        self,
        path: str | Path,
        submit: Callable[[FlowRecord], bool],
        *,
        session_uid: str,
        rate: float = 2.0,
        loop: bool = True,
        max_rows: int = 20_000,
        on_error: Callable[[str], None] | None = None,
    ) -> None:
        self.path = Path(path)
        self.submit = submit
        self.session_uid = session_uid
        self.rate = max(0.1, float(rate))
        self.loop = loop
        self.max_rows = max_rows
        self.on_error = on_error
        self.rows: list[dict[str, Any]] = []
        self.index = 0
        self.sent = 0
        self.errors = 0
        self.last_error: str | None = None
        self.started_at: float | None = None
        self.paused = False
        self._stop = threading.Event()
        self._resume = threading.Event()
        self._resume.set()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def load(self) -> int:
        self.rows = load_demo_rows(self.path, max_rows=self.max_rows)
        if not self.rows:
            raise FeatureContractError(f"demo CSV {self.path} has no complete rows")
        return len(self.rows)

    def start(self) -> None:
        if not self.rows:
            self.load()
        self._stop.clear()
        self._resume.set()
        self.paused = False
        self.started_at = time.time()
        self._thread = threading.Thread(target=self._run, name="demo-replay", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        interval = 1.0 / self.rate
        while not self._stop.is_set():
            if not self._resume.wait(timeout=1.0):
                continue
            with self._lock:
                if self.index >= len(self.rows):
                    if not self.loop:
                        return
                    self.index = 0
                row = self.rows[self.index]
                self.index += 1
            try:
                record = row_to_record(row, index=self.index, session_uid=self.session_uid)
                if not self.submit(record):
                    self.errors += 1
                    self.last_error = "event queue is full; demo row dropped"
                else:
                    self.sent += 1
            except Exception as exc:  # noqa: BLE001 - one row must not stop replay
                self.errors += 1
                self.last_error = f"{type(exc).__name__}: {exc}"
                log.exception("demo row failed")
                if self.on_error:
                    try:
                        self.on_error(self.last_error)
                    except Exception:  # noqa: BLE001
                        pass
            if self._stop.wait(interval):
                return

    def pause(self) -> None:
        self.paused = True
        self._resume.clear()

    def resume(self) -> None:
        self.paused = False
        self._resume.set()

    def restart(self) -> None:
        with self._lock:
            self.index = 0
        if self.running:
            self.resume()
        else:
            self.start()

    def stop(self) -> None:
        self._stop.set()
        self._resume.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def status(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "paused": self.paused,
            "path": str(self.path),
            "rows_loaded": len(self.rows),
            "index": self.index,
            "sent": self.sent,
            "errors": self.errors,
            "last_error": self.last_error,
            "rate": self.rate,
            "loop": self.loop,
            "started_at": self.started_at,
        }
