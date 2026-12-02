#!/usr/bin/env python3
"""Measure the live pipeline on this host without touching a NIC.

Runs a bounded replay of real CICIDS rows through the engine's flow -> features
-> model path (no synthetic packets, no NIC), waits for the requested number of
classified flows, and prints throughput, model latency and process memory. This
is a measurement of *your* host, not a published capacity claim.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.live.config import LiveConfig  # noqa: E402
from src.live.engine import LiveEngine  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure the live NIDS pipeline")
    parser.add_argument("--rows", type=int, default=200, help="flows to classify (default: 200)")
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--queue-size", type=int, default=10_000)
    parser.add_argument("--rate", type=float, default=5000.0, help="demo rows per second")
    parser.add_argument("--db", default=None, help="SQLite path (default: a temporary file)")
    parser.add_argument("--keep-db", action="store_true")
    args = parser.parse_args(argv)

    rows = max(1, args.rows)
    db_path = Path(args.db) if args.db else Path(tempfile.mkdtemp(prefix="ndr-bench-")) / "live.db"
    if not args.keep_db:
        db_path.unlink(missing_ok=True)

    config = LiveConfig(
        db_path=db_path,
        demo_rate=args.rate,
        demo_loop=False,
        batch_size=max(1, args.batch_size),
        queue_size=max(1, args.queue_size),
    )
    engine = LiveEngine(config)
    started = time.perf_counter()
    try:
        engine.start_demo(rate=args.rate, loop=False)
        deadline = time.time() + 120
        while time.time() < deadline:
            if engine.status()["counters"]["flows_completed"] >= rows:
                break
            time.sleep(0.05)
        elapsed = time.perf_counter() - started
        status = engine.status()
        counters = status["counters"]
        summary = engine.store.summary(source="demo")
        result = {
            "requested_flows": rows,
            "completed_flows": counters["flows_completed"],
            "elapsed_s": round(elapsed, 3),
            "flows_per_second": round(counters["flows_completed"] / elapsed, 2) if elapsed else None,
            "prediction_latency_ms": status.get("latency"),
            "avg_latency_ms": summary.get("avg_latency_ms"),
            "queue": status.get("queue"),
            "rss_mb": status.get("rss_mb"),
            "cpu_pct": status.get("cpu_pct"),
            "predictions": counters["predictions"],
            "prediction_errors": counters["prediction_errors"],
            "dropped_flows": counters["dropped_flows"],
            "database": str(db_path),
        }
        print(json.dumps(result, indent=2, default=str))
        if counters["flows_completed"] < rows:
            print(f"benchmark incomplete: {counters['flows_completed']}/{rows}", file=sys.stderr)
            return 3
        return 0
    finally:
        engine.stop()
        engine.close()
        if not args.keep_db:
            for suffix in ("", "-wal", "-shm"):
                Path(str(db_path) + suffix).unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
