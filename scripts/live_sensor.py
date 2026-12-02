#!/usr/bin/env python3
"""Start the live packet-capture sensor and its authenticated API.

Examples
--------
List interfaces and check capture permission without starting anything::

    python scripts/live_sensor.py --list-interfaces
    python scripts/live_sensor.py --probe --interface eth0

Live capture with the API on http://127.0.0.1:8010::

    NDR_API_KEY=change-me python scripts/live_sensor.py --interface eth0 --filter "tcp or udp"

Demonstration replay (no capture permission needed)::

    NDR_API_KEY=change-me python scripts/live_sensor.py --demo --demo-rate 4

Offline pcap through the same pipeline::

    python scripts/live_sensor.py --pcap capture.pcap --no-api
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.live.config import LiveConfig  # noqa: E402
from src.live.engine import LiveEngine  # noqa: E402
from src.live.packets import (  # noqa: E402
    CaptureUnavailable,
    default_interface,
    interfaces_for_ui,
    platform_capture_notes,
    probe_capture_support,
)
from src.live.store import LiveStoreError  # noqa: E402


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="NDR live packet-capture sensor")
    parser.add_argument("--interface", "-i", default=None, help="capture interface (see --list-interfaces)")
    parser.add_argument(
        "--filter", "-f", default=None,
        help="BPF capture filter (default: NDR_LIVE_FILTER or 'tcp or udp')",
    )
    parser.add_argument("--db", default=None, help="SQLite path (default: data/live/live.db)")
    parser.add_argument("--sensor-id", default=None, help="sensor identifier stored on every event")
    parser.add_argument("--host", default=None, help="API bind address (default: NDR_LIVE_API_HOST or 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="API port (default: NDR_LIVE_API_PORT or 8010)")
    parser.add_argument("--no-api", action="store_true", help="run capture without the HTTP API")
    parser.add_argument("--list-interfaces", action="store_true", help="print interfaces as JSON and exit")
    parser.add_argument("--probe", action="store_true", help="try to open a capture socket and exit")
    parser.add_argument("--demo", action="store_true", help="replay a real CICIDS CSV instead of capturing")
    parser.add_argument("--demo-csv", default=None, help="demo CSV (default: app/data/demo_flows.csv)")
    parser.add_argument("--demo-rate", type=float, default=None, help="demo rows per second")
    parser.add_argument("--pcap", default=None, help="replay a pcap file through the packet pipeline")
    parser.add_argument("--loop", action="store_true", help="loop demo/pcap replay")
    parser.add_argument("--idle-timeout", type=float, default=None, help="seconds of silence before a flow is finalised")
    parser.add_argument("--flow-timeout", type=float, default=None, help="absolute flow lifetime in seconds")
    parser.add_argument("--self-test", type=int, default=0, help="run demo until N events, print, and exit")
    parser.add_argument("--log-level", default="INFO")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, str(args.log_level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if args.list_interfaces:
        print(json.dumps({"interfaces": interfaces_for_ui(), "platform": platform_capture_notes()}, indent=2))
        return 0

    if args.probe:
        interface = args.interface or default_interface()
        ok, reason = probe_capture_support(interface)
        print(json.dumps({"interface": interface, "available": ok, "reason": reason, "platform": platform_capture_notes()}, indent=2))
        return 0 if ok else 2

    config = LiveConfig()
    if args.interface:
        config.interface = args.interface
    if args.filter is not None:
        config.bpf_filter = args.filter
    if args.db:
        config.db_path = Path(args.db)
    if args.sensor_id:
        config.sensor_id = args.sensor_id
    if args.idle_timeout is not None:
        config.idle_timeout_s = args.idle_timeout
    if args.flow_timeout is not None:
        config.flow_timeout_s = args.flow_timeout
    if args.demo_csv:
        config.demo_csv = Path(args.demo_csv)
    if args.demo_rate is not None:
        config.demo_rate = args.demo_rate
    config.demo_loop = bool(args.loop or config.demo_loop)

    try:
        engine = LiveEngine(config)
    except LiveStoreError as exc:
        print(f"cannot open the live database: {exc}", file=sys.stderr)
        return 2

    try:
        if args.demo or args.self_test:
            engine.start_demo(config.demo_csv, rate=args.demo_rate, loop=config.demo_loop)
        elif args.pcap:
            engine.start_pcap(args.pcap, loop=args.loop)
        else:
            engine.start_capture(config.interface or default_interface(), config.bpf_filter)
    except CaptureUnavailable as exc:
        print(f"capture unavailable: {exc}", file=sys.stderr)
        print(json.dumps(platform_capture_notes(), indent=2), file=sys.stderr)
        engine.close()
        return 2
    except Exception as exc:  # noqa: BLE001
        print(f"could not start the sensor: {type(exc).__name__}: {exc}", file=sys.stderr)
        engine.close()
        return 2

    if args.self_test:
        deadline = time.time() + 30
        while time.time() < deadline and engine.status()["counters"]["flows_completed"] < args.self_test:
            time.sleep(0.2)
        status = engine.status()
        print(json.dumps(status, indent=2, default=str))
        print(json.dumps(engine.store.summary(source="demo"), indent=2, default=str))
        completed = status["counters"]["flows_completed"]
        engine.stop()
        engine.close()
        if completed < args.self_test:
            print(
                f"self-test incomplete: {completed}/{args.self_test} flows classified within 30 s",
                file=sys.stderr,
            )
            return 3
        return 0

    if args.no_api:
        try:
            while True:
                if args.pcap and not engine.status().get("capture_running"):
                    break
                time.sleep(1)
        except KeyboardInterrupt:
            print("stopping...", file=sys.stderr)
        finally:
            engine.stop()
            engine.close()
        return 0

    try:
        import uvicorn

        from src.live.api import create_live_app
    except ImportError as exc:
        print(f"API dependencies are missing ({exc}); install requirements-pipeline.txt or use --no-api", file=sys.stderr)
        engine.stop()
        engine.close()
        return 2

    app = create_live_app(engine)
    try:
        uvicorn.run(
            app,
            host=args.host or config.api_host,
            port=args.port or config.api_port,
            log_level=str(args.log_level).lower(),
        )
    finally:
        engine.stop()
        engine.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
