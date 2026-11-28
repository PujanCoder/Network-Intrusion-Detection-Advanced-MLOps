#!/usr/bin/env python3
"""Forward Zeek logs from a sensor host to a hosted NDR API over HTTPS.

The hosted deployment cannot read logs from your network, so this agent tails
Zeek logs on the sensor host and pushes new records. It keeps a byte offset per
file on disk, so restarts resume where they stopped and nothing is sent twice
(the API also de-duplicates by event uid).

The repository ships two servers with two ingest paths, and the forwarder
detects which one it is talking to:

* ``POST /api/v1/zeek/ingest/records`` — the unified service
  (``src.serving``, the app ``render.yaml`` deploys);
* ``POST /api/ingest/zeek`` — the standalone platform app (``src.api``).

Typical use on the sensor machine::

    export NDR_API_KEY=...            # the same key the service uses
    python scripts/zeek_forward.py \
        --url https://ndr-platform.onrender.com \
        --log-dir /opt/zeek/logs/current \
        --follow

Zeek must write JSON for this to work::

    echo 'redef LogAscii::use_json = T;' >> /opt/zeek/share/zeek/site/local.zeek

TSV logs with a ``#fields`` header are also accepted.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.realtime.zeek_parser import ZeekLogParser  # noqa: E402

logger = logging.getLogger("zeek-forward")

DEFAULT_BATCH = 200
DEFAULT_LOG_TYPES = ("conn", "dns", "http", "ssl")

# Ingest paths. Auto-detection probes the health endpoint of each app, because
# posting to a path the deployment does not serve fails per batch with a 404 and
# leaves the dashboard empty with no other symptom.
ENDPOINTS = {
    "unified": "/api/v1/zeek/ingest/records",
    "platform": "/api/ingest/zeek",
}
HEALTH_PATHS = {
    "unified": "/api/v1/health",
    "platform": "/api/health",
}


class AuthError(RuntimeError):
    """The API rejected our key; retrying cannot help."""


class ApiError(RuntimeError):
    """The API refused this request (4xx that is not about auth)."""


class TransientError(RuntimeError):
    """Network problem or 5xx/429: retry with backoff."""


def _context(insecure: bool) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _open(request: urllib.request.Request, *, insecure: bool, timeout: float):
    try:
        return urllib.request.urlopen(request, timeout=timeout, context=_context(insecure))
    except urllib.error.HTTPError:
        raise
    except (urllib.error.URLError, TimeoutError, socket.timeout) as error:
        reason = getattr(error, "reason", error)
        raise TransientError(f"cannot reach {request.full_url}: {reason}") from error


def detect_endpoint(url: str, *, insecure: bool, timeout: float = 10.0) -> str:
    """Return the ingest path this deployment exposes."""

    failed: list[str] = []
    for name, health in HEALTH_PATHS.items():
        request = urllib.request.Request(url.rstrip("/") + health, method="GET")
        try:
            with _open(request, insecure=insecure, timeout=timeout) as response:
                if response.status == 200:
                    logger.info("detected the %s API (%s)", name, health)
                    return ENDPOINTS[name]
                failed.append(f"{health} -> HTTP {response.status}")
        except urllib.error.HTTPError as error:
            if error.code in (401, 403):
                # Health is public on both apps, so auth here still proves the path exists.
                logger.info("detected the %s API (%s, HTTP %s)", name, health, error.code)
                return ENDPOINTS[name]
            failed.append(f"{health} -> HTTP {error.code}")
    raise ApiError(
        f"{url} does not look like an NDR API: {', '.join(failed) or 'no health endpoint answered'}. "
        "Pass --endpoint explicitly if the service is behind a proxy that rewrites paths."
    )


def _read_batch(handle, parser: ZeekLogParser, source: str, limit: int) -> list[dict]:
    records: list[dict] = []
    while len(records) < limit:
        line = handle.readline()
        if not line:
            break
        if not line.endswith("\n"):
            # A partial line: Zeek is still writing it. Rewind and retry later.
            handle.seek(handle.tell() - len(line))
            break
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        record = parser.parse_line(source, stripped)
        if record is not None:
            records.append(record)
    return records


def _post(
    url: str, endpoint: str, api_key: str, payload: dict, insecure: bool, timeout: float = 30.0
) -> dict:
    request = urllib.request.Request(
        url.rstrip("/") + endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": api_key},
        method="POST",
    )
    try:
        with _open(request, insecure=insecure, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", "replace")[:300]
        if error.code in (401, 403):
            raise AuthError(
                f"{endpoint} rejected the API key ({error.code}): {body} "
                "Check that NDR_API_KEY matches the value on the service."
            ) from error
        if error.code == 503:
            raise ApiError(
                f"{endpoint} is disabled on the service ({error.code}): {body} "
                "Set NDR_API_KEY on the service to enable ingestion."
            ) from error
        if error.code == 404:
            raise ApiError(
                f"{endpoint} does not exist on this deployment ({error.code}). "
                "Use --endpoint /api/v1/zeek/ingest/records (unified service) or "
                "/api/ingest/zeek (standalone platform app)."
            ) from error
        if error.code >= 500 or error.code == 429:
            raise TransientError(f"{endpoint} returned {error.code}: {body}") from error
        raise ApiError(f"{endpoint} returned {error.code}: {body}") from error


def _load_offset(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        logger.warning("Ignoring unreadable state file %s", path)
        return {}


def _save_offset(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    tmp.replace(path)


def _log_type_for(path: Path) -> str:
    return path.name.split(".", 1)[0]


def discover_logs(log_dir: Path, wanted: tuple[str, ...]) -> list[Path]:
    found = []
    for name in wanted:
        candidate = log_dir / f"{name}.log"
        if candidate.exists():
            found.append(candidate)
        else:
            logger.debug("no %s.log in %s", name, log_dir)
    return found


def _summary(result: dict[str, Any]) -> str:
    """Normalise the two response schemas into one line."""

    inserted = result.get("inserted", 0)
    duplicates = result.get("duplicates", result.get("duplicate", 0))
    scored = result.get("predictions", result.get("scored", 0))
    errors = result.get("errors") or []
    text = (
        f"inserted={inserted} duplicates={duplicates} scored={scored} "
        f"unclassified={result.get('unclassified', 0)} alerts={result.get('alerts', 0)}"
    )
    if errors:
        text += f" errors={len(errors)}"
    return text


def forward_file(args: argparse.Namespace, log_path: Path, endpoint: str) -> int:
    state_path = Path(args.state).expanduser()
    state = _load_offset(state_path)
    key = str(log_path.resolve())
    offset = int(state.get(key, 0))
    size = log_path.stat().st_size
    if offset > size:
        logger.warning("%s shrank; restarting from the beginning", log_path.name)
        offset = 0

    parser = ZeekLogParser()
    log_type = args.log_type or _log_type_for(log_path)
    sent = 0
    with log_path.open("r", encoding="utf-8", errors="replace") as handle:
        handle.seek(offset)
        while True:
            records = _read_batch(
                handle, parser, f"remote:{args.sensor_id}:{log_type}.log", args.batch
            )
            if not records:
                break
            result = _post(
                args.url,
                endpoint,
                args.api_key,
                {"sensor_id": args.sensor_id, "log_type": log_type, "records": records},
                args.insecure,
            )
            sent += len(records)
            logger.info("pushed %s %s records: %s", len(records), log_type, _summary(result))
            offset = handle.tell()
            state[key] = offset
            _save_offset(state_path, state)

    return sent


def forward_once(args: argparse.Namespace) -> int:
    endpoint = args.endpoint
    if endpoint == "auto":
        endpoint = detect_endpoint(args.url, insecure=args.insecure)

    logs: list[Path] = [Path(item).expanduser() for item in args.log]
    if args.log_dir:
        logs.extend(discover_logs(Path(args.log_dir).expanduser(), tuple(args.log_types)))

    if not logs:
        raise SystemExit("no Zeek logs to follow: pass --log FILE (repeatable) or --log-dir DIR")

    sent = 0
    for log_path in dict.fromkeys(logs):
        if not log_path.exists():
            logger.warning("log file not found: %s", log_path)
            continue
        sent += forward_file(args, log_path, endpoint)
    return sent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Forward Zeek logs to a hosted NDR API")
    parser.add_argument(
        "--url",
        default=os.getenv("NDR_URL"),
        help="Base URL, e.g. https://ndr.onrender.com (defaults to $NDR_URL)",
    )
    parser.add_argument(
        "--endpoint", default="auto", help="Ingest path, or 'auto' to detect it (default: auto)"
    )
    parser.add_argument(
        "--api-key", default=os.getenv("NDR_API_KEY"), help="Defaults to $NDR_API_KEY"
    )
    parser.add_argument("--log", action="append", default=[], help="Zeek log file (repeatable)")
    parser.add_argument(
        "--log-dir",
        default=os.getenv("NDR_LOG_DIR"),
        help="Directory holding conn.log/dns.log/... (defaults to $NDR_LOG_DIR)",
    )
    parser.add_argument(
        "--log-types",
        default=",".join(DEFAULT_LOG_TYPES),
        help=f"Log types read from --log-dir (default: {','.join(DEFAULT_LOG_TYPES)})",
    )
    parser.add_argument("--log-type", default=None, help="Log type override for --log files")
    parser.add_argument("--sensor-id", default=os.getenv("NDR_SENSOR_ID", "local-zeek"))
    parser.add_argument("--state", default="~/.ndr-forward-state.json", help="Offset state file")
    parser.add_argument("--batch", type=int, default=DEFAULT_BATCH, help="Records per request")
    parser.add_argument("--interval", type=float, default=2.0, help="Poll interval in --follow mode")
    parser.add_argument("--follow", action="store_true", help="Keep tailing the logs")
    parser.add_argument(
        "--insecure", action="store_true", help="Skip TLS verification (testing only)"
    )
    args = parser.parse_args(argv)
    args.log_types = [item.strip() for item in args.log_types.split(",") if item.strip()]

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    if not args.url:
        parser.error("a target is required: pass --url or set NDR_URL")
    if not args.api_key:
        parser.error("an API key is required: pass --api-key or set NDR_API_KEY")
    if not args.url.startswith("https://") and not args.insecure:
        parser.error("refusing to send events over plain HTTP; use https:// or --insecure for a lab")
    if not args.log and not args.log_dir:
        parser.error("nothing to forward: pass --log FILE or --log-dir DIR")

    backoff = args.interval
    try:
        while True:
            try:
                sent = forward_once(args)
                backoff = args.interval
                if not args.follow:
                    logger.info("forwarded %s records", sent)
                    return 0
            except TransientError as error:
                logger.warning("%s; retrying in %.1fs", error, backoff)
                time.sleep(backoff)
                backoff = min(backoff * 2, 60.0)
                continue
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 0
    except AuthError as error:
        logger.error("%s", error)
        return 2
    except ApiError as error:
        logger.error("%s", error)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
