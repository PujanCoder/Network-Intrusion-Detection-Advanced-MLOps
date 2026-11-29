#!/usr/bin/env python3
"""Zeek sensor agent: tail Zeek logs on the sensor host and push them to the NDR API.

The hosted deployment cannot read your network's logs, so this agent runs where
Zeek runs, tails the logs Zeek writes, and posts records to::

    POST {url}/api/v1/zeek/sensors/heartbeat     (liveness, every --heartbeat)
    POST {url}/api/v1/zeek/ingest/records        (raw Zeek JSON records)

Both calls use ``X-API-Key``; the key is read from ``$NDR_API_KEY`` (or
``--api-key``) and never written to the API URL, the state file or disk.

The agent keeps a byte offset per log file plus the file's inode, so a restart
resumes where it stopped, and a Zeek log rotation (new inode) restarts that file
from the beginning instead of skipping the first records of the new file.

Typical use on the sensor machine::

    export NDR_API_KEY=...            # the key the Render service uses
    python scripts/zeek_forward.py \\
        --url https://network-intrusion-detection-advanced.onrender.com \\
        --log-dir /opt/zeek/logs/current \\
        --follow

Verify connectivity and payload compatibility without writing anything::

    python scripts/zeek_forward.py --url https://... --log-dir /opt/zeek/logs/current --self-test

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

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.realtime.zeek_parser import ZeekLogParser  # noqa: E402

logger = logging.getLogger("zeek-forward")

AGENT_VERSION = "ndr-sensor/2.0"
DEFAULT_BATCH = 200
DEFAULT_LOG_TYPES = ("conn",)
RECORDS_PATH = "/api/v1/zeek/ingest/records"
HEARTBEAT_PATH = "/api/v1/zeek/sensors/heartbeat"
RETRY_STATUSES = {429, 500, 502, 503, 504}


class ApiError(RuntimeError):
    """The API answered, but not with success."""

    def __init__(self, status: int, body: str, *, fatal: bool):
        super().__init__(f"HTTP {status}: {body[:400]}")
        self.status = status
        self.body = body
        self.fatal = fatal


# ------------------------------------------------------------------- transport


def _context(insecure: bool) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _post(url: str, api_key: str, path: str, payload: dict, *, insecure: bool, timeout: float = 30.0) -> dict:
    request = urllib.request.Request(
        url.rstrip("/") + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-API-Key": api_key,
            "User-Agent": AGENT_VERSION,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=_context(insecure)) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", "replace")
        # 401/403/404 mean "this agent or this URL is wrong"; retrying cannot fix it.
        raise ApiError(error.code, body, fatal=error.code in (400, 401, 403, 404, 405, 422)) from None


def _post_with_retry(url, api_key, path, payload, *, insecure: bool, attempts: int = 4, base_delay: float = 1.0) -> dict:
    for attempt in range(1, attempts + 1):
        try:
            return _post(url, api_key, path, payload, insecure=insecure)
        except ApiError as error:
            if error.fatal or attempt == attempts:
                raise
            delay = base_delay * (2 ** (attempt - 1))
            logger.warning("API returned %s, retrying in %.0fs (%d/%d)", error.status, delay, attempt, attempts)
            time.sleep(delay)
        except (urllib.error.URLError, TimeoutError, ssl.SSLError) as error:
            reason = getattr(error, "reason", error)
            if attempt == attempts:
                raise ApiError(0, f"network error: {reason}", fatal=False) from error
            delay = base_delay * (2 ** (attempt - 1))
            logger.warning("cannot reach %s (%s), retrying in %.0fs (%d/%d)", url, reason, delay, attempt, attempts)
            time.sleep(delay)
    raise ApiError(0, "unreachable", fatal=False)


def heartbeat(url: str, api_key: str, *, sensor_id: str, log_paths: list[str], state: str, insecure: bool) -> dict:
    payload = {
        "sensor_id": sensor_id,
        "hostname": socket.gethostname(),
        "agent_version": AGENT_VERSION,
        "log_paths": log_paths[:20],
        "state": state,
    }
    return _post_with_retry(url, api_key, HEARTBEAT_PATH, payload, insecure=insecure)


# ------------------------------------------------------------------ log tailing


def _read_batch(handle, parser: ZeekLogParser, source: str, limit: int) -> list[dict]:
    """Read complete lines from the current offset, stopping at a partial line."""

    records: list[dict] = []
    while len(records) < limit:
        position = handle.tell()
        line = handle.readline()
        if not line:
            handle.seek(position)
            break
        if not line.endswith("\n"):
            # Partial write from Zeek: rewind and retry on the next pass.
            handle.seek(position)
            break
        stripped = line.strip()
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                logger.warning("skipping malformed JSON line in %s: %.120s", source, stripped)
                parsed = None
            record = parsed if isinstance(parsed, dict) else None
        elif stripped.startswith("#"):
            parser.parse_line(source, line)  # keeps the TSV #fields header state
            record = None
        else:
            record = parser.parse_line(source, line)
        if record is not None:
            records.append(record)
    return records


def _load_state(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        logger.warning("ignoring unreadable state file %s", path)
        return {}


def _save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    tmp.replace(path)


def _resume_offset(entry: dict, stat: os.stat_result, name: str) -> int:
    """Offset to read from, accounting for truncation and rotation.

    Zeek rotates ``conn.log`` by moving the live file and creating a new one; the
    inode changes and the previous offset is meaningless. Truncation (size below
    the stored offset) is treated the same way.
    """

    offset = int(entry.get("offset", 0))
    inode = entry.get("inode")
    current_inode = str(stat.st_ino)
    if inode and inode != current_inode:
        logger.info("%s was rotated (inode %s -> %s); reading from the start", name, inode, current_inode)
        return 0
    if offset > stat.st_size:
        logger.info("%s shrank (%d -> %d bytes); reading from the start", name, offset, stat.st_size)
        return 0
    return offset


def _log_type_for(path: Path, default: str) -> str:
    name = path.name.lower()
    for candidate in ("conn", "dns", "http", "ssl", "files", "notice"):
        if name.startswith(candidate):
            return candidate
    return default


def collect_logs(args: argparse.Namespace) -> list[Path]:
    if args.log_dir:
        directory = Path(args.log_dir).expanduser()
        if not directory.is_dir():
            raise SystemExit(f"log directory not found: {directory}")
        wanted = [t.strip() for t in args.log_types.split(",") if t.strip()]
        paths = sorted(p for t in wanted for p in directory.glob(f"{t}*.log") if p.is_file())
        if not paths:
            raise SystemExit(f"no Zeek logs matching {wanted} in {directory}")
        return paths
    path = Path(args.log).expanduser()
    if not path.exists():
        raise SystemExit(f"log file not found: {path}")
    return [path]


def forward_once(args: argparse.Namespace, api_key: str) -> dict:
    state_path = Path(args.state).expanduser()
    state = _load_state(state_path)
    files = state.setdefault("files", {})
    totals = {"sent": 0, "inserted": 0, "duplicate": 0, "scored": 0, "unclassified": 0, "rejected": 0}

    for log_path in collect_logs(args):
        log_type = _log_type_for(log_path, args.log_type)
        key = str(log_path.resolve())
        stat = log_path.stat()
        offset = _resume_offset(files.get(key, {}), stat, log_path.name)

        parser = ZeekLogParser()
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            handle.seek(offset)
            while True:
                records = _read_batch(handle, parser, f"{log_type}.log", args.batch)
                if not records:
                    break
                result = _post_with_retry(
                    args.url,
                    api_key,
                    RECORDS_PATH,
                    {
                        "sensor_id": args.sensor_id,
                        "log_type": log_type,
                        "records": records,
                        "dry_run": bool(args.dry_run),
                    },
                    insecure=args.insecure,
                )
                totals["sent"] += int(result.get("received", len(records)) or 0)
                for field in ("inserted", "duplicate", "scored", "unclassified", "rejected"):
                    totals[field] += int(result.get(field, 0) or 0)
                if result.get("errors"):
                    for item in result["errors"][:5]:
                        logger.warning("record %s rejected (%s): %s", item.get("index"), item.get("kind"), item.get("error"))
                logger.info(
                    "%s: sent %d inserted=%s duplicates=%s scored=%s unclassified=%s rejected=%s (%.1f ms)",
                    log_path.name,
                    len(records),
                    result.get("inserted"),
                    result.get("duplicate"),
                    result.get("scored"),
                    result.get("unclassified"),
                    result.get("rejected"),
                    float(result.get("duration_ms") or 0.0),
                )
                if args.dry_run:
                    # Offsets are not advanced: a dry run must not consume data.
                    continue
                files[key] = {"offset": handle.tell(), "inode": str(stat.st_ino), "log_type": log_type}
                _save_state(state_path, state)

        if args.dry_run:
            files.pop(key, None)

    return totals


def self_test(args: argparse.Namespace, api_key: str) -> int:
    """Prove the whole path: heartbeat, then validate+score one real record dry-run."""

    files = collect_logs(args)
    logger.info("self-test target: %s", args.url)
    beat = heartbeat(
        args.url,
        api_key,
        sensor_id=args.sensor_id,
        log_paths=[str(p) for p in files],
        state=f"self-test from {socket.gethostname()}",
        insecure=args.insecure,
    )
    logger.info(
        "heartbeat accepted: sensor=%s heartbeats=%s server_stale_after=%ss",
        beat.get("sensor_id"),
        beat.get("heartbeats"),
        (beat.get("server") or {}).get("stale_after_s"),
    )

    log_path = files[0]
    log_type = _log_type_for(log_path, args.log_type)
    parser = ZeekLogParser()
    probe: list[dict] = []
    with log_path.open("r", encoding="utf-8", errors="replace") as handle:
        while not probe:
            probe = _read_batch(handle, parser, f"{log_type}.log", 1)
            if not probe:
                break
    if not probe:
        logger.error("no parseable records in %s: nothing to validate", log_path)
        return 4

    result = _post_with_retry(
        args.url,
        api_key,
        RECORDS_PATH,
        {"sensor_id": args.sensor_id, "log_type": log_type, "records": probe, "dry_run": True},
        insecure=args.insecure,
    )
    logger.info(
        "validation: received=%s inserted=%s scored=%s unclassified=%s rejected=%s",
        result.get("received"),
        result.get("inserted"),
        result.get("scored"),
        result.get("unclassified"),
        result.get("rejected"),
    )
    for item in result.get("errors", []):
        logger.error("record %s rejected (%s): %s", item.get("index"), item.get("kind"), item.get("error"))
    if result.get("rejected"):
        logger.error("self-test FAILED: the deployment cannot process this log type/payload")
        return 5
    logger.info("self-test PASSED: the deployment accepts, normalises and scores your Zeek records")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Forward Zeek logs to a hosted NDR API")
    parser.add_argument("--url", required=True, help="Base URL, e.g. https://ndr.onrender.com")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--log", help="Path to one Zeek log (conn.log, dns.log, ...)")
    source.add_argument("--log-dir", help="Directory of Zeek logs; every --log-types file is tailed")
    parser.add_argument("--log-type", default="conn", help="Log type for --log (default: conn)")
    parser.add_argument(
        "--log-types",
        default=",".join(DEFAULT_LOG_TYPES),
        help="Comma-separated log types to tail with --log-dir (default: conn; conn is the only scored type)",
    )
    parser.add_argument("--sensor-id", default=os.getenv("NDR_SENSOR_ID") or socket.gethostname())
    parser.add_argument("--state", default="~/.ndr-forward-state.json", help="Offset/state file")
    parser.add_argument("--batch", type=int, default=DEFAULT_BATCH, help="Records per request")
    parser.add_argument("--interval", type=float, default=2.0, help="Poll interval in --follow mode")
    parser.add_argument("--heartbeat", type=float, default=30.0, help="Heartbeat interval in seconds (0 disables)")
    parser.add_argument("--follow", action="store_true", help="Keep tailing")
    parser.add_argument("--dry-run", action="store_true", help="Send records with dry_run=true: validated, not stored")
    parser.add_argument("--self-test", action="store_true", help="Heartbeat + validate one record dry-run, then exit")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS verification (lab only)")
    parser.add_argument("--api-key", default=os.getenv("NDR_API_KEY") or os.getenv("IDS_API_KEY"), help="Defaults to $NDR_API_KEY")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    if not args.api_key:
        parser.error("an API key is required: pass --api-key or set NDR_API_KEY")
    if args.dry_run and args.follow:
        parser.error("--dry-run cannot be combined with --follow: a dry run never stores or advances offsets")
    if not args.url.startswith("https://") and not args.insecure:
        parser.error("refusing to send events over plain HTTP; use https:// or --insecure for a lab")

    try:
        if args.self_test:
            return self_test(args, args.api_key)

        last_heartbeat = 0.0
        while True:
            if args.heartbeat and (time.monotonic() - last_heartbeat) >= args.heartbeat:
                try:
                    heartbeat(
                        args.url,
                        args.api_key,
                        sensor_id=args.sensor_id,
                        log_paths=[str(p) for p in collect_logs(args)],
                        state=f"tailing {args.log_dir or args.log}",
                        insecure=args.insecure,
                    )
                    last_heartbeat = time.monotonic()
                except ApiError as error:
                    logger.error("heartbeat rejected: %s", error)
                    if error.fatal:
                        return 2

            summary = forward_once(args, args.api_key)
            if not args.follow:
                logger.info(
                    "forwarded %s records (inserted=%s duplicates=%s scored=%s unclassified=%s rejected=%s)",
                    summary["sent"],
                    summary["inserted"],
                    summary["duplicate"],
                    summary["scored"],
                    summary["unclassified"],
                    summary["rejected"],
                )
                return 0
            if not summary["sent"]:
                logger.debug("no new records")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 0
    except ApiError as error:
        logger.error("API refused the batch: %s", error)
        if error.status in (401, 403):
            logger.error(
                "authentication failure: the deployment rejected this API key. "
                "Confirm NDR_API_KEY matches the Render environment variable."
            )
        elif error.status == 404:
            logger.error(
                "endpoint not found: %s does not expose %s. Deploy the current commit of this repository.",
                args.url,
                RECORDS_PATH,
            )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
