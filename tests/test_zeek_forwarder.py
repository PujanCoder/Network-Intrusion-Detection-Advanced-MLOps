"""End-to-end tests for the sensor-side forwarder.

The forwarder is the only component a customer runs on their own network, and
the failure that reached production was silent: it posted to an ingest path the
deployed service did not serve, so every batch was a 404 and the dashboard
stayed empty. These tests run the real script against a real HTTP server that
mimics both API shapes.
"""

from __future__ import annotations

import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

SPEC = importlib.util.spec_from_file_location("zeek_forward", ROOT / "scripts/zeek_forward.py")
zeek_forward = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(zeek_forward)

CONN_LINE = json.dumps(
    {
        "ts": 1729468800.123456,
        "uid": "CFWD000001",
        "id.orig_h": "192.168.1.10",
        "id.orig_p": 54321,
        "id.resp_h": "93.184.216.34",
        "id.resp_p": 443,
        "proto": "tcp",
        "service": "ssl",
        "duration": 1.234,
        "orig_bytes": 321,
        "resp_bytes": 6543,
        "conn_state": "SF",
        "orig_pkts": 10,
        "orig_ip_bytes": 900,
        "resp_pkts": 12,
        "resp_ip_bytes": 7000,
    }
)


class StubServer(HTTPServer):
    """A tiny API that can present either ingest contract."""

    def __init__(self, flavour: str, api_key: str = "test-key"):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.flavour = flavour
        self.api_key = api_key
        self.posts: list[dict] = []
        self.paths: list[str] = []

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class _Handler(BaseHTTPRequestHandler):
    server: StubServer

    def log_message(self, *args):  # keep pytest output clean
        pass

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self.server.paths.append(self.path)
        expected = "/api/v1/health" if self.server.flavour == "unified" else "/api/health"
        if self.path == expected:
            self._send(200, {"status": "ok"})
        else:
            self._send(404, {"detail": "Not Found"})

    def do_POST(self) -> None:
        self.server.paths.append(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length) or b"{}")
        if self.headers.get("X-API-Key") != self.server.api_key:
            self._send(401, {"detail": {"code": "invalid_api_key"}})
            return
        if self.server.flavour == "unified":
            if self.path != "/api/v1/zeek/ingest/records":
                self._send(404, {"detail": "Not Found"})
                return
            self.server.posts.append(payload)
            self._send(
                200,
                {
                    "status": "ok",
                    "sensor_id": payload.get("sensor_id"),
                    "inserted": len(payload["records"]),
                    "duplicate": 0,
                    "scored": len(payload["records"]),
                    "unclassified": 0,
                    "errors": [],
                },
            )
            return
        if self.path != "/api/ingest/zeek":
            self._send(404, {"detail": "Not Found"})
            return
        self.server.posts.append(payload)
        self._send(
            200,
            {
                "inserted": len(payload["records"]),
                "duplicates": 0,
                "predictions": len(payload["records"]),
                "alerts": 0,
                "rejected": 0,
            },
        )


@pytest.fixture()
def servers():
    started: list[StubServer] = []

    def start(flavour: str) -> StubServer:
        server = StubServer(flavour)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        started.append(server)
        return server

    yield start

    for server in started:
        server.shutdown()
        server.server_close()


def write_log(path: Path, *lines: str, trailing_newline: bool = True) -> None:
    text = "\n".join(lines)
    path.write_text(text + ("\n" if trailing_newline else ""), encoding="utf-8")


def run(url: str, log: Path, state: Path, *extra: str, key: str = "test-key") -> int:
    return zeek_forward.main(
        [
            "--url",
            url,
            "--log",
            str(log),
            "--log-type",
            "conn",
            "--sensor-id",
            "edge-test",
            "--state",
            str(state),
            "--insecure",
            "--api-key",
            key,
            *extra,
        ]
    )


def test_detects_the_unified_api_and_pushes(tmp_path, servers) -> None:
    server = servers("unified")
    log = tmp_path / "conn.log"
    write_log(log, CONN_LINE)

    assert run(server.url, log, tmp_path / "state.json") == 0

    assert "/api/v1/health" in server.paths
    assert "/api/ingest/zeek" not in server.paths
    assert len(server.posts) == 1
    payload = server.posts[0]
    assert payload["sensor_id"] == "edge-test"
    assert payload["log_type"] == "conn"
    assert payload["records"][0]["uid"] == "CFWD000001"
    assert payload["records"][0]["id.resp_p"] == 443


def test_detects_the_platform_api_and_pushes(tmp_path, servers) -> None:
    server = servers("platform")
    log = tmp_path / "conn.log"
    write_log(log, CONN_LINE)

    assert run(server.url, log, tmp_path / "state.json") == 0

    assert "/api/health" in server.paths
    assert "/api/v1/zeek/ingest/records" not in server.paths
    assert len(server.posts) == 1


def test_wrong_key_fails_loudly(tmp_path, servers) -> None:
    server = servers("unified")
    log = tmp_path / "conn.log"
    write_log(log, CONN_LINE)

    assert run(server.url, log, tmp_path / "state.json", key="wrong-key") == 2
    assert server.posts == []


def test_explicit_wrong_endpoint_explains_the_mismatch(tmp_path, servers) -> None:
    server = servers("unified")
    log = tmp_path / "conn.log"
    write_log(log, CONN_LINE)

    code = run(
        server.url, log, tmp_path / "state.json", "--endpoint", "/api/v1/zeek/ingest/records"
    )
    assert code == 0  # explicit, correct endpoint works

    code = run(server.url, log, tmp_path / "state2.json", "--endpoint", "/api/ingest/zeek")
    assert code == 4  # 404 is not retried, the message names both paths


def test_offsets_stop_a_file_being_sent_twice(tmp_path, servers) -> None:
    server = servers("unified")
    log = tmp_path / "conn.log"
    state = tmp_path / "state.json"
    write_log(log, CONN_LINE)

    assert run(server.url, log, state) == 0
    assert run(server.url, log, state) == 0
    assert len(server.posts) == 1

    write_log(log, CONN_LINE, CONN_LINE.replace("CFWD000001", "CFWD000002"))
    assert run(server.url, log, state) == 0
    assert len(server.posts) == 2
    assert [record["uid"] for record in server.posts[1]["records"]] == ["CFWD000002"]


def test_shrunk_file_is_replayed_from_the_start(tmp_path, servers) -> None:
    server = servers("unified")
    log = tmp_path / "conn.log"
    state = tmp_path / "state.json"
    write_log(log, CONN_LINE, CONN_LINE.replace("CFWD000001", "CFWD000002"))
    assert run(server.url, log, state) == 0

    write_log(log, CONN_LINE.replace("CFWD000001", "CFWD000003"))  # rotation
    assert run(server.url, log, state) == 0

    assert [record["uid"] for post in server.posts for record in post["records"]] == [
        "CFWD000001",
        "CFWD000002",
        "CFWD000003",
    ]


def test_partial_line_waits_for_its_newline(tmp_path, servers) -> None:
    server = servers("unified")
    log = tmp_path / "conn.log"
    state = tmp_path / "state.json"
    write_log(log, CONN_LINE, trailing_newline=False)

    assert run(server.url, log, state) == 0
    assert server.posts == []

    with log.open("a", encoding="utf-8") as handle:
        handle.write("\n")

    assert run(server.url, log, state) == 0
    assert len(server.posts) == 1


def test_log_directory_picks_up_every_configured_type(tmp_path, servers) -> None:
    server = servers("unified")
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    write_log(log_dir / "conn.log", CONN_LINE)
    write_log(log_dir / "dns.log", CONN_LINE.replace("CFWD000001", "CDNS000001"))

    code = zeek_forward.main(
        [
            "--url",
            server.url,
            "--log-dir",
            str(log_dir),
            "--log-types",
            "conn,dns",
            "--sensor-id",
            "edge-test",
            "--state",
            str(tmp_path / "state.json"),
            "--insecure",
            "--api-key",
            "test-key",
        ]
    )

    assert code == 0
    assert sorted(post["log_type"] for post in server.posts) == ["conn", "dns"]


def test_nothing_to_forward_is_a_clear_error(tmp_path) -> None:
    with pytest.raises(SystemExit):
        zeek_forward.main(
            ["--url", "https://example.invalid", "--api-key", "k", "--state", str(tmp_path / "s")]
        )


def test_plain_http_needs_an_explicit_opt_in(tmp_path) -> None:
    log = tmp_path / "conn.log"
    write_log(log, CONN_LINE)
    with pytest.raises(SystemExit):
        zeek_forward.main(
            ["--url", "http://127.0.0.1:9", "--log", str(log), "--api-key", "k"]
        )


def test_transient_errors_retry_until_interrupted(tmp_path) -> None:
    log = tmp_path / "conn.log"
    write_log(log, CONN_LINE)

    # A closed port raises TransientError; the loop backs off instead of dying,
    # and Ctrl-C during that backoff is a clean exit rather than a traceback.
    def stop_soon(*_args, **_kwargs):
        raise KeyboardInterrupt

    original = zeek_forward.time.sleep
    zeek_forward.time.sleep = stop_soon
    try:
        code = zeek_forward.main(
            [
                "--url",
                "http://127.0.0.1:9",
                "--log",
                str(log),
                "--follow",
                "--insecure",
                "--api-key",
                "test-key",
                "--state",
                str(tmp_path / "state.json"),
            ]
        )
    finally:
        zeek_forward.time.sleep = original

    assert code == 0
