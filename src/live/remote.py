"""Authenticated client for a remote live sensor.

The public Streamlit deployment cannot see a visitor's network. It either runs
the demo replay itself or reads from a sensor endpoint that the operator
configured. This client is server-side only: the API key never enters the
browser bundle. HTTPS is required except for loopback addresses (or an explicit
``allow_insecure`` opt-in for a lab).
"""

from __future__ import annotations

import json
import logging
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 6.0


class RemoteSensorError(RuntimeError):
    def __init__(self, message: str, *, status: int | None = None, code: str | None = None) -> None:
        self.status = status
        self.code = code
        super().__init__(message)


def _is_loopback(url: str) -> bool:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}


class RemoteSensorClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        allow_insecure: bool = False,
        verify_tls: bool = True,
    ) -> None:
        base_url = (base_url or "").strip().rstrip("/")
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise RemoteSensorError("sensor URL must be an absolute http(s) URL")
        if parsed.scheme == "http" and not _is_loopback(base_url) and not allow_insecure:
            raise RemoteSensorError(
                "refusing plain HTTP to a non-loopback sensor; use HTTPS or set "
                "NDR_SENSOR_ALLOW_INSECURE=1 for a lab only"
            )
        self.base_url = base_url
        self._api_key = api_key.strip()
        self.timeout = timeout
        self.verify_tls = verify_tls
        self._context: ssl.SSLContext | None = None
        if verify_tls:
            self._context = ssl.create_default_context()
        else:
            self._context = ssl._create_unverified_context()  # noqa: SLF001 - explicit opt-in

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self._api_key)

    def _request(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        method: str = "GET",
        body: dict[str, Any] | None = None,
    ) -> Any:
        if not self._api_key:
            raise RemoteSensorError("no sensor API key is configured", status=401, code="missing_key")
        url = f"{self.base_url}{path}"
        if params:
            clean = {key: value for key, value in params.items() if value is not None}
            if clean:
                url = f"{url}?{urllib.parse.urlencode(clean)}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={
                "X-API-Key": self._api_key,
                "Accept": "application/json",
                "Content-Type": "application/json",
                "User-Agent": "ndr-live-dashboard/1.0",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout, context=self._context) as response:
                payload = response.read()
                return json.loads(payload) if payload else None
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", "replace")[:300]
            except Exception:  # noqa: BLE001
                pass
            code = None
            try:
                code = json.loads(detail).get("detail", {}).get("code")
            except Exception:  # noqa: BLE001
                pass
            raise RemoteSensorError(
                f"sensor returned HTTP {exc.code}" + (f": {detail}" if detail else ""),
                status=exc.code,
                code=code,
            ) from exc
        except urllib.error.URLError as exc:
            raise RemoteSensorError(f"sensor is unreachable: {exc.reason}") from exc
        except TimeoutError as exc:
            raise RemoteSensorError("sensor request timed out") from exc
        except json.JSONDecodeError as exc:
            raise RemoteSensorError("sensor returned a non-JSON response") from exc

    def health(self) -> dict[str, Any]:
        # Health is public on the sensor API, so a failed key must not hide it.
        url = f"{self.base_url}/api/v1/live/health"
        try:
            with urllib.request.urlopen(url, timeout=self.timeout, context=self._context) as response:
                return json.loads(response.read())
        except Exception as exc:  # noqa: BLE001
            raise RemoteSensorError(f"sensor health check failed: {type(exc).__name__}: {exc}") from exc

    def status(self) -> dict[str, Any]:
        return self._request("/api/v1/live/status")

    def events(self, **params: Any) -> dict[str, Any]:
        return self._request("/api/v1/live/events", params=params)

    def alerts(self, **params: Any) -> dict[str, Any]:
        return self._request("/api/v1/live/alerts", params=params)

    def metrics(self, **params: Any) -> dict[str, Any]:
        return self._request("/api/v1/live/metrics", params=params)

    def summary(self, **params: Any) -> dict[str, Any]:
        return self._request("/api/v1/live/summary", params=params)

    def sessions(self, limit: int = 20) -> dict[str, Any]:
        return self._request("/api/v1/live/sessions", params={"limit": limit})

    def acknowledge_alert(self, alert_id: int, acknowledged: bool = True) -> dict[str, Any]:
        return self._request(
            f"/api/v1/live/alerts/{int(alert_id)}/ack",
            method="POST",
            body={"acknowledged": bool(acknowledged)},
        )

    def configure(self, idle_timeout_s: float | None = None, flow_timeout_s: float | None = None) -> dict[str, Any]:
        return self._request(
            "/api/v1/live/config",
            method="POST",
            body={"idle_timeout_s": idle_timeout_s, "flow_timeout_s": flow_timeout_s},
        )

    def clear_events(self, source: str | None = None) -> dict[str, Any]:
        return self._request("/api/v1/live/events/clear", method="POST", body={"source": source})

    def start_capture(self, interface: str, bpf_filter: str | None = None) -> dict[str, Any]:
        return self._request(
            "/api/v1/live/capture/start",
            method="POST",
            body={"interface": interface, "bpf_filter": bpf_filter},
        )

    def stop_capture(self) -> dict[str, Any]:
        return self._request("/api/v1/live/capture/stop", method="POST", body={})

    def restart_capture(self, interface: str | None = None, bpf_filter: str | None = None) -> dict[str, Any]:
        return self._request(
            "/api/v1/live/capture/restart",
            method="POST",
            body={"interface": interface, "bpf_filter": bpf_filter},
        )

    def start_demo(self, path: str | None = None, rate: float | None = None, loop: bool | None = None) -> dict[str, Any]:
        return self._request(
            "/api/v1/live/demo/start",
            method="POST",
            body={"path": path, "rate": rate, "loop": loop},
        )

    def demo_action(self, action: str) -> dict[str, Any]:
        if action not in {"pause", "resume", "restart", "stop"}:
            raise ValueError(f"unsupported demo action {action!r}")
        return self._request(f"/api/v1/live/demo/{action}", method="POST", body={})
