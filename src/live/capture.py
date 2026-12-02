"""Packet capture sources.

Two sources are real:

* :class:`ScapyLiveCapture` -- live interface capture through Scapy/Npcap/libpcap.
* :class:`PcapFileCapture` -- replay an existing pcap through the same pipeline.

Both report failures through ``last_error`` and never claim to be running when
the socket could not be opened. Tests use neither: they submit synthetic
``PacketInfo`` objects directly so no privileged operation is required.
"""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Any, Callable

from src.live.packets import (
    SCAPY_AVAILABLE,
    CaptureUnavailable,
    FilterParseError,
    compile_packet_filter,
    filter_expression_is_safe,
    get_if_list,
    iter_packets_from_pcap,
    platform_capture_notes,
)

log = logging.getLogger(__name__)

PacketCallback = Callable[[Any], None]
ErrorCallback = Callable[[str], None]


class CaptureSource:
    """Common lifecycle for capture sources."""

    kind = "none"

    def __init__(self, on_packet: PacketCallback, on_error: ErrorCallback | None = None) -> None:
        self.on_packet = on_packet
        self.on_error = on_error
        self.last_error: str | None = None
        self.packets = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def _fail(self, message: str) -> None:
        self.last_error = message
        log.error("capture error: %s", message)
        if self.on_error:
            try:
                self.on_error(message)
            except Exception:  # noqa: BLE001 - an error callback must not raise
                log.exception("capture error callback failed")

    def _deliver(self, packet: Any) -> None:
        try:
            self.on_packet(packet)
            self.packets += 1
        except Exception as exc:  # noqa: BLE001 - one bad packet must not stop capture
            self._fail(f"packet callback failed: {type(exc).__name__}: {exc}")

    def start(self) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def stop(self) -> None:  # pragma: no cover - interface
        raise NotImplementedError


class ScapyLiveCapture(CaptureSource):
    """Live capture via ``scapy.sendrecv.AsyncSniffer``."""

    kind = "live"

    def __init__(
        self,
        interface: str,
        *,
        bpf_filter: str | None = "tcp or udp",
        promiscuous: bool = True,
        on_packet: PacketCallback,
        on_error: ErrorCallback | None = None,
    ) -> None:
        super().__init__(on_packet, on_error)
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.promiscuous = promiscuous
        self._sniffer: Any = None
        self._previous_promisc: bool | None = None
        self._userspace_filter: Any = None

    def start(self) -> None:
        if not SCAPY_AVAILABLE:
            raise CaptureUnavailable(
                "scapy is not installed; install it with `python -m pip install scapy`"
            )
        if not self.interface:
            raise CaptureUnavailable("no capture interface was selected")
        if not filter_expression_is_safe(self.bpf_filter):
            raise CaptureUnavailable(
                "the capture filter contains characters outside the accepted allow-list"
            )
        try:
            if get_if_list is not None and self.interface not in get_if_list():
                raise CaptureUnavailable(
                    f"interface {self.interface!r} is not present; available: {', '.join(get_if_list())}"
                )
            from scapy.all import conf  # type: ignore
            from scapy.sendrecv import AsyncSniffer  # type: ignore

            filter_arg = self.bpf_filter or None
            if not bool(getattr(conf, "use_pcap", False)) and filter_arg:
                # Scapy's raw-socket backend cannot attach a libpcap BPF program.
                # Compile the common subset and filter in Python instead of
                # silently returning zero packets.
                try:
                    self._userspace_filter = compile_packet_filter(filter_arg)
                except FilterParseError as exc:
                    raise CaptureUnavailable(
                        f"filter {filter_arg!r} needs libpcap on this host ({exc}); "
                        "install libpcap or use a simple filter such as 'tcp port 443'"
                    ) from exc
                filter_arg = None
                log.warning("libpcap is unavailable; applying %r as a userspace filter", self.bpf_filter)
            self._previous_promisc = bool(getattr(conf, "promisc", False))
            conf.promisc = bool(self.promiscuous)
            self._sniffer = AsyncSniffer(
                iface=self.interface,
                filter=filter_arg,
                prn=self._deliver,
                store=False,
            )
            self._sniffer.start()
            deadline = time.time() + 2.0
            while time.time() < deadline:
                exception = getattr(self._sniffer, "exception", None)
                if exception is not None:
                    raise CaptureUnavailable(
                        f"capture failed on {self.interface}: {type(exception).__name__}: {exception}"
                    )
                if getattr(self._sniffer, "running", False):
                    return
                time.sleep(0.05)
            exception = getattr(self._sniffer, "exception", None)
            if exception is not None:
                raise CaptureUnavailable(
                    f"capture failed on {self.interface}: {type(exception).__name__}: {exception}"
                )
            raise CaptureUnavailable(
                f"capture did not start on {self.interface}; "
                + "; ".join(platform_capture_notes().get("install", []))
            )
        except CaptureUnavailable:
            self._restore_promisc()
            raise
        except PermissionError as exc:
            self._restore_promisc()
            raise CaptureUnavailable(
                f"permission denied opening {self.interface}: {exc}. "
                + "; ".join(platform_capture_notes().get("install", []))
            ) from exc
        except Exception as exc:  # noqa: BLE001 - converted to an operator message
            self._restore_promisc()
            raise CaptureUnavailable(
                f"capture failed on {self.interface}: {type(exc).__name__}: {exc}"
            ) from exc

    def _deliver(self, packet: Any) -> None:
        if self._userspace_filter is not None:
            try:
                if not self._userspace_filter(packet):
                    return
            except Exception as exc:  # noqa: BLE001 - a filter bug must not stop capture
                self._fail(f"userspace filter failed: {type(exc).__name__}: {exc}")
                return
        super()._deliver(packet)

    def _restore_promisc(self) -> None:
        if self._previous_promisc is None:
            return
        try:
            from scapy.all import conf  # type: ignore

            conf.promisc = self._previous_promisc
        except Exception:  # noqa: BLE001
            pass
        self._previous_promisc = None

    def poll_error(self) -> str | None:
        exception = getattr(self._sniffer, "exception", None)
        if exception is not None:
            return f"{type(exception).__name__}: {exception}"
        return self.last_error

    def stop(self) -> None:
        self._stop.set()
        sniffer = self._sniffer
        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception:  # noqa: BLE001 - stopping is best effort
                log.debug("sniffer stop raised", exc_info=True)
        self._sniffer = None
        self._userspace_filter = None
        self._restore_promisc()


class PcapFileCapture(CaptureSource):
    """Offline replay of a pcap file through the same packet parser."""

    kind = "pcap"

    def __init__(
        self,
        path: str | Path,
        *,
        loop: bool = False,
        rate: float | None = None,
        on_packet: PacketCallback,
        on_error: ErrorCallback | None = None,
    ) -> None:
        super().__init__(on_packet, on_error)
        self.path = Path(path)
        self.loop = loop
        self.rate = rate

    def start(self) -> None:
        if not self.path.is_file():
            raise CaptureUnavailable(f"pcap file not found: {self.path}")
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="pcap-capture", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            while not self._stop.is_set():
                for packet in iter_packets_from_pcap(str(self.path)):
                    if self._stop.is_set():
                        return
                    self._deliver(packet)
                    if self.rate and self.rate > 0:
                        time.sleep(1.0 / self.rate)
                if not self.loop:
                    return
        except Exception as exc:  # noqa: BLE001 - reported to the engine
            self._fail(f"pcap replay failed: {type(exc).__name__}: {exc}")

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
