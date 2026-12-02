"""Packet parsing and platform capability discovery.

Scapy is imported lazily: the Streamlit demo and the hosted dashboard must keep
working on a machine where packet capture is impossible (or scapy is not
installed). Nothing here pretends capture works; :func:`probe_capture_support`
returns the real error and the remediation for the current platform.
"""

from __future__ import annotations

import logging
import os
import platform
import re
import socket
import time
from dataclasses import dataclass
from typing import Any, Iterable

log = logging.getLogger(__name__)

SCAPY_IMPORT_ERROR: str | None = None

try:  # pragma: no cover - exercised by the absence test, not the happy path
    from scapy.all import conf, get_if_list  # type: ignore
    from scapy.layers.inet import ICMP, IP, TCP, UDP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore

    SCAPY_AVAILABLE = True
except Exception as exc:  # noqa: BLE001 - optional dependency
    SCAPY_AVAILABLE = False
    SCAPY_IMPORT_ERROR = f"{type(exc).__name__}: {exc}"
    conf = None  # type: ignore
    get_if_list = None  # type: ignore
    ICMP = IP = TCP = UDP = IPv6 = None  # type: ignore


class CaptureUnavailable(RuntimeError):
    """Packet capture cannot run in this environment; the message says why."""


class PacketParseError(ValueError):
    """A packet could not be interpreted as IPv4/IPv6 traffic."""


class FilterParseError(ValueError):
    """A userspace filter expression is not in the supported subset."""


@dataclass(frozen=True, slots=True)
class PacketInfo:
    """The fields the flow collector needs, extracted from one packet."""

    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    total_length: int
    header_length: int
    payload_length: int
    is_tcp: bool = False
    is_udp: bool = False
    tcp_flags: int = 0
    tcp_window: int = 0
    tcp_header_length: int = 0
    ip_version: int = 4

    @property
    def transport_supported(self) -> bool:
        """The CICIDS model has transport ports; ICMP is counted but not scored."""

        return self.is_tcp or self.is_udp

    @property
    def flow_key_tuple(self) -> tuple[str, int, str, int, str]:
        return (self.src_ip, self.src_port, self.dst_ip, self.dst_port, self.protocol)


def _proto_name(number: int) -> str:
    if number == 6:
        return "tcp"
    if number == 17:
        return "udp"
    if number == 1:
        return "icmp"
    if number == 58:
        return "icmpv6"
    return f"ip:{number}"


def parse_packet(packet: Any, *, ts: float | None = None) -> PacketInfo | None:
    """Turn a Scapy packet into :class:`PacketInfo`.

    Returns ``None`` for non-IP traffic (ARP, STP, malformed frames). Raises
    :class:`PacketParseError` only when an IP packet is structurally invalid;
    callers count that as a parse error instead of crashing the capture thread.
    """

    if not SCAPY_AVAILABLE:
        raise CaptureUnavailable(
            "scapy is not installed; install it with `python -m pip install scapy` "
            "to enable packet capture"
        )
    if packet is None:
        return None

    try:
        ip = packet.getlayer(IP)  # type: ignore[attr-defined]
        ip6 = packet.getlayer(IPv6) if ip is None else None  # type: ignore[attr-defined]
        if ip is None and ip6 is None:
            return None

        timestamp = float(ts if ts is not None else getattr(packet, "time", time.time()))
        tcp = packet.getlayer(TCP) if TCP is not None else None  # type: ignore[attr-defined]
        udp = packet.getlayer(UDP) if UDP is not None else None  # type: ignore[attr-defined]
        icmp = packet.getlayer(ICMP) if ICMP is not None else None  # type: ignore[attr-defined]

        if ip is not None:
            src_ip, dst_ip = str(ip.src), str(ip.dst)
            ip_header = int(getattr(ip, "ihl", 5) or 5) * 4
            total_length = int(getattr(ip, "len", 0) or 0)
            if total_length <= 0:
                total_length = len(bytes(ip))
            version = 4
        else:
            src_ip, dst_ip = str(ip6.src), str(ip6.dst)  # type: ignore[union-attr]
            ip_header = 40
            total_length = 40 + int(getattr(ip6, "plen", 0) or 0)  # type: ignore[union-attr]
            if total_length <= 40:
                total_length = len(bytes(ip6))
            version = 6

        src_port = dst_port = 0
        header_length = ip_header
        payload_length = max(0, total_length - ip_header)
        tcp_flags = tcp_window = tcp_header_length = 0
        is_tcp = is_udp = False

        if tcp is not None:
            is_tcp = True
            src_port, dst_port = int(tcp.sport), int(tcp.dport)
            tcp_header_length = int(getattr(tcp, "dataofs", 5) or 5) * 4
            header_length = ip_header + tcp_header_length
            payload_length = max(0, total_length - header_length)
            tcp_flags = int(getattr(tcp, "flags", 0) or 0)
            tcp_window = int(getattr(tcp, "window", 0) or 0)
            protocol = "tcp"
        elif udp is not None:
            is_udp = True
            src_port, dst_port = int(udp.sport), int(udp.dport)
            header_length = ip_header + 8
            payload_length = max(0, total_length - header_length)
            protocol = "udp"
        elif icmp is not None:
            protocol = "icmpv6" if version == 6 else "icmp"
            header_length = ip_header + 8
            payload_length = max(0, total_length - header_length)
        else:
            protocol = _proto_name(int(getattr(ip if ip is not None else ip6, "nh", 0) or 0))  # type: ignore[union-attr]

        if total_length < ip_header:
            raise PacketParseError(f"total length {total_length} is smaller than the IP header {ip_header}")

        return PacketInfo(
            ts=timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            total_length=total_length,
            header_length=header_length,
            payload_length=payload_length,
            is_tcp=is_tcp,
            is_udp=is_udp,
            tcp_flags=tcp_flags,
            tcp_window=tcp_window,
            tcp_header_length=tcp_header_length,
            ip_version=version,
        )
    except PacketParseError:
        raise
    except Exception as exc:  # noqa: BLE001 - a malformed frame must not stop capture
        raise PacketParseError(f"{type(exc).__name__}: {exc}") from exc


@dataclass(frozen=True)
class InterfaceInfo:
    name: str
    description: str = ""
    ip: str | None = None
    mac: str | None = None
    flags: str = ""
    is_loopback: bool = False
    is_up: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "ip": self.ip,
            "mac": self.mac,
            "flags": self.flags,
            "is_loopback": self.is_loopback,
            "is_up": self.is_up,
        }


def list_interfaces() -> list[InterfaceInfo]:
    """Return capture interfaces, non-loopback first.

    Scapy knows the description and link flags; the socket fallback at least
    lists names when scapy is missing (so the UI can explain what is available).
    """

    interfaces: list[InterfaceInfo] = []
    if SCAPY_AVAILABLE and conf is not None:
        try:
            for iface in conf.ifaces.values():
                flags = str(getattr(iface, "flags", "") or "")
                interfaces.append(
                    InterfaceInfo(
                        name=str(iface.name),
                        description=str(getattr(iface, "description", "") or ""),
                        ip=getattr(iface, "ip", None),
                        mac=getattr(iface, "mac", None),
                        flags=flags,
                        is_loopback="LOOPBACK" in flags.upper() or str(iface.name).lower() == "lo",
                        is_up="UP" in flags.upper(),
                    )
                )
        except Exception:  # noqa: BLE001 - fall through to the stdlib list
            log.debug("scapy interface enumeration failed", exc_info=True)

    if not interfaces:
        try:
            for index, name in socket.if_nameindex():
                interfaces.append(InterfaceInfo(name=name, description=f"interface {index}"))
        except (OSError, AttributeError):
            pass

    seen: set[str] = set()
    unique: list[InterfaceInfo] = []
    for iface in interfaces:
        if iface.name in seen:
            continue
        seen.add(iface.name)
        unique.append(iface)
    unique.sort(key=lambda item: (item.is_loopback, not item.is_up, item.name))
    return unique


def default_interface() -> str | None:
    """Best guess for a UI default: first non-loopback interface that is up."""

    for iface in list_interfaces():
        if not iface.is_loopback and iface.is_up:
            return iface.name
    return None


def is_privileged() -> bool:
    if platform.system() == "Windows":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:  # noqa: BLE001
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def platform_capture_notes() -> dict[str, Any]:
    """Documentation shown in the UI and the troubleshooting guide."""

    system = platform.system()
    if system == "Windows":
        return {
            "platform": system,
            "requires": "Npcap (WinPcap API-compatible mode) and a supported Python",
            "install": [
                "Download Npcap from https://npcap.com/#download and install it.",
                "During setup enable 'Install Npcap in WinPcap API-compatible Mode'.",
                "Run the sensor from a terminal where Npcap is installed; administrator is normally NOT required.",
                "List interfaces: Get-NetAdapter  (or `python scripts/live_sensor.py --list-interfaces`).",
            ],
            "notes": [
                "Scapy uses Npcap on Windows; without it capture raises a clear error.",
                "Interface names are often GUID-like; select the exact name shown in the UI.",
            ],
        }
    if system == "Darwin":
        return {
            "platform": system,
            "requires": "BPF device access (root or the _dev_bpf group)",
            "install": [
                "List interfaces: ifconfig -l",
                "Grant capture permission: sudo chown $USER /dev/bpf*  (or run with sudo)",
                "Install: python -m pip install scapy",
            ],
            "notes": ["The BPF device limit is a hard kernel limit; capture may drop under load."],
        }
    return {
        "platform": system or "Linux",
        "requires": "CAP_NET_RAW and CAP_NET_ADMIN, or root",
        "install": [
            "List interfaces: ip link show",
            "Preferred (no root at runtime): "
            "sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python))",
            "Alternative for a quick test: sudo python scripts/live_sensor.py --interface eth0",
            "Install: python -m pip install scapy",
        ],
        "notes": [
            "Promiscuous mode needs CAP_NET_ADMIN; without it you still see traffic addressed to this host.",
            "The setcap approach grants the interpreter broad packet privileges; scope it to a dedicated venv.",
        ],
    }


def probe_capture_support(interface: str | None = None) -> tuple[bool, str | None]:
    """Try to open a capture socket and close it immediately.

    This is the honest capability check behind the UI's "capture available"
    badge. It never raises: the reason is returned for display.
    """

    if not SCAPY_AVAILABLE:
        return False, f"scapy is not installed ({SCAPY_IMPORT_ERROR or 'import failed'})"
    if conf is None:
        return False, "scapy configuration is unavailable"
    if not interface:
        interface = default_interface()
    if not interface:
        return False, "no network interface was found"
    try:
        socket_handle = conf.L2socket(iface=interface)
    except PermissionError as exc:
        return False, (
            f"permission denied opening {interface}: {exc}. On Linux grant CAP_NET_RAW "
            "(sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python))) "
            "or run with sudo. On Windows install Npcap."
        )
    except Exception as exc:  # noqa: BLE001 - message is the deliverable
        return False, f"capture socket could not be opened on {interface}: {type(exc).__name__}: {exc}"
    try:
        socket_handle.close()
    except Exception:  # noqa: BLE001
        pass
    return True, None


def interfaces_for_ui() -> list[dict[str, Any]]:
    return [iface.to_dict() for iface in list_interfaces()]


def summarize_unavailable() -> str:
    notes = platform_capture_notes()
    return "; ".join(notes.get("install", [])) if isinstance(notes, dict) else ""


def filter_expression_is_safe(expression: str | None) -> bool:
    """Reject obviously dangerous BPF fragments before handing them to libpcap.

    libpcap filters are not shell commands, but an operator-supplied string is
    still untrusted input. This is a conservative allow-list of the characters
    and keywords the UI needs; it is not a full parser.
    """

    if not expression:
        return True
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .:()[]-_/\t")
    if any(char not in allowed for char in expression):
        return False
    lowered = expression.lower()
    banned = ("|", ";", "`", "$(", "&&", "||", ">", "<")
    return not any(token in lowered for token in banned)


def iter_packets_from_pcap(path: str) -> Iterable[Any]:
    """Yield Scapy packets from a pcap file (used by the offline sensor mode)."""

    if not SCAPY_AVAILABLE:
        raise CaptureUnavailable("scapy is not installed; install it to read pcap files")
    from scapy.utils import PcapReader  # type: ignore

    with PcapReader(path) as reader:
        for packet in reader:
            yield packet


# --------------------------------------------------------------------------- #
# Userspace fallback for platforms where Scapy has no libpcap BPF support
# --------------------------------------------------------------------------- #
def _layer(packet: Any, name: str) -> bool:
    try:
        if name == "arp":
            from scapy.layers.l2 import ARP  # type: ignore

            return bool(packet.haslayer(ARP))
        return bool(packet.haslayer({"ip": IP, "ip6": IPv6, "tcp": TCP, "udp": UDP, "icmp": ICMP}[name]))
    except Exception:  # noqa: BLE001 - a partial packet simply does not match
        return False


def _address(packet: Any) -> tuple[str, str]:
    for layer in (IP, IPv6):
        if layer is not None and packet.haslayer(layer):
            item = packet.getlayer(layer)
            return str(item.src), str(item.dst)
    return "", ""


def _ports(packet: Any) -> tuple[int, int]:
    for layer in (TCP, UDP):
        if layer is not None and packet.haslayer(layer):
            item = packet.getlayer(layer)
            return int(item.sport), int(item.dport)
    return 0, 0


def compile_packet_filter(expression: str | None) -> Any:
    """Compile the common BPF subset used by the UI into a Python predicate.

    This runs only when Scapy is using a raw socket without libpcap. Npcap on
    Windows and libpcap on Linux use the kernel filter instead. The subset is
    intentionally small and explicit; an unsupported expression raises
    :class:`FilterParseError` rather than silently capturing everything.
    """

    if not expression or not str(expression).strip():
        return lambda packet: True
    tokens = [token.lower() for token in re.findall(r"\(|\)|[^\s()]+", str(expression))]
    if not tokens:
        return lambda packet: True
    position = 0

    def peek() -> str | None:
        return tokens[position] if position < len(tokens) else None

    def take() -> str:
        nonlocal position
        token = peek()
        if token is None:
            raise FilterParseError("unexpected end of filter expression")
        position += 1
        return token

    def parse_or() -> Any:
        left = parse_and()
        while peek() == "or":
            take()
            left = ("or", left, parse_and())
        return left

    def parse_and() -> Any:
        left = parse_not()
        while peek() not in (None, ")", "or"):
            if peek() == "and":
                take()
            left = ("and", left, parse_not())
        return left

    def parse_not() -> Any:
        if peek() == "not":
            take()
            return ("not", parse_not())
        return parse_primitive()

    def parse_primitive() -> Any:
        token = take()
        if token == "(":
            node = parse_or()
            if take() != ")":
                raise FilterParseError("missing closing parenthesis")
            return node
        if token in {"ip", "ip6", "tcp", "udp", "icmp", "arp"}:
            return ("layer", token)
        if token in {"src", "dst"}:
            direction = token
            kind = take()
            if kind not in {"port", "host"}:
                raise FilterParseError(f"unsupported qualifier {direction} {kind}")
            value = take()
            return (kind, direction, int(value) if kind == "port" else value)
        if token in {"port", "host"}:
            value = take()
            return (token, None, int(value) if token == "port" else value)
        raise FilterParseError(f"unsupported filter token {token!r}")

    tree = parse_or()
    if position != len(tokens):
        raise FilterParseError(f"unexpected token {tokens[position]!r}")

    def evaluate(node: Any, packet: Any) -> bool:
        kind = node[0]
        if kind == "or":
            return evaluate(node[1], packet) or evaluate(node[2], packet)
        if kind == "and":
            return evaluate(node[1], packet) and evaluate(node[2], packet)
        if kind == "not":
            return not evaluate(node[1], packet)
        if kind == "layer":
            return _layer(packet, node[1])
        if kind == "port":
            src, dst = _ports(packet)
            value = node[2]
            if node[1] == "src":
                return src == value
            if node[1] == "dst":
                return dst == value
            return src == value or dst == value
        if kind == "host":
            src, dst = _address(packet)
            if node[1] == "src":
                return src == node[2]
            if node[1] == "dst":
                return dst == node[2]
            return src == node[2] or dst == node[2]
        return False

    return lambda packet: evaluate(tree, packet)


def packet_matches_filter(packet: Any, expression: str | None) -> bool:
    return bool(compile_packet_filter(expression)(packet))
