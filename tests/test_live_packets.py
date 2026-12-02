"""Packet parsing and platform-capability tests (synthetic packets only)."""

from __future__ import annotations

import platform
import time
from pathlib import Path

import pytest

from scapy.all import IP, IPv6, TCP, UDP, Ether, Raw, wrpcap
from scapy.layers.inet import ICMP

from src.live.packets import (
    CaptureUnavailable,
    FilterParseError,
    PacketParseError,
    packet_matches_filter,
    default_interface,
    filter_expression_is_safe,
    interfaces_for_ui,
    iter_packets_from_pcap,
    list_interfaces,
    parse_packet,
    platform_capture_notes,
    probe_capture_support,
)


def tcp_packet(*, flags: str = "PA", payload: bytes = b"hello", window: int = 64240, ts: float | None = None):
    packet = IP(src="10.0.0.5", dst="93.184.216.34") / TCP(
        sport=51514, dport=80, flags=flags, window=window, seq=100
    )
    if payload:
        packet = packet / Raw(payload)
    packet.time = ts if ts is not None else time.time()
    return packet


def test_parse_tcp_packet_extracts_every_flow_field():
    packet = tcp_packet()
    info = parse_packet(packet)
    assert info is not None
    assert info.src_ip == "10.0.0.5"
    assert info.dst_ip == "93.184.216.34"
    assert (info.src_port, info.dst_port) == (51514, 80)
    assert info.protocol == "tcp"
    assert info.is_tcp and not info.is_udp
    assert info.tcp_window == 64240
    assert info.tcp_flags & 0x08  # PSH
    assert info.header_length == 40
    assert info.payload_length == 5
    assert info.total_length == 45
    assert info.ts == pytest.approx(packet.time)


def test_parse_udp_packet():
    packet = IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=53000, dport=53) / Raw(b"dns-query")
    info = parse_packet(packet)
    assert info is not None
    assert info.protocol == "udp"
    assert info.is_udp and not info.is_tcp
    assert info.header_length == 28
    assert info.payload_length == len(b"dns-query")


def test_parse_ipv6_packet():
    packet = IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=1234, dport=443, flags="S")
    info = parse_packet(packet)
    assert info is not None
    assert info.ip_version == 6
    assert info.protocol == "tcp"
    assert info.total_length == 60


def test_non_ip_frame_is_ignored():
    assert parse_packet(Ether() / Raw(b"\x00" * 20)) is None


def test_malformed_ip_packet_raises_a_typed_error():
    packet = IP(src="10.0.0.5", dst="10.0.0.6") / TCP()
    packet[IP].len = 5
    with pytest.raises(PacketParseError):
        parse_packet(packet)


def test_icmp_is_parsed_but_not_transport_supported():
    packet = IP(src="10.0.0.5", dst="10.0.0.6") / ICMP()
    info = parse_packet(packet)
    assert info is not None
    assert info.protocol == "icmp"
    assert not info.transport_supported


def test_pcap_round_trip_uses_the_same_parser(tmp_path: Path):
    path = tmp_path / "capture.pcap"
    packet = tcp_packet(ts=1_700_000_000.0)
    wrpcap(str(path), [packet])
    packets = list(iter_packets_from_pcap(str(path)))
    assert len(packets) == 1
    info = parse_packet(packets[0])
    assert info is not None and info.protocol == "tcp"


def test_filter_allow_list_rejects_shell_metacharacters():
    assert filter_expression_is_safe("tcp port 443")
    assert filter_expression_is_safe("ip and not port 22")
    assert not filter_expression_is_safe("tcp; rm -rf /")
    assert not filter_expression_is_safe("$(whoami)")


def test_interface_discovery_returns_dicts():
    interfaces = list_interfaces()
    assert interfaces, "the test container must expose at least a loopback interface"
    payload = interfaces_for_ui()
    assert isinstance(payload, list) and all("name" in item for item in payload)
    assert isinstance(default_interface(), (str, type(None)))


def test_platform_notes_cover_windows_and_linux(monkeypatch):
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    windows = platform_capture_notes()
    assert "Npcap" in windows["requires"]
    assert any("Npcap" in line for line in windows["install"])
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    linux = platform_capture_notes()
    assert "CAP_NET_RAW" in linux["requires"]
    assert any("setcap" in line for line in linux["install"])


def test_userspace_filter_matches_common_bpf_expressions():
    packet = tcp_packet()
    assert packet_matches_filter(packet, "tcp port 80")
    assert packet_matches_filter(packet, "tcp and host 10.0.0.5")
    assert packet_matches_filter(packet, "not udp")
    assert not packet_matches_filter(packet, "udp")
    assert not packet_matches_filter(packet, "tcp port 443")
    assert not packet_matches_filter(packet, "dst host 10.0.0.9")


def test_userspace_filter_rejects_unsupported_syntax():
    with pytest.raises(FilterParseError):
        packet_matches_filter(tcp_packet(), "tcp portrange 1-1024")


def test_probe_returns_an_explanation_instead_of_raising():
    ok, reason = probe_capture_support("definitely-not-an-interface")
    assert isinstance(ok, bool)
    if not ok:
        assert reason
