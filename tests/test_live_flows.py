"""Bidirectional flow collector tests using synthetic packets."""

from __future__ import annotations

import time

import pytest
from scapy.all import IP, TCP, UDP, Raw

from src.live.config import LiveConfig
from src.live.flows import FlowTable, RunningStats
from src.live.packets import parse_packet


def packet(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    *,
    flags: str = "PA",
    payload: bytes = b"",
    window: int = 64240,
    ts: float,
    proto: str = "tcp",
):
    if proto == "tcp":
        layer = TCP(sport=sport, dport=dport, flags=flags, window=window, seq=100)
    else:
        layer = UDP(sport=sport, dport=dport)
    pkt = IP(src=src, dst=dst) / layer
    if payload:
        pkt = pkt / Raw(payload)
    pkt.time = ts
    return pkt


def config(**overrides) -> LiveConfig:
    values = dict(
        idle_timeout_s=30.0,
        flow_timeout_s=120.0,
        tcp_close_grace_s=2.0,
        active_timeout_s=5.0,
        subflow_timeout_s=1.0,
        bulk_timeout_s=1.0,
        max_flows=100,
    )
    values.update(overrides)
    return LiveConfig(**values)


def tcp_conversation(base: float = 1_700_000_000.0):
    packets = [
        packet("10.0.0.5", "93.184.216.34", 51514, 80, flags="S", ts=base),
        packet("93.184.216.34", "10.0.0.5", 80, 51514, flags="SA", ts=base + 0.001),
        packet("10.0.0.5", "93.184.216.34", 51514, 80, flags="A", ts=base + 0.002),
    ]
    for index in range(10):
        packets.append(
            packet(
                "10.0.0.5",
                "93.184.216.34",
                51514,
                80,
                flags="PA",
                payload=b"x" * 100,
                ts=base + 0.01 + index * 0.01,
            )
        )
        packets.append(
            packet(
                "93.184.216.34",
                "10.0.0.5",
                80,
                51514,
                flags="PA",
                payload=b"y" * 500,
                ts=base + 0.015 + index * 0.01,
            )
        )
    packets.append(packet("10.0.0.5", "93.184.216.34", 51514, 80, flags="FA", ts=base + 0.5))
    packets.append(packet("93.184.216.34", "10.0.0.5", 80, 51514, flags="FA", ts=base + 0.51))
    return packets


def test_bidirectional_aggregation_counts_both_directions():
    table = FlowTable(config())
    records = []
    for pkt in tcp_conversation():
        info = parse_packet(pkt)
        assert info is not None
        records.extend(table.add_packet(info, now=info.ts))
    records.extend(table.sweep(now=1_700_000_100.0))
    assert len(records) == 1
    record = records[0]
    assert (record.src_ip, record.src_port) == ("10.0.0.5", 51514)
    assert (record.dst_ip, record.dst_port) == ("93.184.216.34", 80)
    assert record.protocol == "tcp"
    assert record.packet_count == 25
    assert record.fwd_packets == 13
    assert record.bwd_packets == 12
    assert record.fwd_bytes > 0 and record.bwd_bytes > record.fwd_bytes
    assert record.byte_count == record.fwd_bytes + record.bwd_bytes
    assert record.flag_counts["SYN"] == 2
    assert record.flag_counts["FIN"] == 2
    assert record.flag_counts["ACK"] == 24
    assert record.fwd_win_init == 64240
    assert record.min_seg_size_forward == 20
    assert record.act_data_pkt_fwd == 10
    assert record.duration_us == pytest.approx(510_000.0, rel=0.01)
    assert record.fwd_lens["min"] == 40
    assert record.fwd_lens["max"] == 140
    assert record.all_iat["count"] == 24
    assert record.subflows["count"] == 1
    assert record.activity["active"]["count"] == 1
    assert record.activity["idle"]["count"] == 0


def test_direction_is_inferred_from_a_syn_ack_starting_the_capture():
    table = FlowTable(config())
    response = packet("93.184.216.34", "10.0.0.5", 80, 51514, flags="SA", ts=1_700_000_000.0)
    request = packet("10.0.0.5", "93.184.216.34", 51514, 80, flags="A", ts=1_700_000_000.1)
    for pkt in (response, request):
        info = parse_packet(pkt)
        table.add_packet(info, now=info.ts)
    records = table.flush()
    assert len(records) == 1
    record = records[0]
    assert (record.src_ip, record.src_port) == ("10.0.0.5", 51514)
    assert record.dst_port == 80, "Destination Port must be the service port even mid-stream"
    assert record.fwd_packets == 1 and record.bwd_packets == 1


def test_udp_direction_uses_the_lower_port_as_the_service():
    table = FlowTable(config())
    response = packet("8.8.8.8", "10.0.0.5", 53, 53000, ts=1_700_000_000.0, proto="udp")
    info = parse_packet(response)
    table.add_packet(info, now=info.ts)
    record = table.flush()[0]
    assert record.protocol == "udp"
    assert record.dst_port == 53
    assert record.bwd_packets == 1


def test_idle_timeout_finalizes_and_removes_the_flow():
    table = FlowTable(config(idle_timeout_s=10.0))
    info = parse_packet(packet("10.0.0.5", "10.0.0.6", 40000, 443, flags="S", ts=1_700_000_000.0))
    table.add_packet(info, now=info.ts)
    assert table.active_count == 1
    assert table.sweep(now=1_700_000_009.0) == []
    records = table.sweep(now=1_700_000_010.0)
    assert len(records) == 1 and table.active_count == 0


def test_absolute_flow_timeout_finalizes_a_long_lived_flow():
    table = FlowTable(config(idle_timeout_s=300.0, flow_timeout_s=20.0))
    for offset in (0.0, 1.0, 2.0):
        info = parse_packet(packet("10.0.0.5", "10.0.0.6", 40000, 443, flags="A", ts=1_700_000_000.0 + offset))
        table.add_packet(info, now=info.ts)
    records = table.sweep(now=1_700_000_020.0)
    assert len(records) == 1


def test_tcp_close_grace_finalizes_after_both_fins():
    table = FlowTable(config(tcp_close_grace_s=1.0))
    for pkt in (
        packet("10.0.0.5", "10.0.0.6", 40000, 443, flags="FA", ts=1_700_000_000.0),
        packet("10.0.0.6", "10.0.0.5", 443, 40000, flags="FA", ts=1_700_000_000.1),
    ):
        info = parse_packet(pkt)
        table.add_packet(info, now=info.ts)
    assert table.sweep(now=1_700_000_000.5) == []
    assert len(table.sweep(now=1_700_000_001.2)) == 1


def test_bounded_table_evicts_the_least_recent_flow():
    table = FlowTable(config(max_flows=2))
    finished = []
    for index, port in enumerate((40000, 40001, 40002)):
        info = parse_packet(packet("10.0.0.5", "10.0.0.6", port, 443, flags="S", ts=1_700_000_000.0 + index))
        finished.extend(table.add_packet(info, now=info.ts))
    assert table.evicted == 1
    assert table.active_count == 2
    assert len(finished) == 1


def test_icmp_is_counted_but_not_sent_to_the_model():
    from scapy.layers.inet import ICMP

    table = FlowTable(config())
    pkt = IP(src="10.0.0.5", dst="10.0.0.6") / ICMP()
    pkt.time = 1_700_000_000.0
    info = parse_packet(pkt)
    assert table.add_packet(info, now=info.ts) == []
    assert table.stats()["unsupported_packets"] == 1
    assert table.active_count == 0


def test_subflow_split_on_a_gap_and_bulk_grouping():
    table = FlowTable(config(subflow_timeout_s=1.0, bulk_timeout_s=0.5))
    base = 1_700_000_000.0
    for offset, payload in ((0.0, b"a" * 10), (0.1, b"b" * 10), (2.0, b"c" * 10)):
        info = parse_packet(
            packet("10.0.0.5", "10.0.0.6", 40000, 80, flags="PA", payload=payload, ts=base + offset)
        )
        table.add_packet(info, now=info.ts)
    record = table.flush()[0]
    assert record.subflows["count"] == 2
    assert record.fwd_bulk["count"] >= 2


def test_running_stats_are_population_statistics():
    stats = RunningStats()
    for value in (1.0, 2.0, 3.0):
        stats.add(value)
    assert stats.mean == 2.0
    assert stats.variance == pytest.approx(2.0 / 3.0)
    assert stats.min_or_zero == 1.0 and stats.max_or_zero == 3.0


def test_flow_record_does_not_retain_packet_payloads():
    table = FlowTable(config())
    for pkt in tcp_conversation():
        info = parse_packet(pkt)
        table.add_packet(info, now=info.ts)
    record = table.flush()[0]
    # The record is a fixed-size snapshot; there is no packet list to grow.
    assert not hasattr(record, "packets")
    assert record.fwd_lens["count"] == float(record.fwd_packets)
