"""Bidirectional flow assembly for live packet capture.

The collector keeps one bounded record per 5-tuple and never stores packet
payloads. Everything the CICIDS feature extractor needs is accumulated
incrementally (sums for means/variances, min/max, counters), so a long-lived
flow cannot grow memory without bound.

Direction
---------
``forward`` is the client -> server direction, inferred from the TCP handshake
when it is visible and otherwise from the lower port. ``Destination Port`` is
therefore the service port, matching CICIDS/CICFlowMeter rows. The heuristic is
recorded in ``docs/REALTIME_FEATURE_COMPATIBILITY.md`` because a mid-stream
capture can begin with a response packet.
"""

from __future__ import annotations

import math
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from src.live.packets import PacketInfo

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80


@dataclass
class RunningStats:
    """Incremental count/sum/sum-of-squares/min/max (no packet retention)."""

    count: int = 0
    total: float = 0.0
    total_sq: float = 0.0
    minimum: float | None = None
    maximum: float | None = None

    def add(self, value: float) -> None:
        value = float(value)
        self.count += 1
        self.total += value
        self.total_sq += value * value
        self.minimum = value if self.minimum is None else min(self.minimum, value)
        self.maximum = value if self.maximum is None else max(self.maximum, value)

    @property
    def mean(self) -> float:
        return self.total / self.count if self.count else 0.0

    @property
    def variance(self) -> float:
        if self.count <= 0:
            return 0.0
        value = (self.total_sq / self.count) - (self.mean * self.mean)
        return value if value > 0 else 0.0

    @property
    def std(self) -> float:
        return math.sqrt(self.variance)

    @property
    def min_or_zero(self) -> float:
        return float(self.minimum) if self.minimum is not None else 0.0

    @property
    def max_or_zero(self) -> float:
        return float(self.maximum) if self.maximum is not None else 0.0

    def snapshot(self) -> dict[str, float]:
        return {
            "count": float(self.count),
            "total": self.total,
            "mean": self.mean,
            "variance": self.variance,
            "std": self.std,
            "min": self.min_or_zero,
            "max": self.max_or_zero,
        }


@dataclass
class BulkStats:
    """CICFlowMeter-style bulk transfer accumulator for one direction."""

    threshold_s: float = 1.0
    count: int = 0
    total_bytes: int = 0
    total_packets: int = 0
    total_duration_us: float = 0.0
    _start: float | None = None
    _last: float | None = None
    _bytes: int = 0
    _packets: int = 0

    def _close(self) -> None:
        if self._start is None or self._last is None:
            return
        self.count += 1
        self.total_bytes += self._bytes
        self.total_packets += self._packets
        self.total_duration_us += max(0.0, (self._last - self._start) * 1_000_000)
        self._start = self._last = None
        self._bytes = self._packets = 0

    def observe(self, ts: float, payload_length: int) -> None:
        if payload_length <= 0:
            self._close()
            return
        if self._start is None:
            self._start = ts
            self._last = ts
            self._bytes = payload_length
            self._packets = 1
            return
        if self._last is not None and (ts - self._last) > self.threshold_s:
            self._close()
            self._start = ts
            self._last = ts
            self._bytes = payload_length
            self._packets = 1
            return
        self._last = ts
        self._bytes += payload_length
        self._packets += 1

    def finalize(self) -> None:
        self._close()

    def snapshot(self) -> dict[str, float]:
        return {
            "count": float(self.count),
            "total_bytes": float(self.total_bytes),
            "total_packets": float(self.total_packets),
            "total_duration_us": self.total_duration_us,
            "avg_bytes": self.total_bytes / self.count if self.count else 0.0,
            "avg_packets": self.total_packets / self.count if self.count else 0.0,
            "rate_bytes_s": (
                self.total_bytes / (self.total_duration_us / 1_000_000)
                if self.total_duration_us > 0
                else 0.0
            ),
        }


@dataclass
class SubflowStats:
    """Subflow split on an inter-packet gap (CICFlowMeter uses 1 s)."""

    threshold_s: float = 1.0
    count: int = 0
    fwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_packets: int = 0
    bwd_bytes: int = 0
    _last_ts: float | None = None
    _cur_fwd_packets: int = 0
    _cur_fwd_bytes: int = 0
    _cur_bwd_packets: int = 0
    _cur_bwd_bytes: int = 0

    def _close(self) -> None:
        if self.count == 0 and self._last_ts is None:
            return
        self.count += 1
        self.fwd_packets += self._cur_fwd_packets
        self.fwd_bytes += self._cur_fwd_bytes
        self.bwd_packets += self._cur_bwd_packets
        self.bwd_bytes += self._cur_bwd_bytes
        self._cur_fwd_packets = self._cur_fwd_bytes = 0
        self._cur_bwd_packets = self._cur_bwd_bytes = 0

    def observe(self, ts: float, *, forward: bool, length: int) -> None:
        if self._last_ts is not None and (ts - self._last_ts) > self.threshold_s:
            self._close()
        self._last_ts = ts
        if forward:
            self._cur_fwd_packets += 1
            self._cur_fwd_bytes += length
        else:
            self._cur_bwd_packets += 1
            self._cur_bwd_bytes += length

    def finalize(self) -> None:
        self._close()

    def snapshot(self) -> dict[str, float]:
        return {
            "count": float(self.count),
            "avg_fwd_packets": self.fwd_packets / self.count if self.count else 0.0,
            "avg_fwd_bytes": self.fwd_bytes / self.count if self.count else 0.0,
            "avg_bwd_packets": self.bwd_packets / self.count if self.count else 0.0,
            "avg_bwd_bytes": self.bwd_bytes / self.count if self.count else 0.0,
        }


@dataclass
class ActivityStats:
    """Active/idle periods (CICFlowMeter activity timeout defaults to 5 s)."""

    threshold_s: float = 5.0
    active: RunningStats = field(default_factory=RunningStats)
    idle: RunningStats = field(default_factory=RunningStats)
    _active_start: float | None = None
    _last_ts: float | None = None

    def observe(self, ts: float) -> None:
        if self._active_start is None:
            self._active_start = ts
            self._last_ts = ts
            return
        gap = ts - (self._last_ts if self._last_ts is not None else ts)
        if gap > self.threshold_s:
            self.active.add(max(0.0, ((self._last_ts or ts) - self._active_start) * 1_000_000))
            self.idle.add(max(0.0, gap * 1_000_000))
            self._active_start = ts
        self._last_ts = max(self._last_ts or ts, ts)

    def finalize(self) -> None:
        if self._active_start is not None:
            self.active.add(
                max(0.0, ((self._last_ts or self._active_start) - self._active_start) * 1_000_000)
            )
            self._active_start = None

    def snapshot(self) -> dict[str, dict[str, float]]:
        return {"active": self.active.snapshot(), "idle": self.idle.snapshot()}


@dataclass(frozen=True)
class FlowKey:
    protocol: str
    a_ip: str
    a_port: int
    b_ip: str
    b_port: int

    def as_tuple(self) -> tuple[str, str, int, str, int]:
        return (self.protocol, self.a_ip, self.a_port, self.b_ip, self.b_port)


def canonical_key(packet: PacketInfo) -> FlowKey:
    a = (packet.src_ip, packet.src_port)
    b = (packet.dst_ip, packet.dst_port)
    if a <= b:
        first, second = a, b
    else:
        first, second = b, a
    return FlowKey(packet.protocol, first[0], first[1], second[0], second[1])


def _client_endpoint(packet: PacketInfo) -> tuple[str, int]:
    """Return the likely client endpoint for the first packet of a flow."""

    src = (packet.src_ip, packet.src_port)
    dst = (packet.dst_ip, packet.dst_port)
    if packet.is_tcp:
        syn = bool(packet.tcp_flags & TCP_SYN)
        ack = bool(packet.tcp_flags & TCP_ACK)
        if syn and not ack:
            return src
        if syn and ack:
            return dst
    if packet.is_udp or packet.is_tcp:
        if src[1] and dst[1] and src[1] != dst[1]:
            # The lower port is the service; the other endpoint is the client.
            return src if src[1] > dst[1] else dst
    return src


@dataclass
class FlowRecord:
    """Immutable snapshot handed to feature extraction and inference."""

    flow_id: str
    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    start_ts: float
    end_ts: float
    last_seen: float
    packet_count: int
    byte_count: int
    fwd_packets: int
    bwd_packets: int
    fwd_bytes: int
    bwd_bytes: int
    fwd_payload_bytes: int
    bwd_payload_bytes: int
    fwd_header_bytes: int
    bwd_header_bytes: int
    fwd_lens: dict[str, float]
    bwd_lens: dict[str, float]
    all_lens: dict[str, float]
    fwd_iat: dict[str, float]
    bwd_iat: dict[str, float]
    all_iat: dict[str, float]
    fwd_iat_total_us: float
    bwd_iat_total_us: float
    flag_counts: dict[str, int]
    fwd_psh: int
    bwd_psh: int
    fwd_urg: int
    bwd_urg: int
    fwd_win_init: int
    bwd_win_init: int
    act_data_pkt_fwd: int
    min_seg_size_forward: int
    fwd_bulk: dict[str, float]
    bwd_bulk: dict[str, float]
    subflows: dict[str, float]
    activity: dict[str, dict[str, float]]
    is_tcp: bool
    is_udp: bool
    source: str = "live"
    demo: bool = False
    features: dict[str, float] | None = None
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def duration_us(self) -> float:
        return max(0.0, (self.end_ts - self.start_ts) * 1_000_000)

    def to_dict(self, *, include_features: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "flow_id": self.flow_id,
            "protocol": self.protocol,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "start_ts": self.start_ts,
            "end_ts": self.end_ts,
            "last_seen": self.last_seen,
            "duration_us": self.duration_us,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "fwd_packets": self.fwd_packets,
            "bwd_packets": self.bwd_packets,
            "fwd_bytes": self.fwd_bytes,
            "bwd_bytes": self.bwd_bytes,
            "source": self.source,
            "demo": self.demo,
            "meta": self.meta,
        }
        if include_features:
            payload["features"] = self.features
        return payload


class FlowState:
    """Mutable accumulator for one bidirectional flow."""

    def __init__(self, key: FlowKey, packet: PacketInfo, *, flow_id: str, config: Any) -> None:
        self.key = key
        self.flow_id = flow_id
        self.forward_src = _client_endpoint(packet)
        self.forward_dst = (
            (packet.dst_ip, packet.dst_port)
            if (packet.src_ip, packet.src_port) == self.forward_src
            else (packet.src_ip, packet.src_port)
        )
        self.protocol = packet.protocol
        self.is_tcp = packet.is_tcp
        self.is_udp = packet.is_udp
        self.start_ts = packet.ts
        self.last_ts = packet.ts
        self.packet_count = 0
        self.byte_count = 0
        self.fwd_packets = 0
        self.bwd_packets = 0
        self.fwd_bytes = 0
        self.bwd_bytes = 0
        self.fwd_payload_bytes = 0
        self.bwd_payload_bytes = 0
        self.fwd_header_bytes = 0
        self.bwd_header_bytes = 0
        self.fwd_lens = RunningStats()
        self.bwd_lens = RunningStats()
        self.all_lens = RunningStats()
        self.fwd_iat = RunningStats()
        self.bwd_iat = RunningStats()
        self.all_iat = RunningStats()
        self.fwd_first_ts: float | None = None
        self.fwd_last_ts: float | None = None
        self.bwd_first_ts: float | None = None
        self.bwd_last_ts: float | None = None
        self.last_packet_ts: float | None = None
        self.flag_counts = {"FIN": 0, "SYN": 0, "RST": 0, "PSH": 0, "ACK": 0, "URG": 0, "CWE": 0, "ECE": 0}
        self.fwd_psh = 0
        self.bwd_psh = 0
        self.fwd_urg = 0
        self.bwd_urg = 0
        self.fwd_win_init: int | None = None
        self.bwd_win_init: int | None = None
        self.act_data_pkt_fwd = 0
        self.min_seg_size_forward: int | None = None
        self.fwd_bulk = BulkStats(threshold_s=getattr(config, "bulk_timeout_s", 1.0))
        self.bwd_bulk = BulkStats(threshold_s=getattr(config, "bulk_timeout_s", 1.0))
        self.subflows = SubflowStats(threshold_s=getattr(config, "subflow_timeout_s", 1.0))
        self.activity = ActivityStats(threshold_s=getattr(config, "active_timeout_s", 5.0))
        self.fin_fwd = False
        self.fin_bwd = False
        self.rst_seen = False
        self.closed_at: float | None = None
        self.created_at = time.time()

    def add(self, packet: PacketInfo) -> None:
        if packet.ts < self.start_ts:
            self.start_ts = packet.ts

        src = (packet.src_ip, packet.src_port)
        if src == self.forward_src:
            forward = True
        elif src == self.forward_dst:
            forward = False
        else:
            return

        if self.last_packet_ts is not None:
            self.all_iat.add(max(0.0, packet.ts - self.last_packet_ts) * 1_000_000)
        if forward:
            if self.fwd_last_ts is not None:
                self.fwd_iat.add(max(0.0, packet.ts - self.fwd_last_ts) * 1_000_000)
            self.fwd_first_ts = packet.ts if self.fwd_first_ts is None else self.fwd_first_ts
            self.fwd_last_ts = packet.ts
            self.fwd_packets += 1
            self.fwd_bytes += packet.total_length
            self.fwd_payload_bytes += packet.payload_length
            self.fwd_header_bytes += packet.header_length
            self.fwd_lens.add(packet.total_length)
            if packet.tcp_window and self.fwd_win_init is None:
                self.fwd_win_init = packet.tcp_window
            if packet.payload_length > 0:
                self.act_data_pkt_fwd += 1
            if packet.tcp_header_length:
                self.min_seg_size_forward = (
                    packet.tcp_header_length
                    if self.min_seg_size_forward is None
                    else min(self.min_seg_size_forward, packet.tcp_header_length)
                )
            self.fwd_bulk.observe(packet.ts, packet.payload_length)
        else:
            if self.bwd_last_ts is not None:
                self.bwd_iat.add(max(0.0, packet.ts - self.bwd_last_ts) * 1_000_000)
            self.bwd_first_ts = packet.ts if self.bwd_first_ts is None else self.bwd_first_ts
            self.bwd_last_ts = packet.ts
            self.bwd_packets += 1
            self.bwd_bytes += packet.total_length
            self.bwd_payload_bytes += packet.payload_length
            self.bwd_header_bytes += packet.header_length
            self.bwd_lens.add(packet.total_length)
            if packet.tcp_window and self.bwd_win_init is None:
                self.bwd_win_init = packet.tcp_window
            self.bwd_bulk.observe(packet.ts, packet.payload_length)

        self.packet_count += 1
        self.byte_count += packet.total_length
        self.all_lens.add(packet.total_length)
        self.last_packet_ts = packet.ts if self.last_packet_ts is None else max(self.last_packet_ts, packet.ts)
        self.last_ts = max(self.last_ts, packet.ts)
        self.activity.observe(packet.ts)
        self.subflows.observe(packet.ts, forward=forward, length=packet.total_length)

        if packet.is_tcp:
            flags = packet.tcp_flags
            for name, bit in (
                ("FIN", TCP_FIN),
                ("SYN", TCP_SYN),
                ("RST", TCP_RST),
                ("PSH", TCP_PSH),
                ("ACK", TCP_ACK),
                ("URG", TCP_URG),
                ("CWE", TCP_CWR),
                ("ECE", TCP_ECE),
            ):
                if flags & bit:
                    self.flag_counts[name] += 1
            if forward:
                if flags & TCP_PSH:
                    self.fwd_psh += 1
                if flags & TCP_URG:
                    self.fwd_urg += 1
                if flags & TCP_FIN:
                    self.fin_fwd = True
            else:
                if flags & TCP_PSH:
                    self.bwd_psh += 1
                if flags & TCP_URG:
                    self.bwd_urg += 1
                if flags & TCP_FIN:
                    self.fin_bwd = True
            if flags & TCP_RST:
                self.rst_seen = True
                self.closed_at = packet.ts if self.closed_at is None else self.closed_at
            if self.fin_fwd and self.fin_bwd and self.closed_at is None:
                self.closed_at = packet.ts

    def should_finalize(self, now: float, config: Any) -> bool:
        idle = float(getattr(config, "idle_timeout_s", 30.0))
        absolute = float(getattr(config, "flow_timeout_s", 120.0))
        grace = float(getattr(config, "tcp_close_grace_s", 2.0))
        if now - self.last_ts >= idle:
            return True
        if now - self.start_ts >= absolute:
            return True
        if self.closed_at is not None and now - self.closed_at >= grace:
            return True
        return False

    def snapshot(self) -> FlowRecord:
        self.fwd_bulk.finalize()
        self.bwd_bulk.finalize()
        self.subflows.finalize()
        self.activity.finalize()
        fwd_total = (
            max(0.0, ((self.fwd_last_ts or self.start_ts) - (self.fwd_first_ts or self.start_ts)) * 1_000_000)
            if self.fwd_packets > 1
            else 0.0
        )
        bwd_total = (
            max(0.0, ((self.bwd_last_ts or self.start_ts) - (self.bwd_first_ts or self.start_ts)) * 1_000_000)
            if self.bwd_packets > 1
            else 0.0
        )
        return FlowRecord(
            flow_id=self.flow_id,
            protocol=self.protocol,
            src_ip=self.forward_src[0],
            src_port=self.forward_src[1],
            dst_ip=self.forward_dst[0],
            dst_port=self.forward_dst[1],
            start_ts=self.start_ts,
            end_ts=self.last_ts,
            last_seen=self.last_ts,
            packet_count=self.packet_count,
            byte_count=self.byte_count,
            fwd_packets=self.fwd_packets,
            bwd_packets=self.bwd_packets,
            fwd_bytes=self.fwd_bytes,
            bwd_bytes=self.bwd_bytes,
            fwd_payload_bytes=self.fwd_payload_bytes,
            bwd_payload_bytes=self.bwd_payload_bytes,
            fwd_header_bytes=self.fwd_header_bytes,
            bwd_header_bytes=self.bwd_header_bytes,
            fwd_lens=self.fwd_lens.snapshot(),
            bwd_lens=self.bwd_lens.snapshot(),
            all_lens=self.all_lens.snapshot(),
            fwd_iat=self.fwd_iat.snapshot(),
            bwd_iat=self.bwd_iat.snapshot(),
            all_iat=self.all_iat.snapshot(),
            fwd_iat_total_us=fwd_total,
            bwd_iat_total_us=bwd_total,
            flag_counts=dict(self.flag_counts),
            fwd_psh=self.fwd_psh,
            bwd_psh=self.bwd_psh,
            fwd_urg=self.fwd_urg,
            bwd_urg=self.bwd_urg,
            fwd_win_init=int(self.fwd_win_init or 0),
            bwd_win_init=int(self.bwd_win_init or 0),
            act_data_pkt_fwd=self.act_data_pkt_fwd,
            min_seg_size_forward=int(self.min_seg_size_forward or 0),
            fwd_bulk=self.fwd_bulk.snapshot(),
            bwd_bulk=self.bwd_bulk.snapshot(),
            subflows=self.subflows.snapshot(),
            activity=self.activity.snapshot(),
            is_tcp=self.is_tcp,
            is_udp=self.is_udp,
        )


class FlowTable:
    """Bounded flow table.

    The capture thread is the only writer; the sweeper and shutdown path call
    :meth:`sweep` / :meth:`flush`. Callers serialise those calls (the engine
    uses one lock), which keeps the hot path free of lock contention inside
    this class.
    """

    def __init__(
        self,
        config: Any,
        *,
        flow_id_factory: Callable[[FlowKey], str] | None = None,
    ) -> None:
        self.config = config
        self._flows: "OrderedDict[FlowKey, FlowState]" = OrderedDict()
        self._flow_id_factory = flow_id_factory or self._default_id
        self.created = 0
        self.finalized = 0
        self.evicted = 0
        self.unsupported_packets = 0
        self.malformed_packets = 0

    @staticmethod
    def _default_id(key: FlowKey) -> str:
        return (
            f"{key.protocol}-{key.a_ip}:{key.a_port}-{key.b_ip}:{key.b_port}"
            f"-{uuid.uuid4().hex[:12]}"
        )

    @property
    def active_count(self) -> int:
        return len(self._flows)

    def add_packet(self, packet: PacketInfo, *, now: float | None = None) -> list[FlowRecord]:
        if not packet.transport_supported:
            self.unsupported_packets += 1
            return []

        key = canonical_key(packet)
        state = self._flows.get(key)
        finished: list[FlowRecord] = []
        if state is None:
            if len(self._flows) >= max(1, int(getattr(self.config, "max_flows", 50_000))):
                _, oldest = self._flows.popitem(last=False)
                finished.append(oldest.snapshot())
                self.evicted += 1
            state = FlowState(key, packet, flow_id=self._flow_id_factory(key), config=self.config)
            self._flows[key] = state
            self.created += 1
        else:
            self._flows.move_to_end(key)
        state.add(packet)

        current = time.time() if now is None else now
        if state.should_finalize(current, self.config):
            self._flows.pop(key, None)
            finished.append(state.snapshot())
            self.finalized += 1
        return finished

    def sweep(self, now: float | None = None) -> list[FlowRecord]:
        current = time.time() if now is None else now
        expired = [key for key, state in self._flows.items() if state.should_finalize(current, self.config)]
        finished: list[FlowRecord] = []
        for key in expired:
            state = self._flows.pop(key, None)
            if state is not None:
                finished.append(state.snapshot())
                self.finalized += 1
        return finished

    def flush(self) -> list[FlowRecord]:
        finished = [state.snapshot() for state in self._flows.values()]
        self.finalized += len(finished)
        self._flows.clear()
        return finished

    def stats(self) -> dict[str, int]:
        return {
            "active": self.active_count,
            "created": self.created,
            "finalized": self.finalized,
            "evicted": self.evicted,
            "unsupported_packets": self.unsupported_packets,
            "malformed_packets": self.malformed_packets,
        }


def summarize_records(records: Iterable[FlowRecord]) -> dict[str, int]:
    records = list(records)
    return {
        "flows": len(records),
        "tcp": sum(1 for record in records if record.is_tcp),
        "udp": sum(1 for record in records if record.is_udp),
        "packets": sum(record.packet_count for record in records),
        "bytes": sum(record.byte_count for record in records),
    }
