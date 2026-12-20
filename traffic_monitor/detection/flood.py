"""Threshold-based flood detection.

Counts are aggregated by destination (IP, port, protocol, sub-type), which
also catches multi-source floods.  SYN packets are counted separately from
completed TCP traffic.  Thresholds are deliberately configurable because
"normal" pps differs enormously between networks.
"""

from __future__ import annotations

import math
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Deque

from ..config import FloodConfig
from ..models import Event, Packet, make_event_id
from .flow_table import FlowState

TCP_SYN = 0x02
TCP_ACK = 0x10


@dataclass
class _Entry:
    ts: float
    src_ip: str
    src_mac: str
    length: int


@dataclass
class _Bucket:
    dst_ip: str
    dst_port: int
    protocol: str
    sub_type: str
    entries: Deque[_Entry] = field(default_factory=deque)
    src_counts: Counter = field(default_factory=Counter)
    src_macs: dict[str, str] = field(default_factory=dict)
    byte_total: int = 0
    dst_mac: str = ""
    last_emit: float = -math.inf

    def add(self, packet: Packet, max_packets: int) -> None:
        entry = _Entry(
            ts=packet.ts,
            src_ip=packet.src_ip,
            src_mac=packet.src_mac or "",
            length=packet.length,
        )
        self.entries.append(entry)
        self.src_counts[packet.src_ip] += 1
        if packet.src_mac:
            self.src_macs[packet.src_ip] = packet.src_mac
        if packet.dst_mac and not self.dst_mac:
            self.dst_mac = packet.dst_mac
        self.byte_total += packet.length
        while len(self.entries) > max_packets:
            self._remove_oldest()

    def _remove_oldest(self) -> None:
        entry = self.entries.popleft()
        self.byte_total -= entry.length
        self.src_counts[entry.src_ip] -= 1
        if self.src_counts[entry.src_ip] <= 0:
            del self.src_counts[entry.src_ip]

    def prune(self, now: float, window_seconds: float) -> None:
        cutoff = now - window_seconds
        while self.entries and self.entries[0].ts < cutoff:
            self._remove_oldest()


class FloodDetector:
    def __init__(self, config: FloodConfig):
        self.config = config
        self._buckets: dict[tuple[str, int, str, str], _Bucket] = {}

    def _classify(self, packet: Packet) -> tuple[str, float] | None:
        if packet.protocol == "TCP":
            if not (packet.tcp_flags & TCP_SYN) or (packet.tcp_flags & TCP_ACK):
                return None
            return "SYN_Flood", self.config.syn_pps
        if packet.protocol == "UDP":
            return "UDP_Flood", self.config.udp_pps
        if packet.protocol == "ICMP":
            return "ICMP_Flood", self.config.icmp_pps
        return None

    def process(self, packet: Packet, flow: FlowState) -> list[Event]:
        if not self.config.enabled:
            return []
        classified = self._classify(packet)
        if classified is None:
            return []
        sub_type, threshold = classified
        key = (packet.dst_ip, packet.dst_port, packet.protocol, sub_type)
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = _Bucket(
                dst_ip=packet.dst_ip,
                dst_port=packet.dst_port,
                protocol=packet.protocol,
                sub_type=sub_type,
            )
            self._buckets[key] = bucket

        window = max(0.001, self.config.window_seconds)
        bucket.prune(packet.ts, window)
        bucket.add(packet, max(1, self.config.max_window_packets))

        count = len(bucket.entries)
        if count < self.config.min_packets:
            return []
        pps = count / window
        if pps < threshold:
            return []
        if packet.ts - bucket.last_emit < self.config.cooldown_seconds:
            return []
        bucket.last_emit = packet.ts

        top_src, top_count = bucket.src_counts.most_common(1)[0]
        start_time = int(bucket.entries[0].ts)
        end_time = int(packet.ts)
        event = Event(
            event_id=make_event_id(
                "flood",
                sub_type,
                bucket.dst_ip,
                bucket.dst_port,
                bucket.protocol,
                start_time,
            ),
            category="Flood",
            sub_type=sub_type,
            src_ip=top_src,
            src_mac=bucket.src_macs.get(top_src, ""),
            src_port=0,
            dst_ip=bucket.dst_ip,
            dst_mac=bucket.dst_mac,
            dst_port=bucket.dst_port,
            protocol=bucket.protocol,
            packet_count=count,
            byte_count=bucket.byte_total,
            pps=round(pps, 3),
            bps=round(bucket.byte_total * 8 / window, 3),
            start_time=start_time,
            end_time=end_time,
            engine_source="flood-engine",
            severity=4,
            extra={
                "window_seconds": window,
                "threshold_pps": threshold,
                "unique_src_count": len(bucket.src_counts),
                "top_src": top_src,
                "top_src_packets": top_count,
                "top_src_share": round(top_count / count, 4),
                "flow_id": flow.flow_id,
                "flow_packet_count": flow.packet_count,
                "note": "aggregated by destination; src_ip is the top source",
            },
        )
        return [event]

    def prune_idle(self, now: float) -> None:
        idle_after = max(self.config.window_seconds * 10, self.config.cooldown_seconds * 3)
        stale = [
            key
            for key, bucket in self._buckets.items()
            if not bucket.entries or now - bucket.entries[-1].ts > idle_after
        ]
        for key in stale:
            del self._buckets[key]
