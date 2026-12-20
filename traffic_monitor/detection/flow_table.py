"""Bidirectional-agnostic per-direction flow table.

Each key is a directional five-tuple.  The table is intentionally small and
in-memory; it provides context for alerts and is not a full session tracker.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from ..models import FlowKey, Packet


@dataclass
class FlowState:
    key: FlowKey
    first_ts: float
    last_ts: float
    packet_count: int = 0
    byte_count: int = 0
    syn_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    fin_count: int = 0
    last_tcp_seq: int | None = None
    last_payload_hash: str | None = None

    @property
    def flow_id(self) -> str:
        return str(self.key)

    def snapshot(self) -> dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "first_ts": self.first_ts,
            "last_ts": self.last_ts,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "syn_count": self.syn_count,
            "ack_count": self.ack_count,
            "rst_count": self.rst_count,
            "fin_count": self.fin_count,
            "last_tcp_seq": self.last_tcp_seq,
            "last_payload_hash": self.last_payload_hash,
        }


def flow_key(packet: Packet) -> FlowKey:
    return FlowKey(
        src_ip=packet.src_ip,
        src_port=packet.src_port,
        dst_ip=packet.dst_ip,
        dst_port=packet.dst_port,
        protocol=packet.protocol,
    )


class FlowTable:
    def __init__(self, *, idle_timeout: float = 300.0, max_flows: int = 200_000):
        self.idle_timeout = idle_timeout
        self.max_flows = max_flows
        self._flows: dict[FlowKey, FlowState] = {}
        self._updates = 0

    def update(self, packet: Packet) -> FlowState:
        key = flow_key(packet)
        state = self._flows.get(key)
        if state is None:
            state = FlowState(key=key, first_ts=packet.ts, last_ts=packet.ts)
            self._flows[key] = state
        state.last_ts = packet.ts
        state.packet_count += 1
        state.byte_count += packet.length
        if packet.protocol == "TCP":
            if packet.tcp_flags & 0x02:
                state.syn_count += 1
            if packet.tcp_flags & 0x10:
                state.ack_count += 1
            if packet.tcp_flags & 0x04:
                state.rst_count += 1
            if packet.tcp_flags & 0x01:
                state.fin_count += 1
            state.last_tcp_seq = packet.tcp_seq
        if packet.payload:
            state.last_payload_hash = hashlib.sha256(packet.payload).hexdigest()

        self._updates += 1
        if self._updates % 2048 == 0 or len(self._flows) > self.max_flows:
            self.prune(packet.ts)
        return state

    def get(self, key: FlowKey) -> FlowState | None:
        return self._flows.get(key)

    def prune(self, now: float) -> None:
        cutoff = now - self.idle_timeout
        stale = [key for key, state in self._flows.items() if state.last_ts < cutoff]
        for key in stale:
            del self._flows[key]

        if len(self._flows) > self.max_flows:
            # Evict the oldest 10% rather than scanning on every packet.
            ordered = sorted(self._flows.items(), key=lambda item: item[1].last_ts)
            remove_count = max(1, len(ordered) // 10)
            for key, _state in ordered[:remove_count]:
                del self._flows[key]

    def __len__(self) -> int:
        return len(self._flows)
