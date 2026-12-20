"""Core packet, flow and alert data structures."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class Packet:
    ts: float
    src_mac: str | None
    dst_mac: str | None
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    payload: bytes = b""
    tcp_flags: int = 0
    tcp_seq: int = 0
    tcp_ack: int = 0
    tcp_window: int = 0
    tcp_timestamp: int | None = None
    tcp_timestamp_echo: int | None = None
    ip_version: int = 4
    vlan: int | None = None
    fragmented: bool = False


@dataclass(frozen=True, slots=True)
class FlowKey:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str

    def __str__(self) -> str:
        return (
            f"{self.src_ip}:{self.src_port}->{self.dst_ip}:{self.dst_port}"
            f"/{self.protocol}"
        )


def make_event_id(kind: str, *parts: Any) -> str:
    raw = "|".join(str(part) for part in (kind, *parts))
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10].upper()
    return f"EVT-{time.strftime('%Y%m%d')}-{digest}"


@dataclass
class Event:
    event_id: str
    category: str
    sub_type: str
    src_ip: str
    src_mac: str
    src_port: int
    dst_ip: str
    dst_mac: str
    dst_port: int
    protocol: str
    packet_count: int
    byte_count: int
    pps: float
    bps: float
    start_time: int
    end_time: int
    engine_source: str
    extra: dict[str, Any] = field(default_factory=dict)
    severity: int = 4
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "category": self.category,
            "sub_type": self.sub_type,
            "src_ip": self.src_ip,
            "src_mac": self.src_mac,
            "src_port": int(self.src_port),
            "dst_ip": self.dst_ip,
            "dst_mac": self.dst_mac,
            "dst_port": int(self.dst_port),
            "protocol": self.protocol,
            "packet_count": int(self.packet_count),
            "byte_count": int(self.byte_count),
            "pps": float(self.pps),
            "bps": float(self.bps),
            "start_time": int(self.start_time),
            "end_time": int(self.end_time),
            "engine_source": self.engine_source,
            "extra": self.extra,
            "severity": int(self.severity),
            "created_at": float(self.created_at),
        }
