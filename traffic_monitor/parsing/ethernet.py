"""Ethernet / IPv4 / IPv6 / TCP / UDP / ICMP parsing.

Only the fields needed by the detectors are decoded.  Checksums are not
validated; malformed or unsupported frames return ``None``.
"""

from __future__ import annotations

import socket
import struct

from ..models import Packet

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
VLAN_ETHERTYPES = (0x8100, 0x88A8, 0x9100)


def _mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


def _u16(raw: bytes) -> int:
    return struct.unpack("!H", raw)[0]


def _parse_tcp_options(options: bytes) -> tuple[int | None, int | None]:
    """Return (timestamp value, timestamp echo) from TCP options.

    Only option kind 8 (timestamp, length 10) is needed.  Malformed options
    stop parsing; the packet itself is still usable.
    """
    timestamp: int | None = None
    echo: int | None = None
    index = 0
    while index < len(options):
        kind = options[index]
        if kind == 0:  # End of option list
            break
        if kind == 1:  # No-op padding
            index += 1
            continue
        if index + 1 >= len(options):
            break
        length = options[index + 1]
        if length < 2 or index + length > len(options):
            break
        if kind == 8 and length == 10:
            timestamp, echo = struct.unpack_from("!II", options, index + 2)
        index += length
    return timestamp, echo


def _parse_tcp(
    data: bytes,
    offset: int,
    end: int,
    *,
    ts: float,
    src_mac: str | None,
    dst_mac: str | None,
    src_ip: str,
    dst_ip: str,
    length: int,
    ip_version: int,
    vlan: int | None,
    fragmented: bool,
) -> Packet | None:
    if offset + 20 > end:
        return None
    src_port, dst_port, seq, ack = struct.unpack_from("!HHII", data, offset)
    data_offset = (data[offset + 12] >> 4) * 4
    if data_offset < 20 or data_offset > 60 or offset + data_offset > end:
        return None
    flags = data[offset + 13]
    window = _u16(data[offset + 14 : offset + 16])
    timestamp, timestamp_echo = _parse_tcp_options(
        data[offset + 20 : offset + data_offset]
    )
    payload = data[offset + data_offset : end]
    return Packet(
        ts=ts,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol="TCP",
        length=length,
        payload=payload,
        tcp_flags=flags,
        tcp_seq=seq,
        tcp_ack=ack,
        tcp_window=window,
        tcp_timestamp=timestamp,
        tcp_timestamp_echo=timestamp_echo,
        ip_version=ip_version,
        vlan=vlan,
        fragmented=fragmented,
    )


def _parse_udp(
    data: bytes,
    offset: int,
    end: int,
    *,
    ts: float,
    src_mac: str | None,
    dst_mac: str | None,
    src_ip: str,
    dst_ip: str,
    length: int,
    ip_version: int,
    vlan: int | None,
    fragmented: bool,
) -> Packet | None:
    if offset + 8 > end:
        return None
    src_port, dst_port, udp_len = struct.unpack_from("!HHH", data, offset)
    payload_end = min(end, offset + max(udp_len, 8))
    return Packet(
        ts=ts,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol="UDP",
        length=length,
        payload=data[offset + 8 : payload_end],
        ip_version=ip_version,
        vlan=vlan,
        fragmented=fragmented,
    )


def _parse_icmp(
    data: bytes,
    offset: int,
    end: int,
    *,
    ts: float,
    src_mac: str | None,
    dst_mac: str | None,
    src_ip: str,
    dst_ip: str,
    length: int,
    ip_version: int,
    vlan: int | None,
    fragmented: bool,
) -> Packet | None:
    if offset + 4 > end:
        return None
    payload_offset = min(end, offset + 8)
    return Packet(
        ts=ts,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=0,
        dst_port=0,
        protocol="ICMP",
        length=length,
        payload=data[payload_offset:end],
        ip_version=ip_version,
        vlan=vlan,
        fragmented=fragmented,
    )


def _parse_l4(
    protocol: int,
    data: bytes,
    offset: int,
    end: int,
    *,
    ts: float,
    src_mac: str | None,
    dst_mac: str | None,
    src_ip: str,
    dst_ip: str,
    length: int,
    ip_version: int,
    vlan: int | None,
    fragmented: bool,
) -> Packet | None:
    kwargs = dict(
        ts=ts,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=src_ip,
        dst_ip=dst_ip,
        length=length,
        ip_version=ip_version,
        vlan=vlan,
        fragmented=fragmented,
    )
    if protocol == 6:
        return _parse_tcp(data, offset, end, **kwargs)
    if protocol == 17:
        return _parse_udp(data, offset, end, **kwargs)
    if protocol in (1, 58):
        return _parse_icmp(data, offset, end, **kwargs)
    return None


def _parse_ipv4(
    data: bytes,
    offset: int,
    *,
    ts: float,
    wire_length: int,
    src_mac: str | None,
    dst_mac: str | None,
    vlan: int | None,
) -> Packet | None:
    if offset + 20 > len(data):
        return None
    version_ihl = data[offset]
    if version_ihl >> 4 != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20 or offset + ihl > len(data):
        return None
    total_len = _u16(data[offset + 2 : offset + 4])
    if total_len < ihl:
        return None
    ip_end = min(len(data), offset + total_len)
    protocol = data[offset + 9]
    flags_frag = _u16(data[offset + 6 : offset + 8])
    frag_offset = flags_frag & 0x1FFF
    if frag_offset != 0:
        # Non-first fragments do not contain a transport header.
        return None
    fragmented = bool(flags_frag & 0x2000)
    src_ip = socket.inet_ntop(socket.AF_INET, data[offset + 12 : offset + 16])
    dst_ip = socket.inet_ntop(socket.AF_INET, data[offset + 16 : offset + 20])
    return _parse_l4(
        protocol,
        data,
        offset + ihl,
        ip_end,
        ts=ts,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=src_ip,
        dst_ip=dst_ip,
        length=wire_length,
        ip_version=4,
        vlan=vlan,
        fragmented=fragmented,
    )


def _parse_ipv6(
    data: bytes,
    offset: int,
    *,
    ts: float,
    wire_length: int,
    src_mac: str | None,
    dst_mac: str | None,
    vlan: int | None,
) -> Packet | None:
    if offset + 40 > len(data):
        return None
    if data[offset] >> 4 != 6:
        return None
    payload_len = _u16(data[offset + 4 : offset + 6])
    next_header = data[offset + 6]
    ip_end = min(len(data), offset + 40 + payload_len)
    src_ip = socket.inet_ntop(socket.AF_INET6, data[offset + 8 : offset + 24])
    dst_ip = socket.inet_ntop(socket.AF_INET6, data[offset + 24 : offset + 40])
    cursor = offset + 40
    fragmented = False

    # Walk a small, bounded chain of extension headers.
    for _ in range(8):
        if next_header in (0, 43, 60):
            if cursor + 2 > ip_end:
                return None
            length = (data[cursor + 1] + 1) * 8
            if cursor + length > ip_end:
                return None
            next_header = data[cursor]
            cursor += length
        elif next_header == 44:  # Fragment header
            if cursor + 8 > ip_end:
                return None
            frag_field = _u16(data[cursor + 2 : cursor + 4])
            if frag_field & 0xFFF8:
                return None
            fragmented = True
            next_header = data[cursor]
            cursor += 8
        elif next_header == 51:  # Authentication header
            if cursor + 2 > ip_end:
                return None
            length = (data[cursor + 1] + 2) * 4
            if cursor + length > ip_end:
                return None
            next_header = data[cursor]
            cursor += length
        else:
            break
    else:
        return None

    return _parse_l4(
        next_header,
        data,
        cursor,
        ip_end,
        ts=ts,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=src_ip,
        dst_ip=dst_ip,
        length=wire_length,
        ip_version=6,
        vlan=vlan,
        fragmented=fragmented,
    )


def parse_ethertype(
    ethertype: int,
    data: bytes,
    offset: int,
    *,
    ts: float,
    wire_length: int,
    src_mac: str | None = None,
    dst_mac: str | None = None,
    vlan: int | None = None,
) -> Packet | None:
    if ethertype == ETHERTYPE_IPV4:
        return _parse_ipv4(
            data,
            offset,
            ts=ts,
            wire_length=wire_length,
            src_mac=src_mac,
            dst_mac=dst_mac,
            vlan=vlan,
        )
    if ethertype == ETHERTYPE_IPV6:
        return _parse_ipv6(
            data,
            offset,
            ts=ts,
            wire_length=wire_length,
            src_mac=src_mac,
            dst_mac=dst_mac,
            vlan=vlan,
        )
    return None


def parse_ethernet_frame(
    data: bytes, ts: float, wire_length: int | None = None
) -> Packet | None:
    if len(data) < 14:
        return None
    dst_mac = _mac(data[0:6])
    src_mac = _mac(data[6:12])
    ethertype = _u16(data[12:14])
    offset = 14
    vlan = None
    while ethertype in VLAN_ETHERTYPES:
        if len(data) < offset + 4:
            return None
        tci, ethertype = struct.unpack_from("!HH", data, offset)
        vlan = tci & 0x0FFF
        offset += 4
    return parse_ethertype(
        ethertype,
        data,
        offset,
        ts=ts,
        wire_length=wire_length or len(data),
        src_mac=src_mac,
        dst_mac=dst_mac,
        vlan=vlan,
    )


def parse_raw_ip(data: bytes, ts: float, wire_length: int | None = None) -> Packet | None:
    if not data:
        return None
    version = data[0] >> 4
    if version == 4:
        return _parse_ipv4(
            data,
            0,
            ts=ts,
            wire_length=wire_length or len(data),
            src_mac=None,
            dst_mac=None,
            vlan=None,
        )
    if version == 6:
        return _parse_ipv6(
            data,
            0,
            ts=ts,
            wire_length=wire_length or len(data),
            src_mac=None,
            dst_mac=None,
            vlan=None,
        )
    return None


def parse_linux_sll(data: bytes, ts: float, wire_length: int | None = None) -> Packet | None:
    if len(data) < 16:
        return None
    protocol = _u16(data[14:16])
    return parse_ethertype(
        protocol,
        data,
        16,
        ts=ts,
        wire_length=wire_length or len(data),
        src_mac=None,
        dst_mac=None,
    )


def parse_linux_sll2(data: bytes, ts: float, wire_length: int | None = None) -> Packet | None:
    if len(data) < 20:
        return None
    protocol = _u16(data[0:2])
    return parse_ethertype(
        protocol,
        data,
        20,
        ts=ts,
        wire_length=wire_length or len(data),
        src_mac=None,
        dst_mac=None,
    )
