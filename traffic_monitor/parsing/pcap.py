"""Minimal classic-PCAP and PCAPNG readers (standard library only).

Supported link types: Ethernet, raw IP, Linux SLL/SLL2, BSD loopback.
PCAPNG support covers SHB / IDB / EPB / SPB and the obsolete Packet Block,
which is enough for captures produced by tcpdump, tshark and Wireshark.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import BinaryIO, Iterator

from ..models import Packet
from .ethernet import (
    parse_ethernet_frame,
    parse_linux_sll,
    parse_linux_sll2,
    parse_raw_ip,
)

_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_MAX_PACKET_BYTES = 16 * 1024 * 1024


def _read_exact(handle: BinaryIO, size: int) -> bytes:
    data = handle.read(size)
    if len(data) != size:
        raise EOFError
    return data


def _linktype(data: bytes, linktype: int, ts: float, wire_length: int) -> Packet | None:
    if linktype == 1:  # LINKTYPE_ETHERNET
        return parse_ethernet_frame(data, ts, wire_length)
    if linktype in (12, 101):  # DLT_RAW variants
        return parse_raw_ip(data, ts, wire_length)
    if linktype == 113:  # LINKTYPE_LINUX_SLL
        return parse_linux_sll(data, ts, wire_length)
    if linktype == 276:  # LINKTYPE_LINUX_SLL2
        return parse_linux_sll2(data, ts, wire_length)
    if linktype in (0, 108):  # BSD loopback / null
        if len(data) < 4:
            return None
        return parse_raw_ip(data[4:], ts, wire_length)
    if linktype == 228:  # LINKTYPE_IPV4
        return parse_raw_ip(data, ts, wire_length)
    if linktype == 229:  # LINKTYPE_IPV6
        return parse_raw_ip(data, ts, wire_length)
    return None


def _read_classic(handle: BinaryIO, magic: bytes) -> Iterator[Packet]:
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError("不是受支持的 PCAP 文件（magic 不匹配）")

    nanosecond = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    try:
        _, _, _, _, _, linktype = struct.unpack(
            endian + "HHiiII", _read_exact(handle, 20)
        )
    except EOFError:
        return

    scale = 1_000_000_000 if nanosecond else 1_000_000
    record = struct.Struct(endian + "IIII")
    while True:
        header = handle.read(16)
        if not header:
            return
        if len(header) != 16:
            return
        ts_sec, ts_frac, captured_len, wire_length = record.unpack(header)
        if captured_len > _MAX_PACKET_BYTES:
            raise ValueError(f"PCAP 报文长度异常：{captured_len}")
        data = handle.read(captured_len)
        if len(data) != captured_len:
            return
        ts = ts_sec + ts_frac / scale
        packet = _linktype(data, linktype, ts, wire_length)
        if packet is not None:
            yield packet


def _options(data: bytes, endian: str) -> Iterator[tuple[int, bytes]]:
    cursor = 0
    while cursor + 4 <= len(data):
        code, length = struct.unpack_from(endian + "HH", data, cursor)
        cursor += 4
        if code == 0:
            return
        value = data[cursor : cursor + length]
        cursor += (length + 3) & ~3
        yield code, value


def _read_pcapng(handle: BinaryIO) -> Iterator[Packet]:
    # The first block is a Section Header Block.  Its total length is written
    # in the section's byte order, so try both interpretations and use the
    # byte-order magic inside the block to decide.
    raw_len = _read_exact(handle, 4)
    little_len = struct.unpack("<I", raw_len)[0]
    big_len = struct.unpack(">I", raw_len)[0]
    total_len = little_len if 12 <= little_len <= _MAX_PACKET_BYTES else big_len
    if not 12 <= total_len <= _MAX_PACKET_BYTES:
        raise ValueError("PCAPNG 块长度异常")
    body = _read_exact(handle, total_len - 12)
    trailer = _read_exact(handle, 4)
    if body[:4] == b"\x4d\x3c\x2b\x1a":
        endian = "<"
    elif body[:4] == b"\x1a\x2b\x3c\x4d":
        endian = ">"
    else:
        raise ValueError("PCAPNG 字节序标记异常")
    if struct.unpack(endian + "I", trailer)[0] != total_len:
        raise ValueError("PCAPNG 块尾长度不一致")

    interfaces: list[tuple[int, float]] = []

    while True:
        header = handle.read(8)
        if not header:
            return
        if len(header) != 8:
            return
        block_type, block_len = struct.unpack(endian + "II", header)
        if block_len < 12 or block_len > _MAX_PACKET_BYTES:
            raise ValueError(f"PCAPNG 块长度异常：{block_len}")
        body = handle.read(block_len - 12)
        if len(body) != block_len - 12:
            return
        trailer = handle.read(4)
        if len(trailer) != 4:
            return
        if struct.unpack(endian + "I", trailer)[0] != block_len:
            raise ValueError("PCAPNG 块尾长度不一致")

        if block_type == 0x0A0D0D0A:  # New section
            interfaces = []
            continue

        if block_type == 1:  # Interface Description Block
            if len(body) < 8:
                continue
            linktype = struct.unpack_from(endian + "H", body, 0)[0]
            resolution = 1e-6
            for code, value in _options(body[8:], endian):
                if code == 9 and value:  # if_tsresol
                    exponent = value[0]
                    if exponent & 0x80:
                        resolution = 2.0 ** -(exponent & 0x7F)
                    else:
                        resolution = 10.0 ** -exponent
            interfaces.append((linktype, resolution))
            continue

        if block_type == 6:  # Enhanced Packet Block
            if len(body) < 20:
                continue
            iface_id, ts_high, ts_low, captured_len, wire_length = struct.unpack_from(
                endian + "IIIII", body, 0
            )
            if captured_len > _MAX_PACKET_BYTES or 20 + captured_len > len(body):
                continue
            if iface_id >= len(interfaces):
                continue
            linktype, resolution = interfaces[iface_id]
            ts = ((ts_high << 32) | ts_low) * resolution
            data = body[20 : 20 + captured_len]
            packet = _linktype(data, linktype, ts, wire_length)
            if packet is not None:
                yield packet
            continue

        if block_type == 3:  # Simple Packet Block
            if len(body) < 4 or not interfaces:
                continue
            wire_length = struct.unpack_from(endian + "I", body, 0)[0]
            data = body[4:]
            linktype, _ = interfaces[0]
            packet = _linktype(data, linktype, 0.0, wire_length)
            if packet is not None:
                yield packet
            continue

        if block_type == 2:  # Obsolete Packet Block
            if len(body) < 20:
                continue
            iface_id = struct.unpack_from(endian + "H", body, 0)[0]
            ts_high, ts_low, captured_len, wire_length = struct.unpack_from(
                endian + "IIII", body, 4
            )
            if iface_id >= len(interfaces):
                continue
            if captured_len > _MAX_PACKET_BYTES or 20 + captured_len > len(body):
                continue
            linktype, resolution = interfaces[iface_id]
            ts = ((ts_high << 32) | ts_low) * resolution
            data = body[20 : 20 + captured_len]
            packet = _linktype(data, linktype, ts, wire_length)
            if packet is not None:
                yield packet


def read_packets(path: str | Path) -> Iterator[Packet]:
    """Stream packets from a classic PCAP or PCAPNG file."""
    path = Path(path)
    with path.open("rb") as handle:
        magic = handle.read(4)
        if len(magic) != 4:
            raise ValueError("抓包文件为空或过短")
        if magic == _PCAPNG_MAGIC:
            yield from _read_pcapng(handle)
        else:
            yield from _read_classic(handle, magic)
