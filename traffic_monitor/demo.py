"""Synthetic PCAP generator used for offline development and demos.

No packets are transmitted.  The generated capture contains normal traffic,
a SYN flood, a UDP flood, plaintext sensitive strings and six replay
patterns so the full pipeline can be exercised on Windows or on a machine
without capture privileges.
"""

from __future__ import annotations

import socket
import struct
import time
from pathlib import Path

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10


def _mac(value: str) -> bytes:
    return bytes.fromhex(value.replace(":", ""))


def _ethernet(src_mac: str, dst_mac: str, ethertype: int = 0x0800) -> bytes:
    return struct.pack("!6s6sH", _mac(dst_mac), _mac(src_mac), ethertype)


def _ipv4(src: str, dst: str, protocol: int, payload: bytes, ident: int = 0) -> bytes:
    total_len = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ident & 0xFFFF,
        0,
        64,
        protocol,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return header + payload


def _tcp(
    sport: int,
    dport: int,
    *,
    seq: int = 0,
    ack: int = 0,
    flags: int = TCP_PSH | TCP_ACK,
    payload: bytes = b"",
    window: int = 65535,
    options: bytes = b"",
) -> bytes:
    if len(options) % 4:
        raise ValueError("TCP options must be a multiple of 4 bytes")
    data_offset = 5 + len(options) // 4
    if data_offset > 15:
        raise ValueError("TCP options exceed the 40-byte limit")
    header = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq,
        ack,
        data_offset << 4,
        flags,
        window,
        0,
        0,
    )
    return header + options + payload


def _tcp_timestamp_option(tsval: int, tsecr: int = 0) -> bytes:
    """Build a 12-byte TCP timestamp option padded to a 4-byte boundary."""
    return struct.pack("!BBII", 8, 10, tsval, tsecr) + b"\x01\x01"


def _udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def _icmp(payload: bytes = b"") -> bytes:
    return struct.pack("!BBHHH", 8, 0, 0, 0, 1) + payload


def build_tcp(
    *,
    src_mac: str = "02:00:00:00:00:01",
    dst_mac: str = "02:00:00:00:00:02",
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    seq: int = 0,
    ack: int = 0,
    flags: int = TCP_PSH | TCP_ACK,
    payload: bytes = b"",
    window: int = 65535,
    options: bytes = b"",
    ident: int = 0,
) -> bytes:
    return _ethernet(src_mac, dst_mac) + _ipv4(
        src_ip,
        dst_ip,
        6,
        _tcp(
            sport,
            dport,
            seq=seq,
            ack=ack,
            flags=flags,
            payload=payload,
            window=window,
            options=options,
        ),
        ident,
    )


def build_udp(
    *,
    src_mac: str = "02:00:00:00:00:01",
    dst_mac: str = "02:00:00:00:00:02",
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes = b"",
    ident: int = 0,
) -> bytes:
    return _ethernet(src_mac, dst_mac) + _ipv4(
        src_ip, dst_ip, 17, _udp(sport, dport, payload), ident
    )


def build_icmp(
    *,
    src_mac: str = "02:00:00:00:00:01",
    dst_mac: str = "02:00:00:00:00:02",
    src_ip: str,
    dst_ip: str,
    payload: bytes = b"",
    ident: int = 0,
) -> bytes:
    return _ethernet(src_mac, dst_mac) + _ipv4(
        src_ip, dst_ip, 1, _icmp(payload), ident
    )


def write_pcap(path: str | Path, packets: list[tuple[float, bytes]]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame in sorted(packets, key=lambda item: item[0]):
            seconds = int(ts)
            microseconds = int((ts - seconds) * 1_000_000)
            handle.write(
                struct.pack("<IIII", seconds, microseconds, len(frame), len(frame))
            )
            handle.write(frame)


def generate_demo_pcap(path: str | Path) -> dict[str, object]:
    base = time.time() - 30.0
    packets: list[tuple[float, bytes]] = []

    # Normal TCP traffic: below the SYN/UDP thresholds.
    for index in range(20):
        packets.append(
            (
                base + index * 0.4,
                build_tcp(
                    src_ip="10.0.1.10",
                    dst_ip="10.0.0.50",
                    sport=40000,
                    dport=443,
                    seq=1000 + index * 100,
                    ack=2000,
                    payload=(
                        f"GET /item/{index} HTTP/1.1\r\nHost: demo.local\r\n\r\n"
                    ).encode("ascii"),
                    ident=index,
                ),
            )
        )

    # Normal UDP DNS-like traffic.
    for index in range(10):
        packets.append(
            (
                base + 1.0 + index * 0.5,
                build_udp(
                    src_ip="10.0.1.11",
                    dst_ip="10.0.0.53",
                    sport=50000 + index,
                    dport=53,
                    payload=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00",
                    ident=100 + index,
                ),
            )
        )

    # SYN flood: 300 SYN packets in roughly 0.6 s.
    for index in range(300):
        packets.append(
            (
                base + 10.0 + index * 0.002,
                build_tcp(
                    src_ip=f"10.0.2.{index % 200 + 1}",
                    dst_ip="10.0.0.50",
                    sport=1024 + index % 5000,
                    dport=80,
                    seq=index * 7919,
                    flags=TCP_SYN,
                    ident=index,
                ),
            )
        )

    # UDP flood: 1500 packets in roughly 0.75 s.
    for index in range(1500):
        packets.append(
            (
                base + 15.0 + index * 0.0005,
                build_udp(
                    src_ip=f"10.0.3.{index % 200 + 1}",
                    dst_ip="10.0.0.50",
                    sport=20000 + index % 10000,
                    dport=53,
                    payload=b"x" * 32,
                    ident=index,
                ),
            )
        )

    # Plaintext sensitive strings.  These are obviously synthetic test values.
    # Each request has a unique id so it does not look like payload replay.
    for index in range(5):
        sensitive_payload = (
            b"POST /login HTTP/1.1\r\nHost: demo.local\r\n\r\n"
            b"id=110101199001011234&phone=13800138000&token=DEMO_SECRET&rid="
            + str(index).encode("ascii")
        )
        packets.append(
            (
                base + 20.0 + index * 0.1,
                build_tcp(
                    src_ip="10.0.1.20",
                    dst_ip="10.0.0.60",
                    sport=41000,
                    dport=80,
                    seq=5000 + index * 200,
                    ack=6000,
                    payload=sensitive_payload,
                    ident=200 + index,
                ),
            )
        )

    # Replay 1: TCP sequence regression.
    # The second packet jumps far backwards, which is not ordinary reordering.
    for index, seq in enumerate((3249283866, 1791037214)):
        packets.append(
            (
                base + 24.0 + index * 0.2,
                build_tcp(
                    src_ip="10.25.61.120",
                    dst_ip="10.25.61.122",
                    sport=45540,
                    dport=55700,
                    seq=seq,
                    ack=1000,
                    payload=b"session-token=replay-demo",
                    ident=300 + index,
                ),
            )
        )

    # Replay 2: the same TCP request body sent in new segments (session or
    # transaction replay).  Sequence numbers increase normally.
    tcp_replay_payload = (
        b"POST /transfer HTTP/1.1\r\nHost: demo.local\r\n\r\n"
        b"amount=100&to=alice"
    )
    for index in range(4):
        packets.append(
            (
                base + 26.0 + index * 0.2,
                build_tcp(
                    src_ip="10.0.1.30",
                    dst_ip="10.0.0.70",
                    sport=42000,
                    dport=8080,
                    seq=7000 + index * 100,
                    ack=9000,
                    payload=tcp_replay_payload,
                    ident=310 + index,
                ),
            )
        )

    # Replay 3: the same UDP datagram repeated on one five-tuple.
    udp_replay_payload = b"\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00replay"
    for index in range(4):
        packets.append(
            (
                base + 27.0 + index * 0.2,
                build_udp(
                    src_ip="10.0.1.40",
                    dst_ip="10.0.0.80",
                    sport=53000,
                    dport=5353,
                    payload=udp_replay_payload,
                    ident=320 + index,
                ),
            )
        )

    # Replay 4: TCP timestamp regression.  Sequence numbers advance normally,
    # but the timestamp value jumps backwards.
    for index, tsval in enumerate((500_000, 400_000)):
        packets.append(
            (
                base + 30.0 + index * 0.2,
                build_tcp(
                    src_ip="10.0.1.50",
                    dst_ip="10.0.0.90",
                    sport=43000,
                    dport=8080,
                    seq=8000 + index * 100,
                    ack=1000,
                    payload=f"timestamp-regression-{index}".encode("ascii"),
                    options=_tcp_timestamp_option(tsval, 1000),
                    ident=330 + index,
                ),
            )
        )

    # Replay 5: TCP timestamp rate anomaly.  Normal samples advance at about
    # 1000 timestamp units per second, then one packet jumps far ahead.
    for index in range(6):
        packets.append(
            (
                base + 31.0 + index * 0.1,
                build_tcp(
                    src_ip="10.0.1.60",
                    dst_ip="10.0.0.91",
                    sport=43100,
                    dport=8080,
                    seq=9000 + index * 100,
                    ack=2000,
                    payload=f"timestamp-rate-{index}".encode("ascii"),
                    options=_tcp_timestamp_option(1000 + index * 100, 2000),
                    ident=340 + index,
                ),
            )
        )
    packets.append(
        (
            base + 31.6,
            build_tcp(
                src_ip="10.0.1.60",
                dst_ip="10.0.0.91",
                sport=43100,
                dport=8080,
                seq=9600,
                ack=2000,
                payload=b"timestamp-rate-spike",
                options=_tcp_timestamp_option(10_000_000, 2000),
                ident=346,
            ),
        )
    )

    # Replay 6: the same TCP header and payload appear on two different
    # five-tuples after the cross-connection cooldown.  This is the
    # fingerprint-match case: a complete segment replayed in a new connection.
    fingerprint_payload = (
        b"POST /pay HTTP/1.1\r\nHost: demo.local\r\n\r\n"
        b"amount=100&to=bob"
    )
    fingerprint_options = _tcp_timestamp_option(7000, 6000)
    for index, sport in enumerate((43200, 43201)):
        packets.append(
            (
                base + 33.0 + index * 6.0,
                build_tcp(
                    src_ip="10.0.1.70",
                    dst_ip="10.0.0.92",
                    sport=sport,
                    dport=8080,
                    seq=12000,
                    ack=13000,
                    flags=TCP_PSH | TCP_ACK,
                    payload=fingerprint_payload,
                    window=32768,
                    options=fingerprint_options,
                    ident=350 + index,
                ),
            )
        )

    write_pcap(path, packets)
    return {
        "path": str(path),
        "packets": len(packets),
        "scenarios": [
            "normal",
            "SYN flood",
            "UDP flood",
            "sensitive strings",
            "TCP sequence replay",
            "TCP duplicate-payload replay",
            "UDP duplicate-payload replay",
            "TCP timestamp regression",
            "TCP timestamp rate anomaly",
            "TCP cross-connection fingerprint",
        ],
    }
