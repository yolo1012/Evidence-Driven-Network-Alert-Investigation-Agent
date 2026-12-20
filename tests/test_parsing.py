from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from traffic_monitor.demo import (
    TCP_ACK,
    TCP_PSH,
    TCP_SYN,
    _ethernet,
    _ipv4,
    _tcp,
    build_icmp,
    build_tcp,
    build_udp,
    write_pcap,
)
from traffic_monitor.parsing.ethernet import parse_ethernet_frame, parse_raw_ip
from traffic_monitor.parsing.pcap import read_packets


class EthernetParserTests(unittest.TestCase):
    def test_tcp_fields(self):
        frame = build_tcp(
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            sport=12345,
            dport=80,
            seq=99,
            ack=7,
            flags=TCP_SYN,
        )
        packet = parse_ethernet_frame(frame, 1.5)
        self.assertIsNotNone(packet)
        assert packet is not None
        self.assertEqual(packet.src_ip, "10.0.0.1")
        self.assertEqual(packet.dst_ip, "10.0.0.2")
        self.assertEqual(packet.src_port, 12345)
        self.assertEqual(packet.dst_port, 80)
        self.assertEqual(packet.protocol, "TCP")
        self.assertEqual(packet.tcp_seq, 99)
        self.assertEqual(packet.tcp_ack, 7)
        self.assertTrue(packet.tcp_flags & TCP_SYN)
        self.assertEqual(packet.ts, 1.5)
        self.assertEqual(packet.length, len(frame))

    def test_tcp_window_and_timestamp_options(self):
        options = struct.pack("!BBII", 8, 10, 123_456, 654_321) + b"\x01\x01"
        frame = build_tcp(
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            sport=12345,
            dport=80,
            seq=99,
            ack=7,
            flags=TCP_PSH | TCP_ACK,
            payload=b"body",
            window=32768,
            options=options,
        )
        packet = parse_ethernet_frame(frame, 1.5)
        assert packet is not None
        self.assertEqual(packet.tcp_window, 32768)
        self.assertEqual(packet.tcp_timestamp, 123_456)
        self.assertEqual(packet.tcp_timestamp_echo, 654_321)
        self.assertEqual(packet.payload, b"body")

        plain = parse_ethernet_frame(
            build_tcp(
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                sport=12345,
                dport=80,
                flags=TCP_SYN,
            ),
            1.6,
        )
        assert plain is not None
        self.assertIsNone(plain.tcp_timestamp)
        self.assertIsNone(plain.tcp_timestamp_echo)

    def test_udp_payload_and_icmp(self):
        frame = build_udp(
            src_ip="192.0.2.1",
            dst_ip="198.51.100.1",
            sport=5353,
            dport=53,
            payload=b"hello",
        )
        packet = parse_ethernet_frame(frame, 2.0)
        assert packet is not None
        self.assertEqual(packet.protocol, "UDP")
        self.assertEqual(packet.payload, b"hello")

        icmp = parse_ethernet_frame(
            build_icmp(
                src_ip="192.0.2.1", dst_ip="198.51.100.1", payload=b"ping"
            ),
            3.0,
        )
        assert icmp is not None
        self.assertEqual(icmp.protocol, "ICMP")
        self.assertEqual(icmp.src_port, 0)

    def test_vlan_and_raw_ip(self):
        ip_payload = _ipv4(
            "10.0.0.1", "10.0.0.2", 6, _tcp(1, 2, flags=TCP_PSH | TCP_ACK, payload=b"x")
        )
        frame = _ethernet("02:00:00:00:00:01", "02:00:00:00:00:02", 0x8100)
        frame += struct.pack("!HH", 100, 0x0800) + ip_payload
        packet = parse_ethernet_frame(frame, 4.0)
        assert packet is not None
        self.assertEqual(packet.vlan, 100)
        self.assertEqual(packet.protocol, "TCP")

        raw = parse_raw_ip(ip_payload, 5.0)
        assert raw is not None
        self.assertEqual(raw.src_ip, "10.0.0.1")
        self.assertIsNone(raw.src_mac)

    def test_truncated_and_non_ip(self):
        self.assertIsNone(parse_ethernet_frame(b"\x00" * 13, 1.0))
        self.assertIsNone(parse_ethernet_frame(b"\x00" * 14, 1.0))
        self.assertIsNone(parse_ethernet_frame(b"\xff" * 60, 1.0))


class PcapReaderTests(unittest.TestCase):
    def test_classic_pcap_round_trip(self):
        frame = build_tcp(
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            sport=1000,
            dport=80,
            flags=TCP_SYN,
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "one.pcap"
            write_pcap(path, [(1.25, frame), (2.5, frame)])
            packets = list(read_packets(path))
        self.assertEqual(len(packets), 2)
        self.assertAlmostEqual(packets[0].ts, 1.25, places=6)
        self.assertAlmostEqual(packets[1].ts, 2.5, places=6)
        self.assertEqual(packets[0].dst_port, 80)

    def test_pcapng_enhanced_packet_block(self):
        def block(block_type: int, body: bytes) -> bytes:
            padding = b"\x00" * ((4 - len(body) % 4) % 4)
            body = body + padding
            total = 12 + len(body)
            return (
                struct.pack("<II", block_type, total)
                + body
                + struct.pack("<I", total)
            )

        # Little-endian SHB, one Ethernet IDB, one EPB with ts=1.0.
        shb = block(
            0x0A0D0D0A,
            b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1),
        )
        idb = block(1, struct.pack("<HHI", 1, 0, 65535))
        frame = build_tcp(
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            sport=1000,
            dport=80,
            flags=TCP_SYN,
        )
        ts_low = 1_000_000  # default resolution is microseconds
        epb_body = struct.pack("<IIIII", 0, 0, ts_low, len(frame), len(frame)) + frame
        epb = block(6, epb_body)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "one.pcapng"
            path.write_bytes(shb + idb + epb)
            packets = list(read_packets(path))
        self.assertEqual(len(packets), 1)
        self.assertAlmostEqual(packets[0].ts, 1.0, places=6)


if __name__ == "__main__":
    unittest.main()
