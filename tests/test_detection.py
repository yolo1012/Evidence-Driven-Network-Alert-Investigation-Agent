from __future__ import annotations

import json
import struct
import tempfile
import unittest
from pathlib import Path

from traffic_monitor.config import Config, FloodConfig, ReplayConfig, SensitiveConfig
from traffic_monitor.demo import TCP_ACK, TCP_PSH, TCP_SYN, build_tcp, build_udp, generate_demo_pcap
from traffic_monitor.detection.engine import DetectionEngine
from traffic_monitor.detection.flow_table import FlowState, flow_key
from traffic_monitor.detection.flood import FloodDetector
from traffic_monitor.detection.replay import ReplayDetector
from traffic_monitor.detection.sensitive import SensitiveDetector
from traffic_monitor.parsing.ethernet import parse_ethernet_frame
from traffic_monitor.parsing.pcap import read_packets


def syn_packet(src_ip: str = "10.0.0.10", ts: float = 1.0):
    frame = build_tcp(
        src_ip=src_ip,
        dst_ip="10.0.0.50",
        sport=1234,
        dport=80,
        flags=TCP_SYN,
    )
    packet = parse_ethernet_frame(frame, ts)
    assert packet is not None
    return packet


def flow_for(packet) -> FlowState:
    return FlowState(key=flow_key(packet), first_ts=packet.ts, last_ts=packet.ts)


def tcp_replay_packet(
    seq: int,
    ts: float = 1.0,
    payload: bytes = b"payload",
    *,
    sport: int = 45540,
    dport: int = 55700,
    tsval: int | None = None,
    tsecr: int = 0,
    window: int = 65535,
) -> object:
    options = b""
    if tsval is not None:
        options = struct.pack("!BBII", 8, 10, tsval, tsecr) + b"\x01\x01"
    frame = build_tcp(
        src_ip="10.25.61.120",
        dst_ip="10.25.61.122",
        sport=sport,
        dport=dport,
        seq=seq,
        ack=1000,
        flags=TCP_PSH | TCP_ACK,
        payload=payload,
        window=window,
        options=options,
    )
    packet = parse_ethernet_frame(frame, ts)
    assert packet is not None
    return packet


def udp_replay_packet(
    ts: float = 1.0,
    payload: bytes = b"same-udp-payload",
    *,
    sport: int = 53000,
    dport: int = 5353,
) -> object:
    frame = build_udp(
        src_ip="10.0.1.40",
        dst_ip="10.0.0.80",
        sport=sport,
        dport=dport,
        payload=payload,
    )
    packet = parse_ethernet_frame(frame, ts)
    assert packet is not None
    return packet


class FloodTests(unittest.TestCase):
    def test_syn_flood_emits_event_and_respects_cooldown(self):
        detector = FloodDetector(
            FloodConfig(
                syn_pps=200,
                window_seconds=1.0,
                min_packets=50,
                cooldown_seconds=10.0,
            )
        )
        packet = syn_packet()
        flow = flow_for(packet)
        events = []
        for index in range(260):
            packet.ts = 1.0 + index * 0.002
            events.extend(detector.process(packet, flow))
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event.category, "Flood")
        self.assertEqual(event.sub_type, "SYN_Flood")
        self.assertGreaterEqual(event.packet_count, 200)
        self.assertGreaterEqual(event.pps, 200)
        self.assertEqual(event.dst_ip, "10.0.0.50")

        # Still inside the cooldown window.
        before = len(events)
        for index in range(260, 300):
            packet.ts = 1.0 + index * 0.002
            events.extend(detector.process(packet, flow))
        self.assertEqual(len(events), before)

    def test_low_rate_is_not_flood(self):
        detector = FloodDetector(
            FloodConfig(syn_pps=200, window_seconds=1.0, min_packets=50)
        )
        packet = syn_packet()
        flow = flow_for(packet)
        events = []
        for index in range(10):
            packet.ts = 1.0 + index * 0.1
            events.extend(detector.process(packet, flow))
        self.assertEqual(events, [])

    def test_udp_threshold(self):
        detector = FloodDetector(
            FloodConfig(udp_pps=1000, window_seconds=1.0, min_packets=50)
        )
        frame = build_udp(
            src_ip="10.0.0.10",
            dst_ip="10.0.0.50",
            sport=5000,
            dport=53,
            payload=b"x",
        )
        packet = parse_ethernet_frame(frame, 1.0)
        assert packet is not None
        flow = flow_for(packet)
        events = []
        for index in range(1200):
            packet.ts = 1.0 + index * 0.0008
            events.extend(detector.process(packet, flow))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].sub_type, "UDP_Flood")


class ReplayTests(unittest.TestCase):
    def test_tcp_sequence_regression(self):
        detector = ReplayDetector(
            ReplayConfig(seq_regression_threshold=1_000_000, cooldown_seconds=0)
        )
        first = tcp_replay_packet(3249283866, 1.0, b"first")
        flow = flow_for(first)
        self.assertEqual(detector.process(first, flow), [])

        second = tcp_replay_packet(1791037214, 1.1, b"second")
        events = detector.process(second, flow)
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event.category, "Replay")
        self.assertEqual(event.sub_type, "TCP_Replay_SequenceAnomaly")
        self.assertEqual(event.engine_source, "replay-engine")
        self.assertEqual(event.src_ip, "10.25.61.120")
        self.assertEqual(event.src_port, 45540)
        self.assertEqual(event.dst_ip, "10.25.61.122")
        self.assertEqual(event.dst_port, 55700)
        self.assertEqual(event.extra["delta"], "1458246652")
        self.assertEqual(event.extra["seqBefore"], "3249283866")
        self.assertEqual(event.extra["seqCurrent"], "1791037214")

    def test_forward_and_small_reordering_not_reported(self):
        detector = ReplayDetector(
            ReplayConfig(seq_regression_threshold=1_000_000, cooldown_seconds=0)
        )
        first = tcp_replay_packet(1000, 1.0, b"p1000")
        flow = flow_for(first)
        events = detector.process(first, flow)
        steps = [
            (1100, b"p1100"),
            (1200, b"p1200"),
            (1150, b"p1150"),  # small out-of-order step
            (1300, b"p1300"),
        ]
        for index, (seq, payload) in enumerate(steps, start=1):
            packet = tcp_replay_packet(seq, 1.0 + index * 0.1, payload)
            events.extend(detector.process(packet, flow))
        self.assertEqual(events, [])

        # A forward 32-bit wrap is not a regression.
        wrap = ReplayDetector(
            ReplayConfig(seq_regression_threshold=1_000_000, cooldown_seconds=0)
        )
        before_wrap = tcp_replay_packet(0xFFFFFF00, 2.0, b"before-wrap")
        wrap_flow = flow_for(before_wrap)
        wrap.process(before_wrap, wrap_flow)
        after_wrap = tcp_replay_packet(0x00000100, 2.1, b"after-wrap")
        self.assertEqual(wrap.process(after_wrap, wrap_flow), [])

    def test_tcp_duplicate_payload_requires_new_sequences(self):
        config = ReplayConfig(
            min_repeats=3, window_seconds=5.0, cooldown_seconds=60.0
        )

        # Pure retransmissions reuse one sequence number: not a replay.
        retransmit = ReplayDetector(config)
        packet = tcp_replay_packet(1000, 1.0, b"same-request")
        flow = flow_for(packet)
        events = retransmit.process(packet, flow)
        for index in (1, 2):
            events.extend(
                retransmit.process(
                    tcp_replay_packet(1000, 1.0 + index * 0.1, b"same-request"),
                    flow,
                )
            )
        self.assertEqual(events, [])

        # Same body in new segments (new sequence numbers) is replay-like.
        replay = ReplayDetector(config)
        packet = tcp_replay_packet(1000, 2.0, b"same-request")
        flow = flow_for(packet)
        events = replay.process(packet, flow)
        for index in range(1, 3):
            events.extend(
                replay.process(
                    tcp_replay_packet(
                        1000 + index * 100,
                        2.0 + index * 0.1,
                        b"same-request",
                    ),
                    flow,
                )
            )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].sub_type, "TCP_Replay_DuplicatePayload")
        self.assertEqual(events[0].extra["repeat_count"], 3)
        self.assertEqual(events[0].extra["distinct_tcp_seq"], 3)

        # Cooldown suppresses further repeats of the same flow/type.
        for index in range(3, 6):
            events.extend(
                replay.process(
                    tcp_replay_packet(
                        1000 + index * 100,
                        2.0 + index * 0.1,
                        b"same-request",
                    ),
                    flow,
                )
            )
        self.assertEqual(len(events), 1)

    def test_udp_duplicate_payload(self):
        detector = ReplayDetector(
            ReplayConfig(min_repeats=3, window_seconds=5.0, cooldown_seconds=60.0)
        )
        packet = udp_replay_packet(1.0, b"same-udp-payload")
        flow = flow_for(packet)
        events = []
        for index in range(4):
            events.extend(
                detector.process(
                    udp_replay_packet(1.0 + index * 0.1, b"same-udp-payload"),
                    flow,
                )
            )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].sub_type, "UDP_Replay_DuplicatePayload")
        self.assertEqual(events[0].extra["repeat_count"], 3)
        self.assertNotIn("distinct_tcp_seq", events[0].extra)


    def test_tcp_timestamp_regression(self):
        detector = ReplayDetector(
            ReplayConfig(timestamp_regression_threshold=1000, cooldown_seconds=0)
        )
        first = tcp_replay_packet(1000, 1.0, b"first", tsval=500_000)
        flow = flow_for(first)
        self.assertEqual(detector.process(first, flow), [])

        second = tcp_replay_packet(1100, 1.1, b"second", tsval=400_000)
        events = detector.process(second, flow)
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event.sub_type, "TCP_Replay_TimestampRegression")
        self.assertEqual(event.extra["timestampBefore"], "500000")
        self.assertEqual(event.extra["timestampCurrent"], "400000")
        self.assertEqual(event.extra["delta"], "100000")

        # A small step behind the high-water mark is ordinary reordering.
        small = tcp_replay_packet(1200, 1.2, b"third", tsval=499_900)
        self.assertEqual(detector.process(small, flow), [])

    def test_tcp_timestamp_rate_anomaly(self):
        detector = ReplayDetector(
            ReplayConfig(
                timestamp_rate_min_samples=5,
                timestamp_rate_factor=10.0,
                timestamp_rate_min_delta=10_000,
                cooldown_seconds=0,
            )
        )
        events = []
        flow = None
        for index in range(6):
            packet = tcp_replay_packet(
                1000 + index * 100,
                1.0 + index * 0.1,
                f"sample-{index}".encode("ascii"),
                tsval=1000 + index * 100,
            )
            if flow is None:
                flow = flow_for(packet)
            events.extend(detector.process(packet, flow))
        self.assertEqual(events, [])

        spike = tcp_replay_packet(2000, 1.6, b"spike", tsval=10_000_000)
        events = detector.process(spike, flow)
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event.sub_type, "TCP_Replay_TimestampRateAnomaly")
        self.assertEqual(event.extra["timestampDelta"], "9998500")
        self.assertEqual(event.extra["baselineRate"], 1000.0)
        self.assertGreater(event.extra["rate"], event.extra["baselineRate"] * 10)

    def test_tcp_cross_connection_fingerprint(self):
        common = dict(
            payload=b"same-segment",
            tsval=7000,
            tsecr=6000,
            window=32768,
        )
        detector = ReplayDetector(
            ReplayConfig(
                fingerprint_cooldown_seconds=5.0,
                fingerprint_window_seconds=60.0,
                cooldown_seconds=0,
            )
        )
        first = tcp_replay_packet(12000, 1.0, sport=43200, **common)
        first_flow = flow_for(first)
        self.assertEqual(detector.process(first, first_flow), [])

        # Same flow, same complete segment: a retransmission.
        retransmission = tcp_replay_packet(12000, 1.5, sport=43200, **common)
        self.assertEqual(detector.process(retransmission, first_flow), [])

        # Different five-tuple, after the cross-connection cooldown.
        second = tcp_replay_packet(12000, 7.0, sport=43201, **common)
        second_flow = flow_for(second)
        events = detector.process(second, second_flow)
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event.sub_type, "TCP_Replay_FingerprintMatch")
        self.assertNotEqual(
            event.extra["previous_flow_id"], event.extra["current_flow_id"]
        )
        self.assertEqual(event.extra["current_flow_id"], second_flow.flow_id)
        self.assertEqual(len(event.extra["fingerprint"]), 64)
        self.assertNotIn("same-segment", json.dumps(event.to_dict()))

    def test_cross_connection_fingerprint_respects_cooldown(self):
        common = dict(payload=b"same-segment", tsval=7000, tsecr=6000, window=32768)
        detector = ReplayDetector(
            ReplayConfig(fingerprint_cooldown_seconds=5.0, cooldown_seconds=0)
        )
        first = tcp_replay_packet(12000, 1.0, sport=43200, **common)
        detector.process(first, flow_for(first))

        too_soon = tcp_replay_packet(12000, 4.0, sport=43201, **common)
        self.assertEqual(
            detector.process(too_soon, flow_for(too_soon)), []
        )


class SensitiveTests(unittest.TestCase):
    def test_dictionary_regex_and_redaction(self):
        with tempfile.TemporaryDirectory() as temporary:
            dictionary = Path(temporary) / "dict.txt"
            dictionary.write_text(
                "regex:PHONE:(?<!\\d)1[3-9]\\d{9}(?!\\d)\n"
                "literal:SECRET:TOP_SECRET_VALUE\n",
                encoding="utf-8",
            )
            config = SensitiveConfig(
                dictionary=str(dictionary),
                cooldown_seconds=0,
                max_matches_per_event=5,
            )
            detector = SensitiveDetector(config)
            self.assertEqual(len(detector.rules), 2)

            payload = b"phone=13800138000&token=TOP_SECRET_VALUE"
            frame = build_tcp(
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                sport=1234,
                dport=80,
                flags=TCP_PSH | TCP_ACK,
                payload=payload,
            )
            packet = parse_ethernet_frame(frame, 1.0)
            assert packet is not None
            events = detector.process(packet, flow_for(packet))
            self.assertEqual(len(events), 2)
            rules = {event.extra["rule"] for event in events}
            self.assertEqual(rules, {"PHONE", "SECRET"})
            serialized = json.dumps([event.to_dict() for event in events], ensure_ascii=False)
            self.assertNotIn("13800138000", serialized)
            self.assertNotIn("TOP_SECRET_VALUE", serialized)
            self.assertIn("payload_sha256", serialized)

    def test_keyword_rule_reports_matched_keyword(self):
        with tempfile.TemporaryDirectory() as temporary:
            dictionary = Path(temporary) / "dict.txt"
            dictionary.write_text(
                "keyword:CN_SECRET_WORD:绝密\n",
                encoding="utf-8",
            )
            detector = SensitiveDetector(
                SensitiveConfig(dictionary=str(dictionary), cooldown_seconds=0)
            )
            frame = build_tcp(
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                sport=1234,
                dport=80,
                flags=TCP_PSH | TCP_ACK,
                payload="报告包含绝密内容".encode("utf-8"),
            )
            packet = parse_ethernet_frame(frame, 1.0)
            assert packet is not None
            events = detector.process(packet, flow_for(packet))
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].extra["rule"], "CN_SECRET_WORD")
            self.assertEqual(events[0].extra["matched_keyword"], "绝密")
            serialized = json.dumps(events[0].to_dict(), ensure_ascii=False)
            self.assertIn("绝密", serialized)
            self.assertNotIn("报告包含", serialized)

    def test_missing_dictionary_disables_detector(self):
        detector = SensitiveDetector(
            SensitiveConfig(dictionary="/path/does/not/exist", enabled=True)
        )
        self.assertEqual(detector.rules, [])


class IntegrationTests(unittest.TestCase):
    def test_demo_pcap_produces_expected_categories(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = root / "demo.pcap"
            generate_demo_pcap(capture)
            dictionary = Path(__file__).resolve().parents[1] / "config" / "sensitive_dict.example.txt"
            engine = DetectionEngine(
                Config(
                    flood=FloodConfig(
                        syn_pps=200, udp_pps=1000, min_packets=50, window_seconds=1.0
                    ),
                    sensitive=SensitiveConfig(dictionary=str(dictionary)),
                    replay=ReplayConfig(),
                )
            )
            events = []
            for packet in read_packets(capture):
                events.extend(engine.process(packet))
            categories = {event.category for event in events}
            self.assertIn("Flood", categories)
            self.assertIn("SensitiveInfo", categories)
            self.assertIn("Replay", categories)

            replay_events = [event for event in events if event.category == "Replay"]
            self.assertEqual(
                {event.sub_type for event in replay_events},
                {
                    "TCP_Replay_SequenceAnomaly",
                    "TCP_Replay_DuplicatePayload",
                    "UDP_Replay_DuplicatePayload",
                    "TCP_Replay_TimestampRegression",
                    "TCP_Replay_TimestampRateAnomaly",
                    "TCP_Replay_FingerprintMatch",
                },
            )
            self.assertEqual(len(replay_events), 6)


if __name__ == "__main__":
    unittest.main()
