"""Heuristic replay detection for common network-visible patterns.

The detector covers four complementary signals:

1. ``TCP_Replay_SequenceAnomaly``: a large backward jump in the TCP sequence
   number of one direction.  Small reordering/retransmission and 32-bit wrap
   are excluded.  ``extra`` records ``delta``, ``seqBefore`` and
   ``seqCurrent`` for downstream analysis.
2. ``TCP_Replay_TimestampRegression``: the TCP timestamp option moves
   backwards by more than a threshold.  Repeated old segments are measured
   against the high-water mark, so a burst of replayed packets is still
   reported.
3. ``TCP_Replay_TimestampRateAnomaly``: the TCP timestamp advances far faster
   than the per-flow baseline.  A small baseline is collected first, and a
   packet is reported only when both the absolute timestamp jump and the rate
   exceed configured limits.
4. ``TCP_Replay_DuplicatePayload`` / ``UDP_Replay_DuplicatePayload``: the same
   payload bytes observed repeatedly in one directional flow within a short
   window.  TCP repeats must use at least two distinct sequence numbers, so a
   plain retransmission is not reported.

Cross-connection TCP replay is handled by ``TCP_Replay_FingerprintMatch``: the
fingerprint hashes the payload together with TCP header fields (sequence, ack,
flags, window, timestamp and echo).  A fingerprint seen in one flow is a
retransmission; the same fingerprint appearing in a different five-tuple after
the cross-connection cooldown is replay-like.

These are heuristics, not proof of an attack.  Normal retransmission,
idempotent polling and application-level retries can look similar; the
cooldown and repeat threshold reduce noise, and the Agent is asked to review
the event with history and asset context.  Raw payload bytes are never stored,
only a SHA-256 digest.
"""

from __future__ import annotations

import hashlib
import logging
import struct
from collections import deque
from dataclasses import dataclass, field
from typing import Deque

from ..config import ReplayConfig
from ..models import Event, FlowKey, Packet, make_event_id
from .flow_table import FlowState

logger = logging.getLogger(__name__)

TCP_SYN = 0x02
TCP_RST = 0x04
SEQ_MOD = 1 << 32


@dataclass
class _PayloadHistory:
    entries: Deque[tuple[float, int | None]] = field(default_factory=deque)


@dataclass
class _FingerprintEntry:
    first_ts: float
    last_ts: float
    last_flow: FlowKey
    seen_count: int = 1
    last_emit: float | None = None


@dataclass
class _FlowReplayState:
    last_seen: float
    high_seq: int | None = None
    tcp_packets: int = 0
    payloads: dict[str, _PayloadHistory] = field(default_factory=dict)
    last_emit: dict[str, float] = field(default_factory=dict)
    timestamp_high: int | None = None
    timestamp_high_ts: float | None = None
    timestamp_rates: Deque[tuple[float, float]] = field(default_factory=deque)


def _signed_delta(previous: int, current: int) -> int:
    """Shortest signed distance from ``previous`` to ``current`` in 32-bit space."""
    delta = (current - previous) & 0xFFFFFFFF
    if delta >= 0x80000000:
        delta -= SEQ_MOD
    return delta


def _backward_delta(previous: int, current: int) -> int:
    return (previous - current) & 0xFFFFFFFF


def _median(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def _tcp_fingerprint(packet: Packet) -> str:
    """Hash the payload and the TCP header fields that distinguish a replay.

    Including the timestamp option is what separates a complete replayed
    segment from a legitimate repeat request whose payload happens to be the
    same but whose header fields differ.
    """
    has_timestamp = packet.tcp_timestamp is not None
    parts = [
        b"traffic-monitor-tcp-replay-fingerprint-v1",
        struct.pack("!II", packet.tcp_seq, packet.tcp_ack),
        bytes([packet.tcp_flags]),
        struct.pack("!H", packet.tcp_window),
        struct.pack("!I", packet.tcp_timestamp or 0),
        struct.pack("!I", packet.tcp_timestamp_echo or 0),
        b"\x01" if has_timestamp else b"\x00",
        packet.payload,
    ]
    return hashlib.sha256(b"".join(parts)).hexdigest()


class ReplayDetector:
    def __init__(self, config: ReplayConfig):
        self.config = config
        self._states: dict[FlowKey, _FlowReplayState] = {}
        self._fingerprints: dict[str, _FingerprintEntry] = {}
        self._fingerprint_packets = 0

    def process(self, packet: Packet, flow: FlowState) -> list[Event]:
        if not self.config.enabled:
            return []

        state = self._states.get(flow.key)
        if state is None:
            state = _FlowReplayState(last_seen=packet.ts)
            self._states[flow.key] = state
            self._evict_if_needed()
        state.last_seen = packet.ts

        if packet.protocol == "TCP":
            return self._process_tcp(packet, flow, state)
        if packet.protocol == "UDP":
            return self._process_payload(
                packet, flow, state, "UDP_Replay_DuplicatePayload"
            )
        return []

    def _process_tcp(
        self, packet: Packet, flow: FlowState, state: _FlowReplayState
    ) -> list[Event]:
        flags = packet.tcp_flags
        if flags & TCP_SYN:
            # A new connection on the same five-tuple: old sequence, timestamp
            # and payload context must not leak into the new session.
            state.high_seq = packet.tcp_seq
            state.tcp_packets = 1
            state.payloads.clear()
            state.last_emit.clear()
            state.timestamp_high = packet.tcp_timestamp
            state.timestamp_high_ts = (
                packet.ts if packet.tcp_timestamp is not None else None
            )
            state.timestamp_rates.clear()
            return []

        if flags & TCP_RST:
            state.high_seq = None
            state.tcp_packets = 0
            state.payloads.clear()
            state.last_emit.clear()
            state.timestamp_high = None
            state.timestamp_high_ts = None
            state.timestamp_rates.clear()
            return []

        events: list[Event] = []
        previous = state.high_seq
        current = packet.tcp_seq

        if previous is not None and state.tcp_packets >= 1:
            signed = _signed_delta(previous, current)
            threshold = max(1, int(self.config.seq_regression_threshold))
            if signed <= -threshold:
                backward = _backward_delta(previous, current)
                if self._cooldown_ok(state, "TCP_Replay_SequenceAnomaly", packet.ts):
                    events.append(
                        self._sequence_event(
                            packet, flow, previous, current, backward, threshold
                        )
                    )
                # Keep the high-water mark so repeated old packets are still
                # measured against the latest legitimate sequence.
            elif signed > 0:
                state.high_seq = current
        else:
            state.high_seq = current

        state.tcp_packets += 1
        events.extend(self._process_timestamp(packet, flow, state))

        if packet.payload and not packet.fragmented:
            events.extend(
                self._process_payload(
                    packet, flow, state, "TCP_Replay_DuplicatePayload"
                )
            )
            events.extend(self._process_fingerprint(packet, flow))
        return events

    def _process_timestamp(
        self, packet: Packet, flow: FlowState, state: _FlowReplayState
    ) -> list[Event]:
        timestamp = packet.tcp_timestamp
        if timestamp is None:
            return []

        previous = state.timestamp_high
        previous_ts = state.timestamp_high_ts
        if previous is None or previous_ts is None:
            state.timestamp_high = timestamp
            state.timestamp_high_ts = packet.ts
            return []

        events: list[Event] = []
        signed = _signed_delta(previous, timestamp)
        threshold = max(0, int(self.config.timestamp_regression_threshold))

        if signed < 0:
            backward = _backward_delta(previous, timestamp)
            if backward >= threshold and self._cooldown_ok(
                state, "TCP_Replay_TimestampRegression", packet.ts
            ):
                events.append(
                    self._timestamp_regression_event(
                        packet, flow, previous, timestamp, backward, threshold
                    )
                )
            # Keep the high-water mark; a replayed burst may contain several
            # old timestamp values in a row.
            return events

        if signed == 0:
            return events

        wall_delta = packet.ts - previous_ts
        if wall_delta > 0:
            rate = signed / wall_delta
            baseline = self._timestamp_baseline(state, packet.ts)
            min_samples = max(1, int(self.config.timestamp_rate_min_samples))
            factor = max(1.0, float(self.config.timestamp_rate_factor))
            min_delta = max(1, int(self.config.timestamp_rate_min_delta))
            anomalous = (
                len(baseline) >= min_samples
                and _median(baseline) > 0
                and signed >= min_delta
                and rate > _median(baseline) * factor
            )
            if anomalous and self._cooldown_ok(
                state, "TCP_Replay_TimestampRateAnomaly", packet.ts
            ):
                events.append(
                    self._timestamp_rate_event(
                        packet,
                        flow,
                        previous,
                        timestamp,
                        signed,
                        wall_delta,
                        rate,
                        _median(baseline),
                        factor,
                    )
                )
            if not anomalous:
                state.timestamp_rates.append((packet.ts, rate))
                max_samples = max(
                    min_samples, int(self.config.timestamp_rate_max_samples)
                )
                while len(state.timestamp_rates) > max_samples:
                    state.timestamp_rates.popleft()

        state.timestamp_high = timestamp
        state.timestamp_high_ts = packet.ts
        return events

    def _timestamp_baseline(
        self, state: _FlowReplayState, now: float
    ) -> list[float]:
        window = max(0.001, float(self.config.timestamp_rate_window_seconds))
        cutoff = now - window
        while state.timestamp_rates and state.timestamp_rates[0][0] < cutoff:
            state.timestamp_rates.popleft()
        return [rate for _ts, rate in state.timestamp_rates]

    def _process_payload(
        self,
        packet: Packet,
        flow: FlowState,
        state: _FlowReplayState,
        sub_type: str,
    ) -> list[Event]:
        if not packet.payload:
            return []

        payload_hash = hashlib.sha256(packet.payload).hexdigest()
        history = state.payloads.get(payload_hash)
        if history is None:
            history = _PayloadHistory()
            state.payloads[payload_hash] = history
            while len(state.payloads) > max(1, self.config.max_payloads_per_flow):
                oldest = next(iter(state.payloads))
                del state.payloads[oldest]

        window = max(0.001, float(self.config.window_seconds))
        cutoff = packet.ts - window
        while history.entries and history.entries[0][0] < cutoff:
            history.entries.popleft()

        tcp_seq = packet.tcp_seq if packet.protocol == "TCP" else None
        history.entries.append((packet.ts, tcp_seq))
        entry_limit = max(
            2,
            int(self.config.min_repeats),
            int(self.config.max_entries_per_payload),
        )
        while len(history.entries) > entry_limit:
            history.entries.popleft()

        count = len(history.entries)
        if count < max(2, int(self.config.min_repeats)):
            return []

        if packet.protocol == "TCP":
            # A pure retransmission reuses one sequence number.  Replay of a
            # request normally creates new segments, so require two sequences.
            distinct_seq = len({seq for _ts, seq in history.entries if seq is not None})
            if distinct_seq < 2:
                return []

        if not self._cooldown_ok(state, sub_type, packet.ts):
            return []

        first_ts = history.entries[0][0]
        seqs = [seq for _ts, seq in history.entries if seq is not None]
        extra: dict[str, object] = {
            "payload_sha256": payload_hash,
            "payload_length": len(packet.payload),
            "repeat_count": count,
            "window_seconds": window,
            "flow_id": flow.flow_id,
            "note": "identical payload repeated in one flow; raw bytes not stored",
        }
        if packet.protocol == "TCP" and seqs:
            extra["distinct_tcp_seq"] = len(set(seqs))
            extra["first_seq"] = str(seqs[0])
            extra["last_seq"] = str(seqs[-1])

        packet_count = count
        byte_count = count * len(packet.payload)
        return [
            Event(
                event_id=make_event_id(
                    "replay",
                    sub_type,
                    flow.flow_id,
                    int(packet.ts),
                    payload_hash[:8],
                ),
                category="Replay",
                sub_type=sub_type,
                src_ip=packet.src_ip,
                src_mac=packet.src_mac or "",
                src_port=packet.src_port,
                dst_ip=packet.dst_ip,
                dst_mac=packet.dst_mac or "",
                dst_port=packet.dst_port,
                protocol=packet.protocol,
                packet_count=packet_count,
                byte_count=byte_count,
                pps=0.0,
                bps=0.0,
                start_time=int(first_ts),
                end_time=int(packet.ts),
                engine_source="replay-engine",
                severity=4,
                extra=extra,
            )
        ]

    def _process_fingerprint(self, packet: Packet, flow: FlowState) -> list[Event]:
        if not packet.payload or packet.fragmented:
            return []

        fingerprint = _tcp_fingerprint(packet)
        now = packet.ts
        window = max(0.001, float(self.config.fingerprint_window_seconds))
        entry = self._fingerprints.get(fingerprint)
        if entry is not None and now - entry.last_ts > window:
            del self._fingerprints[fingerprint]
            entry = None

        if entry is None:
            self._fingerprints[fingerprint] = _FingerprintEntry(
                first_ts=now,
                last_ts=now,
                last_flow=flow.key,
            )
            self._fingerprint_packets += 1
            self._prune_fingerprints(now)
            return []

        entry.seen_count += 1
        previous_flow = entry.last_flow
        previous_ts = entry.last_ts

        if previous_flow == flow.key:
            # Same five-tuple and same complete segment: retransmission.
            entry.last_ts = now
            entry.last_flow = flow.key
            self._fingerprint_packets += 1
            return []

        events: list[Event] = []
        interval = now - previous_ts
        cross_cooldown = max(0.0, float(self.config.fingerprint_cooldown_seconds))
        repeat_cooldown = max(0.0, float(self.config.cooldown_seconds))
        if interval >= cross_cooldown and (
            entry.last_emit is None or now - entry.last_emit >= repeat_cooldown
        ):
            payload_hash = hashlib.sha256(packet.payload).hexdigest()
            events.append(
                self._fingerprint_event(
                    packet,
                    flow,
                    fingerprint,
                    entry,
                    previous_flow,
                    previous_ts,
                    interval,
                    payload_hash,
                )
            )
            entry.last_emit = now

        entry.last_ts = now
        entry.last_flow = flow.key
        self._fingerprint_packets += 1
        return events

    def _sequence_event(
        self,
        packet: Packet,
        flow: FlowState,
        previous: int,
        current: int,
        backward: int,
        threshold: int,
    ) -> Event:
        timestamp = int(packet.ts)
        return Event(
            event_id=make_event_id(
                "replay",
                "TCP_Replay_SequenceAnomaly",
                flow.flow_id,
                timestamp,
                current,
            ),
            category="Replay",
            sub_type="TCP_Replay_SequenceAnomaly",
            src_ip=packet.src_ip,
            src_mac=packet.src_mac or "",
            src_port=packet.src_port,
            dst_ip=packet.dst_ip,
            dst_mac=packet.dst_mac or "",
            dst_port=packet.dst_port,
            protocol="TCP",
            packet_count=1,
            byte_count=packet.length,
            pps=0.0,
            bps=0.0,
            start_time=timestamp,
            end_time=timestamp,
            engine_source="replay-engine",
            severity=4,
            extra={
                "delta": str(backward),
                "seqBefore": str(previous),
                "seqCurrent": str(current),
                "flow_id": flow.flow_id,
                "threshold": str(threshold),
                "reason": "tcp_sequence_regression",
                "note": "large backward TCP sequence jump; small reordering and wrap excluded",
            },
        )

    def _timestamp_regression_event(
        self,
        packet: Packet,
        flow: FlowState,
        previous: int,
        current: int,
        backward: int,
        threshold: int,
    ) -> Event:
        timestamp = int(packet.ts)
        return Event(
            event_id=make_event_id(
                "replay",
                "TCP_Replay_TimestampRegression",
                flow.flow_id,
                timestamp,
                current,
            ),
            category="Replay",
            sub_type="TCP_Replay_TimestampRegression",
            src_ip=packet.src_ip,
            src_mac=packet.src_mac or "",
            src_port=packet.src_port,
            dst_ip=packet.dst_ip,
            dst_mac=packet.dst_mac or "",
            dst_port=packet.dst_port,
            protocol="TCP",
            packet_count=1,
            byte_count=packet.length,
            pps=0.0,
            bps=0.0,
            start_time=timestamp,
            end_time=timestamp,
            engine_source="replay-engine",
            severity=4,
            extra={
                "timestampBefore": str(previous),
                "timestampCurrent": str(current),
                "delta": str(backward),
                "flow_id": flow.flow_id,
                "threshold": str(threshold),
                "reason": "tcp_timestamp_regression",
                "note": "TCP timestamp moved backwards beyond threshold; raw bytes not stored",
            },
        )

    def _timestamp_rate_event(
        self,
        packet: Packet,
        flow: FlowState,
        previous: int,
        current: int,
        delta: int,
        wall_delta: float,
        rate: float,
        baseline: float,
        factor: float,
    ) -> Event:
        timestamp = int(packet.ts)
        return Event(
            event_id=make_event_id(
                "replay",
                "TCP_Replay_TimestampRateAnomaly",
                flow.flow_id,
                timestamp,
                current,
            ),
            category="Replay",
            sub_type="TCP_Replay_TimestampRateAnomaly",
            src_ip=packet.src_ip,
            src_mac=packet.src_mac or "",
            src_port=packet.src_port,
            dst_ip=packet.dst_ip,
            dst_mac=packet.dst_mac or "",
            dst_port=packet.dst_port,
            protocol="TCP",
            packet_count=1,
            byte_count=packet.length,
            pps=0.0,
            bps=0.0,
            start_time=timestamp,
            end_time=timestamp,
            engine_source="replay-engine",
            severity=4,
            extra={
                "timestampBefore": str(previous),
                "timestampCurrent": str(current),
                "timestampDelta": str(delta),
                "wallDeltaSeconds": round(wall_delta, 6),
                "rate": round(rate, 3),
                "baselineRate": round(baseline, 3),
                "factor": round(factor, 3),
                "flow_id": flow.flow_id,
                "reason": "tcp_timestamp_rate_anomaly",
                "note": "TCP timestamp rate far above the per-flow baseline",
            },
        )

    def _fingerprint_event(
        self,
        packet: Packet,
        flow: FlowState,
        fingerprint: str,
        entry: _FingerprintEntry,
        previous_flow: FlowKey,
        previous_ts: float,
        interval: float,
        payload_hash: str,
    ) -> Event:
        timestamp = int(packet.ts)
        return Event(
            event_id=make_event_id(
                "replay",
                "TCP_Replay_FingerprintMatch",
                fingerprint,
                timestamp,
                flow.flow_id,
            ),
            category="Replay",
            sub_type="TCP_Replay_FingerprintMatch",
            src_ip=packet.src_ip,
            src_mac=packet.src_mac or "",
            src_port=packet.src_port,
            dst_ip=packet.dst_ip,
            dst_mac=packet.dst_mac or "",
            dst_port=packet.dst_port,
            protocol="TCP",
            packet_count=entry.seen_count,
            byte_count=entry.seen_count * len(packet.payload),
            pps=0.0,
            bps=0.0,
            start_time=int(entry.first_ts),
            end_time=timestamp,
            engine_source="replay-engine",
            severity=4,
            extra={
                "fingerprint": fingerprint,
                "payload_sha256": payload_hash,
                "payload_length": len(packet.payload),
                "first_seen": int(entry.first_ts),
                "previous_seen": int(previous_ts),
                "current_seen": timestamp,
                "interval_seconds": round(interval, 3),
                "age_seconds": round(packet.ts - entry.first_ts, 3),
                "window_seconds": float(self.config.fingerprint_window_seconds),
                "previous_flow_id": str(previous_flow),
                "current_flow_id": flow.flow_id,
                "seen_count": entry.seen_count,
                "reason": "tcp_cross_connection_fingerprint_match",
                "note": (
                    "identical TCP header+payload observed on different "
                    "five-tuples; raw bytes not stored"
                ),
            },
        )

    def _cooldown_ok(
        self, state: _FlowReplayState, sub_type: str, now: float
    ) -> bool:
        last = state.last_emit.get(sub_type)
        if last is not None and now - last < self.config.cooldown_seconds:
            return False
        state.last_emit[sub_type] = now
        return True

    def _prune_fingerprints(self, now: float) -> None:
        window = max(0.001, float(self.config.fingerprint_window_seconds))
        cutoff = now - window
        stale = [
            fingerprint
            for fingerprint, entry in self._fingerprints.items()
            if entry.last_ts < cutoff
        ]
        for fingerprint in stale:
            del self._fingerprints[fingerprint]

        limit = max(1, int(self.config.max_fingerprints))
        if len(self._fingerprints) <= limit:
            return
        ordered = sorted(
            self._fingerprints.items(), key=lambda item: item[1].last_ts
        )
        remove_count = max(1, len(ordered) - limit)
        for fingerprint, _entry in ordered[:remove_count]:
            del self._fingerprints[fingerprint]

    def _evict_if_needed(self) -> None:
        limit = max(1, int(self.config.max_tracked_flows))
        if len(self._states) <= limit:
            return
        ordered = sorted(self._states.items(), key=lambda item: item[1].last_seen)
        for key, _state in ordered[: max(1, len(ordered) // 10)]:
            del self._states[key]

    def prune_idle(self, now: float) -> None:
        idle_after = max(
            self.config.window_seconds * 2, self.config.cooldown_seconds * 3
        )
        stale = [
            key
            for key, state in self._states.items()
            if now - state.last_seen > idle_after
        ]
        for key in stale:
            del self._states[key]
        self._prune_fingerprints(now)

    def __len__(self) -> int:
        return len(self._states)
