"""Detection pipeline: flow context plus the enabled detectors."""

from __future__ import annotations

from ..config import Config
from ..models import Event, Packet
from .flow_table import FlowTable
from .flood import FloodDetector
from .replay import ReplayDetector
from .sensitive import SensitiveDetector


class DetectionEngine:
    def __init__(self, config: Config):
        self.config = config
        self.flows = FlowTable()
        self.flood = FloodDetector(config.flood)
        self.sensitive = SensitiveDetector(config.sensitive)
        self.replay = ReplayDetector(config.replay)
        self._packet_count = 0

    def process(self, packet: Packet) -> list[Event]:
        flow = self.flows.update(packet)
        self._packet_count += 1
        events: list[Event] = []
        events.extend(self.flood.process(packet, flow))
        events.extend(self.sensitive.process(packet, flow))
        events.extend(self.replay.process(packet, flow))
        if self._packet_count % 8192 == 0:
            self.flood.prune_idle(packet.ts)
            self.sensitive.prune_dedup(packet.ts)
            self.replay.prune_idle(packet.ts)
        return events

    @property
    def packets_processed(self) -> int:
        return self._packet_count
