"""Capture backend selection."""

from __future__ import annotations

from ..config import CaptureConfig
from .base import PacketSource, PcapFileSource


def open_source(config: CaptureConfig) -> PacketSource:
    if config.pcap:
        return PcapFileSource(config.pcap)
    from .live import ScapyLiveSource

    return ScapyLiveSource(
        config.interface,
        promiscuous=config.promiscuous,
        snaplen=config.snaplen,
        queue_size=config.queue_size,
    )


__all__ = ["PacketSource", "PcapFileSource", "open_source"]
