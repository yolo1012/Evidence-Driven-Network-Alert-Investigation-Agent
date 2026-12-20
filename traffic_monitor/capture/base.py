"""Packet source abstractions."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterator

from ..models import Packet
from ..parsing.pcap import read_packets


class PacketSource(ABC):
    @abstractmethod
    def __iter__(self) -> Iterator[Packet]:
        raise NotImplementedError

    def close(self) -> None:
        return None


class PcapFileSource(PacketSource):
    def __init__(self, path: str | Path):
        self.path = str(path)

    def __iter__(self) -> Iterator[Packet]:
        yield from read_packets(self.path)
