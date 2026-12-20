"""Optional live capture on Windows through Npcap and Scapy."""

from __future__ import annotations

import queue
import sys
import threading
import time
from typing import Any, Iterator

from ..models import Packet
from ..parsing.ethernet import parse_ethernet_frame
from ..parsing.ethernet import parse_raw_ip
from .base import PacketSource


def _scapy():
    try:
        import scapy.all as scapy_all
    except ImportError as exc:
        raise RuntimeError(
            "实时抓包需要安装 scapy（pip install -r requirements.txt），"
            "Windows 还需安装 Npcap。离线 PCAP 模式不需要这些组件。"
        ) from exc
    return scapy_all


def list_interfaces() -> list[dict[str, Any]]:
    """Return capture interfaces without transmitting any packets."""
    scapy = _scapy()
    if sys.platform == "win32":
        from scapy.arch.windows import get_windows_if_list

        return [
            {
                "name": item.get("name", ""),
                "description": item.get("description", ""),
                "guid": item.get("guid", ""),
                "ips": item.get("ips", []),
            }
            for item in get_windows_if_list()
        ]
    return [{"name": name, "description": name} for name in scapy.get_if_list()]


class ScapyLiveSource(PacketSource):
    """Bridge Scapy's AsyncSniffer callbacks into a packet iterator."""

    def __init__(
        self,
        interface: str | None,
        *,
        promiscuous: bool = True,
        snaplen: int = 65535,
        queue_size: int = 10000,
    ):
        scapy = _scapy()
        self._conf = scapy.conf
        self.interface = interface or str(self._conf.iface)
        self.promiscuous = promiscuous
        self.snaplen = snaplen
        self._queue: queue.Queue[Packet] = queue.Queue(maxsize=max(1, queue_size))
        self.dropped = 0
        self._stop = threading.Event()
        try:
            self._sniffer = scapy.AsyncSniffer(
                iface=interface or None,
                store=False,
                prn=self._on_packet,
                filter="ip",
            )
            self._sniffer.start()
        except Exception as exc:
            raise RuntimeError(
                f"无法在网卡 {self.interface!r} 上启动抓包。"
                "请确认已安装 Npcap，并以管理员身份运行；"
                "可先运行 `python -m traffic_monitor interfaces` 查看网卡名称。"
            ) from exc

    def _on_packet(self, scapy_packet: Any) -> None:
        try:
            raw = bytes(scapy_packet)
            timestamp = time.time()
            packet = parse_ethernet_frame(raw, timestamp, len(raw))
            if packet is None:
                packet = parse_raw_ip(raw, timestamp, len(raw))
            if packet is None:
                return
            self._queue.put_nowait(packet)
        except queue.Full:
            self.dropped += 1
        except Exception:
            # A malformed frame must not terminate the capture thread.
            return

    def __iter__(self) -> Iterator[Packet]:
        while not self._stop.is_set():
            try:
                yield self._queue.get(timeout=0.2)
            except queue.Empty:
                continue

    def close(self) -> None:
        self._stop.set()
        sniffer = getattr(self, "_sniffer", None)
        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception:
                pass
