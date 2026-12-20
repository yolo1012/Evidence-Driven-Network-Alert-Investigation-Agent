"""Command-line entry point."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from .capture import open_source
from .capture.live import list_interfaces
from .config import load_config
from .demo import generate_demo_pcap
from .runtime import Runtime
from .storage.sqlite_store import EventStore

logger = logging.getLogger(__name__)


def _common() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument(
        "--config", default="config/config.json", help="JSON 配置文件路径"
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="输出调试日志")
    return parser


def _force_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8")
            except (OSError, ValueError):
                pass


def _setup_logging(verbose: bool) -> None:
    _force_utf8_streams()
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def _print(data) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2, default=str))


def cmd_run(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    if args.pcap:
        config.capture.pcap = str(Path(args.pcap).resolve())
    if args.interface:
        config.capture.interface = args.interface
    if args.no_llm:
        config.llm.enabled = False

    runtime = Runtime(config)
    try:
        source = open_source(config.capture)
        mode = (
            f"pcap={config.capture.pcap}"
            if config.capture.pcap
            else f"iface={config.capture.interface or 'default'}"
        )
        print(f"开始采集（{mode}），LLM={'on' if config.llm.enabled else 'off'}")
        try:
            runtime.run(
                source,
                max_packets=args.max_packets,
                duration=args.duration,
            )
        except KeyboardInterrupt:
            print("收到中断，正在停止……")
        completed = runtime.wait_for_agent(timeout=args.agent_timeout)
        summary = runtime.summary()
        summary["agent_completed"] = completed
        _print(summary)
    finally:
        runtime.close()
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    _print(generate_demo_pcap(args.output))
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    runtime = Runtime(config)
    try:
        if args.event_id:
            result = runtime.analyze_event(args.event_id)
            _print({"processed": 1 if result else 0, "assessments": [result]})
        else:
            results = runtime.analyze_pending(limit=args.limit)
            _print({"processed": len(results), "assessments": results})
    finally:
        runtime.close()
    return 0


def cmd_interfaces(args: argparse.Namespace) -> int:
    _print({"interfaces": list_interfaces()})
    return 0


def cmd_events(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = EventStore(config.storage.database)
    try:
        _print({"events": store.list_events(limit=args.limit, category=args.category)})
    finally:
        store.close()
    return 0


def cmd_assessments(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = EventStore(config.storage.database)
    try:
        _print({"assessments": store.list_assessments(limit=args.limit)})
    finally:
        store.close()
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = EventStore(config.storage.database)
    try:
        _print(store.stats())
    finally:
        store.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="traffic-monitor",
        description="Windows 可用的流量检测与大模型 API 研判蓝本",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    common = _common()

    run = sub.add_parser("run", parents=[common], help="PCAP 回放或实时抓包")
    run.add_argument("--pcap", help="离线 PCAP/PCAPNG 文件；指定后不抓取网卡")
    run.add_argument("--interface", help="覆盖配置中的网卡名称")
    run.add_argument("--max-packets", type=int, help="最多处理多少个报文")
    run.add_argument("--duration", type=float, help="运行多少秒后停止")
    run.add_argument("--no-llm", action="store_true", help="本次只检测，不调用 LLM")
    run.add_argument(
        "--agent-timeout", type=float, default=30.0, help="等待异步研判完成的最长秒数"
    )
    run.set_defaults(func=cmd_run)

    demo = sub.add_parser("demo", help="生成包含正常与异常流量的合成 PCAP")
    demo.add_argument("--output", default="data/demo.pcap", help="输出 PCAP 路径")
    demo.set_defaults(func=cmd_demo)

    analyze = sub.add_parser("analyze", parents=[common], help="调用 LLM API 研判事件")
    analyze.add_argument("--event-id", help="只研判指定事件")
    analyze.add_argument("--limit", type=int, default=50, help="最多处理多少条待研判事件")
    analyze.set_defaults(func=cmd_analyze)

    interfaces = sub.add_parser("interfaces", help="列出实时抓包可用网卡")
    interfaces.set_defaults(func=cmd_interfaces)

    events = sub.add_parser("events", parents=[common], help="查看最近告警")
    events.add_argument("--limit", type=int, default=20)
    events.add_argument("--category", help="按 Flood / Replay / SensitiveInfo 过滤")
    events.set_defaults(func=cmd_events)

    assessments = sub.add_parser(
        "assessments", parents=[common], help="查看最近的模型研判结果"
    )
    assessments.add_argument("--limit", type=int, default=20)
    assessments.set_defaults(func=cmd_assessments)

    stats = sub.add_parser("stats", parents=[common], help="查看数据库统计")
    stats.set_defaults(func=cmd_stats)
    return parser


def main(argv: list[str] | None = None) -> int:
    _force_utf8_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    _setup_logging(getattr(args, "verbose", False))
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        logger.error("%s", exc)
        if getattr(args, "verbose", False):
            raise
        return 1
