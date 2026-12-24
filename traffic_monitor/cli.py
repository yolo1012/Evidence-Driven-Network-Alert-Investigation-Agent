"""Command-line interface for ingestion, workers, API and evaluation."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

import uvicorn
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from sqlalchemy import select

from .api.app import create_app
from .capture import open_source
from .capture.live import list_interfaces
from .config import PROJECT_ROOT, load_config
from .container import Application
from .demo import generate_demo_pcap
from .evaluation import (
    build_dataset,
    run_benchmark,
    run_smoke_evaluation,
)
from .observability import configure_logging
from .storage.orm import EventRecord, InvestigationRecord
from .storage.serializers import (
    event_dict,
    investigation_dict,
    job_dict,
)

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
    configure_logging(verbose)


def _print(data) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2, default=str))


def cmd_run(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    if args.no_llm:
        config.llm.enabled = False
    application = Application(config)
    try:
        if args.pcap:
            result = application.ingestion.ingest_pcap(
                args.pcap, enqueue=config.llm.enabled
            )
        elif args.interface or not config.capture.pcap:
            from .detection.engine import DetectionEngine

            if args.interface:
                config.capture.interface = args.interface
            engine = DetectionEngine(config)
            events = []
            packets = 0
            source = open_source(config.capture)
            try:
                for packet in source:
                    packets += 1
                    events.extend(engine.process(packet))
                    if args.max_packets and packets >= args.max_packets:
                        break
            except KeyboardInterrupt:
                pass
            finally:
                source.close()
            result = {
                "packets": packets,
                **application.ingestion.ingest_events(
                    events, enqueue=config.llm.enabled
                ),
            }
        else:
            raise ValueError("未指定 PCAP 文件或网卡")

        worker_results = []
        if config.llm.enabled and not args.no_worker and result.get("jobs", 0):
            worker_results = []
            worker = application.build_worker()
            total_jobs = result["jobs"]
            print(
                f"[worker] processing {total_jobs} jobs "
                f"with concurrency={args.concurrency}"
            )
            processed = worker.run_forever(
                max_jobs=total_jobs, concurrency=args.concurrency
            )
            worker_results = [{"processed": processed}]
        _print(
            {
                "ingestion": result,
                "worker": worker_results,
                "stats": application.stats(),
            }
        )
    finally:
        application.close()
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    _print(generate_demo_pcap(args.output))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    host = args.host or config.api.host
    port = args.port or config.api.port
    uvicorn.run(create_app(args.config), host=host, port=port)
    return 0


def cmd_worker(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    application = Application(config)
    try:
        worker = application.build_worker()
        if args.once:
            outcome = worker.run_once()
            _print({"processed": 1 if outcome else 0, "outcome": outcome})
            return 0
        processed = worker.run_forever(
            max_jobs=args.max_jobs, concurrency=args.concurrency
        )
        _print({"processed": processed})
        return 0
    finally:
        application.close()


def cmd_analyze(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    application = Application(config)
    try:
        if args.incident_id:
            result = application.investigate_incident(args.incident_id)
            _print({"investigation": result})
        else:
            worker = application.build_worker()
            outcomes = []
            for _ in range(max(1, args.limit)):
                outcome = worker.run_once()
                if outcome is None:
                    break
                outcomes.append(outcome)
                if outcome["status"] != "succeeded":
                    break
            _print({"processed": len(outcomes)})
    finally:
        application.close()
    return 0


def cmd_interfaces(args: argparse.Namespace) -> int:
    _print({"interfaces": list_interfaces()})
    return 0


def cmd_events(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    application = Application(config)
    try:
        with application.database.session() as session:
            query = select(EventRecord)
            if args.category:
                query = query.where(EventRecord.category == args.category)
            rows = session.scalars(
                query.order_by(EventRecord.start_time.desc()).limit(args.limit)
            ).all()
            _print({"events": [event_dict(row) for row in rows]})
    finally:
        application.close()
    return 0


def cmd_incidents(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    application = Application(config)
    try:
        _print({"incidents": application.incidents.list(limit=args.limit)})
    finally:
        application.close()
    return 0


def cmd_investigations(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    application = Application(config)
    try:
        with application.database.session() as session:
            rows = session.scalars(
                select(InvestigationRecord)
                .order_by(InvestigationRecord.created_at.desc())
                .limit(args.limit)
            ).all()
            _print(
                {"investigations": [investigation_dict(row) for row in rows]}
            )
    finally:
        application.close()
    return 0


def cmd_jobs(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    application = Application(config)
    try:
        with application.database.session() as session:
            from .storage.orm import JobRecord

            rows = session.scalars(
                select(JobRecord).order_by(JobRecord.created_at.desc()).limit(args.limit)
            ).all()
            _print({"jobs": [job_dict(row) for row in rows]})
    finally:
        application.close()
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    application = Application(config)
    try:
        _print(application.stats())
    finally:
        application.close()
    return 0


def cmd_migrate(args: argparse.Namespace) -> int:
    os.environ["TRAFFIC_MONITOR_CONFIG"] = str(Path(args.config).resolve())
    alembic_config = AlembicConfig(str(PROJECT_ROOT / "alembic.ini"))
    alembic_command.upgrade(alembic_config, "head")
    _print({"migrated": True, "revision": "head"})
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    report = run_smoke_evaluation(
        config,
        suite_path=args.suite,
        live=args.live,
        output_dir=args.output_dir,
    )
    _print(report)
    return 0


def cmd_eval_dataset(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    if args.rebuild:
        build_dataset(args.dataset_dir)
    baseline_keys = (
        [item.strip() for item in args.baselines.split(",") if item.strip()]
        if args.baselines
        else None
    )
    report = run_benchmark(
        config,
        dataset_dir=args.dataset_dir,
        live_agent=args.live,
        baseline_keys=baseline_keys,
        repeats=args.repeats,
        output_dir=args.output_dir,
    )
    _print(
        {
            "dataset": report["dataset"],
            "mode": report["mode"],
            "detection": report["detection"]["metrics"],
            "agent": (
                {
                    key: item["aggregate"]
                    for key, item in report["agent"].items()
                }
                if report["agent"]
                else None
            ),
            "overall_passed": report["overall_passed"],
            "report_json": report["report_json"],
            "report_markdown": report["report_markdown"],
        }
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="traffic-monitor",
        description="流量告警调查 Agent 后端",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    common = _common()

    run = sub.add_parser("run", parents=[common], help="PCAP/实时抓包并创建调查任务")
    run.add_argument("--pcap", help="离线 PCAP/PCAPNG 文件")
    run.add_argument("--interface", help="覆盖配置中的网卡名称")
    run.add_argument("--max-packets", type=int, help="实时模式最多处理报文数")
    run.add_argument("--no-llm", action="store_true", help="只检测，不创建调查任务")
    run.add_argument("--no-worker", action="store_true", help="只入队，不运行本地 Worker")
    run.add_argument("--concurrency", type=int, default=2, help="内联 Worker 并发数")
    run.set_defaults(func=cmd_run)

    demo = sub.add_parser("demo", help="生成合成 PCAP")
    demo.add_argument("--output", default="data/demo.pcap")
    demo.set_defaults(func=cmd_demo)

    serve = sub.add_parser("serve", parents=[common], help="启动 FastAPI 服务")
    serve.add_argument("--host")
    serve.add_argument("--port", type=int)
    serve.set_defaults(func=cmd_serve)

    worker = sub.add_parser("worker", parents=[common], help="运行持久化任务 Worker")
    worker.add_argument("--once", action="store_true")
    worker.add_argument("--max-jobs", type=int)
    worker.add_argument("--concurrency", type=int, default=1)
    worker.set_defaults(func=cmd_worker)

    analyze = sub.add_parser("analyze", parents=[common], help="执行调查任务")
    analyze.add_argument("--incident-id")
    analyze.add_argument("--limit", type=int, default=20)
    analyze.set_defaults(func=cmd_analyze)

    interfaces = sub.add_parser("interfaces", help="列出抓包网卡")
    interfaces.set_defaults(func=cmd_interfaces)

    events = sub.add_parser("events", parents=[common], help="查看检测事件")
    events.add_argument("--limit", type=int, default=20)
    events.add_argument("--category")
    events.set_defaults(func=cmd_events)

    incidents = sub.add_parser("incidents", parents=[common], help="查看 Incident")
    incidents.add_argument("--limit", type=int, default=20)
    incidents.set_defaults(func=cmd_incidents)

    investigations = sub.add_parser(
        "investigations", parents=[common], help="查看调查结果"
    )
    investigations.add_argument("--limit", type=int, default=20)
    investigations.set_defaults(func=cmd_investigations)

    jobs = sub.add_parser("jobs", parents=[common], help="查看持久化任务")
    jobs.add_argument("--limit", type=int, default=20)
    jobs.set_defaults(func=cmd_jobs)

    stats = sub.add_parser("stats", parents=[common], help="查看统计")
    stats.set_defaults(func=cmd_stats)

    migrate = sub.add_parser(
        "migrate", parents=[common], help="执行 Alembic 数据库迁移"
    )
    migrate.set_defaults(func=cmd_migrate)

    evaluate = sub.add_parser("eval", parents=[common], help="运行 Smoke Eval")
    evaluate.add_argument("--live", action="store_true", help="调用真实模型 API")
    evaluate.add_argument("--suite")
    evaluate.add_argument("--output-dir")
    evaluate.set_defaults(func=cmd_eval)

    evaluate_dataset = sub.add_parser(
        "eval-dataset",
        parents=[common],
        help="运行 backend-agent-v1 固定数据集与基线消融",
    )
    evaluate_dataset.add_argument(
        "--live", action="store_true", help="运行真实模型的 Agent 基线"
    )
    evaluate_dataset.add_argument(
        "--baselines",
        help="逗号分隔：A_single_call,B_tool_calling,C_tool_verifier,D_full",
    )
    evaluate_dataset.add_argument("--repeats", type=int, default=1)
    evaluate_dataset.add_argument("--dataset-dir")
    evaluate_dataset.add_argument("--output-dir")
    evaluate_dataset.add_argument(
        "--rebuild", action="store_true", help="重新生成固定 PCAP 数据集"
    )
    evaluate_dataset.set_defaults(func=cmd_eval_dataset)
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
