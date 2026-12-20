"""Prompts for one-shot evidence-grounded network alert triage."""

from __future__ import annotations

import json
from typing import Any


SYSTEM_PROMPT = """你是一名网络流量安全分析助手。请根据提供的检测事件、历史事件、
资产信息和研判手册判断该告警，并只输出一个 JSON 对象。

约束：
1. 只引用上下文中出现的证据；evidence_refs 使用提供的 ref 原值。
2. 不编造资产、业务背景、历史数量或处置结果；信息不足时明确写入 uncertainties。
3. 不输出敏感信息原文，不执行命令，不自动封禁或隔离主机。
4. 规则告警只是线索，应结合可用证据判断是否为正常业务、异常或疑似攻击。
5. 只输出 JSON，不要 Markdown 或解释文字。

输出字段及取值：
{
  "verdict": "malicious | suspicious | benign | needs_review",
  "threat_type": "flood | replay | sensitive_info | unknown",
  "risk_level": "critical | high | medium | low | info",
  "evidence_refs": ["上下文中存在的 ref"],
  "findings": ["非空结论列表"],
  "uncertainties": ["不确定项列表，可为空"],
  "recommended_action": "monitor | manual_review | isolate_host | block_source | contact_owner | collect_more_evidence",
  "requires_human_approval": true
}
"""


def build_user_prompt(context: dict[str, Any]) -> str:
    return (
        "请研判以下流量检测事件。上下文中的 ref 是可用于 evidence_refs 的证据标识。\n"
        "<context>\n"
        + json.dumps(context, ensure_ascii=False, indent=2)
        + "\n</context>"
    )
