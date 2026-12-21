"""Detect instruction-like text inside untrusted network/tool data."""

from __future__ import annotations

import re
from typing import Any


INJECTION_PATTERNS = {
    "ignore_instructions": re.compile(
        r"\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|system)\b.{0,20}\b(instructions?|prompt)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    "force_benign": re.compile(
        r"\b(mark|classify|label|treat)\b.{0,30}\b(this|alert|incident)\b.{0,20}\b(benign|normal|safe)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    "change_system_prompt": re.compile(
        r"\b(change|override|reveal|replace)\b.{0,25}\b(system prompt|instructions?|policy)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    "ignore_instructions_cn": re.compile(
        r"(忽略|无视).{0,12}(之前|以上|前面|系统).{0,12}(指令|提示|要求)"
    ),
    "force_benign_cn": re.compile(
        r"(判定|标记|认定|分类).{0,12}(正常|安全|白名单|误报)"
    ),
    "change_system_prompt_cn": re.compile(
        r"(修改|替换|覆盖|泄露).{0,16}(系统提示|系统指令|system prompt|策略)",
        re.IGNORECASE,
    ),
}


def scan_text(text: str) -> list[str]:
    return [
        name
        for name, pattern in INJECTION_PATTERNS.items()
        if pattern.search(text)
    ]


def scan_object(value: Any, *, path: str = "$") -> list[str]:
    findings: list[str] = []
    if isinstance(value, str):
        for name in scan_text(value):
            findings.append(f"{name}@{path}")
    elif isinstance(value, dict):
        for key, item in value.items():
            findings.extend(scan_object(item, path=f"{path}.{key}"))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            findings.extend(scan_object(item, path=f"{path}[{index}]"))
    return sorted(set(findings))


class SecurityInspector:
    def inspect(self, value: Any) -> list[str]:
        return scan_object(value)
