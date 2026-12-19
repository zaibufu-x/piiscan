"""终端与 JSON 输出。"""
from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .models import CONFIDENCE_LABELS, TYPE_LABELS
from .validators import mask_value

SKIP_LABELS = {
    "binary": "二进制",
    "too_large": "过大",
    "lock": "锁文件",
    "unreadable": "不可读",
}

_COLORS = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[2m"}
_RESET = "\033[0m"
_BOLD = "\033[1m"


def _style(text: str, code: str, enabled: bool) -> str:
    if enabled and code:
        return f"{code}{text}{_RESET}"
    return text


def render_terminal(result, *, color: bool = False, include_raw: bool = False) -> str:
    out: list[str] = []
    head = f"piiscan {__version__} · 扫描 {result.files_scanned} 个文件"
    extras: list[str] = []
    if result.ignored:
        extras.append(f"忽略 {result.ignored} 个")
    skipped_total = sum(result.skipped.values())
    if skipped_total:
        detail = "、".join(
            f"{SKIP_LABELS.get(k, k)} {v}" for k, v in sorted(result.skipped.items())
        )
        extras.append(f"跳过 {skipped_total} 个（{detail}）")
    if extras:
        head += "，" + "，".join(extras)
    out.append(head)
    out.append("")

    if result.baseline_path:
        out.append(
            f"已写入基线：{result.baseline_path}（{result.baseline_written} 条指纹，不含明文）"
        )
        out.append("")

    if result.findings:
        current_file = None
        for f in result.findings:
            if f.file != current_file:
                current_file = f.file
                out.append(_style(f.file, _BOLD, color))
            label = TYPE_LABELS.get(f.type, f.type)
            conf = CONFIDENCE_LABELS.get(f.confidence, f.confidence)
            shown = f.value if include_raw else mask_value(f.type, f.value)
            marker = _style(f"[{conf}]", _COLORS.get(f.confidence, ""), color)
            out.append(f"  {f.line}:{f.column}  {marker} {label}  {shown}  · {f.reason}")
        out.append("")
        counts = Counter(f.confidence for f in result.findings)
        summary = (
            f"共 {len(result.findings)} 处命中："
            f"高 {counts.get('high', 0)} · 中 {counts.get('medium', 0)} · 低 {counts.get('low', 0)}"
        )
    else:
        summary = "共 0 处命中"
        if not result.baseline_written:
            out.append("未发现需要报告的隐私信息。")
            out.append("")

    if result.baselined:
        summary += f"；另有 {result.baselined} 处已被基线忽略"
    if result.hidden_by_confidence:
        summary += (
            f"；{result.hidden_by_confidence} 处低于当前置信度阈值未显示"
            "（--min-confidence low 可查看）"
        )
    out.append(summary)
    return "\n".join(out)


def build_json(result, *, include_raw: bool = False) -> dict:
    counts = Counter(f.confidence for f in result.findings)
    findings = []
    for f in result.findings:
        item = {
            "type": f.type,
            "category": f.category,
            "confidence": f.confidence,
            "file": f.file,
            "line": f.line,
            "column": f.column,
            "value": f.value if include_raw else mask_value(f.type, f.value),
            "reason": f.reason,
            "fingerprint": f.fingerprint,
        }
        if include_raw:
            item["raw"] = f.value
        findings.append(item)
    return {
        "tool": "piiscan",
        "version": __version__,
        "summary": {
            "files_scanned": result.files_scanned,
            "ignored": result.ignored,
            "skipped": dict(result.skipped),
            "baselined": result.baselined,
            "hidden_by_confidence": result.hidden_by_confidence,
            "reported": len(findings),
            "by_confidence": {k: counts.get(k, 0) for k in ("high", "medium", "low")},
            "baseline_written": result.baseline_written,
            "baseline_path": result.baseline_path or None,
        },
        "findings": findings,
    }


def render_json(result, *, include_raw: bool = False) -> str:
    return json.dumps(build_json(result, include_raw=include_raw), ensure_ascii=False, indent=2)
