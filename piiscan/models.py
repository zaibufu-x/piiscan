"""数据模型：候选命中、最终命中与置信度定义。"""
from __future__ import annotations

from dataclasses import dataclass

CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}
CONFIDENCE_LABELS = {"high": "高", "medium": "中", "low": "低"}

TYPE_LABELS = {
    "id_card": "身份证号",
    "phone": "手机号",
    "bank_card": "银行卡号",
    "email": "邮箱地址",
    "metadata": "本机路径",
}


@dataclass
class Match:
    """单行内的候选命中（尚未附带文件位置）。"""

    type: str
    category: str
    start: int
    end: int
    value: str
    confidence: str
    reason: str
    fake: bool = False


@dataclass
class Finding:
    """最终输出的一条命中。"""

    type: str
    category: str
    file: str
    line: int
    column: int
    value: str
    confidence: str
    reason: str
    fingerprint: str = ""
