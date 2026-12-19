"""校验位、归一化与脱敏工具。"""
from __future__ import annotations

import datetime
import re

# 身份证号（GB 11643）校验：ISO 7064 MOD 11-2
ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
ID_CHECK_CHARS = "10X98765432"

# 省级行政区划代码（前两位）
PROVINCE_CODES = {
    "11": "北京", "12": "天津", "13": "河北", "14": "山西", "15": "内蒙古",
    "21": "辽宁", "22": "吉林", "23": "黑龙江", "31": "上海", "32": "江苏",
    "33": "浙江", "34": "安徽", "35": "福建", "36": "江西", "37": "山东",
    "41": "河南", "42": "湖北", "43": "湖南", "44": "广东", "45": "广西",
    "46": "海南", "50": "重庆", "51": "四川", "52": "贵州", "53": "云南",
    "54": "西藏", "61": "陕西", "62": "甘肃", "63": "青海", "64": "宁夏",
    "65": "新疆", "71": "台湾", "81": "香港", "82": "澳门",
}

_PATH_USER_RE = re.compile(
    r"(?i)((?:[A-Za-z]:[\\/]{1,2}Users[\\/]{1,2}|/Users/|/home/))([^\\/]+)([\\/]{1,2})?"
)


def id_card_check_char(body17: str) -> str:
    """根据前 17 位计算身份证号校验位。"""
    total = sum(int(ch) * weight for ch, weight in zip(body17, ID_WEIGHTS))
    return ID_CHECK_CHARS[total % 11]


def validate_id_card(value: str) -> tuple[bool, str]:
    """校验 18 位身份证号，返回 (是否有效, 原因)。"""
    v = value.strip().upper()
    if len(v) != 18:
        return False, "长度不是 18 位"
    body, check = v[:17], v[17]
    if not body.isdigit() or check not in "0123456789X":
        return False, "包含非法字符"
    if check != id_card_check_char(body):
        return False, "校验位不匹配"
    if body[:2] not in PROVINCE_CODES:
        return False, "行政区划码无效"
    try:
        birth = datetime.date(int(body[6:10]), int(body[10:12]), int(body[12:14]))
    except ValueError:
        return False, "出生日期无效"
    if birth.year < 1900 or birth > datetime.date.today():
        return False, "出生日期越界"
    if body[14:17] == "000":
        return False, "顺序码无效"
    return True, "校验位通过"


def luhn_ok(number: str) -> bool:
    """Luhn 校验（银行卡号）。"""
    digits = [int(ch) for ch in number if ch.isdigit()]
    if not digits:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def normalize_value(type_: str, value: str) -> str:
    """归一化用于指纹计算：忽略大小写、分隔符等无关差异。"""
    if type_ == "id_card":
        return value.strip().upper()
    if type_ == "phone":
        digits = re.sub(r"\D", "", value)
        if len(digits) == 13 and digits.startswith("86"):
            digits = digits[2:]
        return digits
    if type_ == "bank_card":
        return re.sub(r"\D", "", value)
    if type_ == "email":
        return value.strip().lower()
    if type_ == "metadata":
        return value.strip().replace("\\", "/").rstrip("/").lower()
    return value.strip()


def mask_value(type_: str, value: str) -> str:
    """按类型脱敏，用于报告展示。"""
    if type_ == "id_card":
        v = value.upper()
        return v[:4] + "*" * (len(v) - 6) + v[-2:] if len(v) > 6 else "*" * len(v)
    if type_ == "phone":
        return value[:3] + "****" + value[-4:] if len(value) >= 7 else "****"
    if type_ == "bank_card":
        return value[:4] + "*" * (len(value) - 8) + value[-4:] if len(value) > 8 else "*" * len(value)
    if type_ == "email":
        local, _, domain = value.partition("@")
        return (local[:1] + "***@" + domain) if local else "***@" + domain
    if type_ == "metadata":
        return _PATH_USER_RE.sub(lambda m: m.group(1) + m.group(2)[:1] + "***" + (m.group(3) or ""), value)
    return value[:1] + "***" if value else ""
