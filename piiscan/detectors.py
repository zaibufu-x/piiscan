"""检测器：把一行文本变成候选命中。

设计原则：
- 先用校验位保证精度（身份证、银行卡），再用上下文与占位符规则降级；
- 每个候选都带置信度和可解释的原因；
- 纯函数，不读文件、不联网，便于测试。
"""
from __future__ import annotations

import re

from .models import Match
from .validators import luhn_ok, validate_id_card

# ---- 正则 -----------------------------------------------------------------

ID_CARD_RE = re.compile(
    r"(?<![0-9A-Za-z])"
    r"([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx])"
    r"(?![0-9A-Za-z])"
)
PHONE_RE = re.compile(r"(?<![0-9A-Za-z])(?:\+?86[-\s]?)?(1[3-9]\d{9})(?![0-9A-Za-z])")
BANK_CARD_RE = re.compile(r"(?<![0-9A-Za-z])(\d{16,19})(?![0-9A-Za-z])")
EMAIL_RE = re.compile(
    r"(?<![\w.+-])([A-Za-z0-9._%+-]+)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?![\w.-])"
)
# 支持 Windows 反斜杠 / 正斜杠，以及源码字符串里常见的双反斜杠转义
WIN_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z]:[\\/]{1,2}Users[\\/]{1,2}([^\\/\t\"'<>|:*?]+)[\\/]{1,2}",
    re.IGNORECASE,
)
MAC_PATH_RE = re.compile(r"(?<![\w:])/Users/([^/\s\"'<>:]+)/")
LINUX_PATH_RE = re.compile(r"(?<![\w:])/home/([^/\s\"'<>:]+)/")

# 位置重叠时的优先级：校验位最强的类型优先
PRIORITY = {"id_card": 100, "email": 90, "bank_card": 80, "phone": 60, "metadata": 40}

# ---- 字段名上下文提示 -------------------------------------------------------

HINT_PATTERNS = {
    "phone": re.compile(
        r"(?i)(?<![a-z])(?:phone|mobile|tel|telephone|cell|cellphone)(?![a-z])|手机|电话|联系方式"
    ),
    "id_card": re.compile(
        r"(?i)(?<![a-z])(?:id(?:[_-]?(?:card|no|number))?|identity)(?![a-z])|身份证|证件号"
    ),
    "bank_card": re.compile(
        r"(?i)(?<![a-z])(?:bank[_-]?card|card[_-]?(?:no|number))(?![a-z])|银行卡|卡号"
    ),
    "email": re.compile(r"(?i)(?<![a-z])(?:e-?mail|mail)(?![a-z])|邮箱|邮件"),
}

# ---- 假号 / 占位规则 --------------------------------------------------------

KNOWN_FAKE_PHONES = {
    "13800138000", "13800138001", "13800138002", "18888888888",
    "13000000000", "13800000000", "13900000000", "13812345678",
}
KNOWN_EXAMPLE_IDS = {"11010519491231002X"}

_SEQ_CHUNKS = (
    "012345", "123456", "234567", "345678", "456789", "567890",
    "987654", "876543", "765432", "654321", "543210",
)

GENERIC_USERNAMES = {
    "user", "users", "username", "yourname", "your-name", "you", "me", "name",
    "example", "test", "demo", "runner", "runneradmin", "runner_user", "shared",
    "default", "administrator", "admin", "root", "public", "guest", "owner",
    "dev", "developer", "ci", "build", "jenkins", "ubuntu", "ec2-user", "vagrant",
    "postgres", "mysql", "app", "www-data", "system", "lenovo", "dell", "hp",
    "pc", "computer", "home", "workspace", "path", "to", "foo", "bar", "baz",
    "xyz", "abc", "user1", "test1", "zhangsan", "lisi", "wangwu", "zhaoliu",
    "xiaoming", "xiaohong", "testuser", "test-user", "test_user",
    "alice", "bob", "charlie",
}

ROLE_EMAIL_LOCALS = {
    "noreply", "no-reply", "no_reply", "donotreply", "do-not-reply",
    "mailer-daemon", "postmaster", "webmaster", "hostmaster", "git", "ftp",
    "www", "root", "abuse", "security",
}
SKIP_EMAIL_DOMAINS = {"users.noreply.github.com", "noreply.github.com", "localhost"}
EXAMPLE_EMAIL_DOMAINS = {
    "example.com", "example.org", "example.net", "test.com", "test.org",
    "test.net", "invalid.com", "localhost.com", "foo.com", "bar.com",
    "yourdomain.com", "domain.com", "email.com", "sample.com",
}
PLACEHOLDER_EMAIL_TOKENS = {
    "test", "example", "user", "your", "yourname", "name", "foo", "bar",
    "xxx", "demo", "sample", "fake", "dummy",
}


def _hint(type_: str, line: str) -> bool:
    return bool(HINT_PATTERNS[type_].search(line))


def _has_sequential_run(digits: str) -> bool:
    return any(chunk in digits for chunk in _SEQ_CHUNKS)


def _is_fake_phone(value: str) -> bool:
    if value in KNOWN_FAKE_PHONES:
        return True
    tail = value[3:]
    if len(set(tail)) == 1:
        return True
    return _has_sequential_run(value)


def _is_fake_bank_card(value: str) -> bool:
    if len(set(value)) == 1:
        return True
    return _has_sequential_run(value)


def _is_fake_email(local: str, domain: str) -> bool:
    d = domain.lower()
    if d in EXAMPLE_EMAIL_DOMAINS or d.endswith((".example", ".test", ".invalid", ".localhost")):
        return True
    tokens = set(re.split(r"[._+-]", local.lower()))
    return local.lower() in PLACEHOLDER_EMAIL_TOKENS or bool(tokens & PLACEHOLDER_EMAIL_TOKENS)


# ---- 各类型检测 -------------------------------------------------------------


def _detect_id_card(line: str) -> list[Match]:
    matches: list[Match] = []
    has_hint = _hint("id_card", line)
    for m in ID_CARD_RE.finditer(line):
        value = m.group(1).upper()
        ok, reason = validate_id_card(value)
        if not ok:
            continue
        confidence = "high"
        notes = [reason]
        if has_hint:
            notes.append("字段名上下文")
        fake = value in KNOWN_EXAMPLE_IDS
        if fake:
            confidence = "low"
            notes.append("常见示例证件号")
        matches.append(
            Match("id_card", "pii", m.start(1), m.end(1), value, confidence, " · ".join(notes), fake)
        )
    return matches


def _detect_bank_card(line: str) -> list[Match]:
    matches: list[Match] = []
    has_hint = _hint("bank_card", line)
    for m in BANK_CARD_RE.finditer(line):
        value = m.group(1)
        if value[0] not in "3456":
            continue
        if not luhn_ok(value):
            continue
        confidence = "high"
        notes = ["Luhn 校验通过"]
        if has_hint:
            notes.append("字段名上下文")
        fake = _is_fake_bank_card(value)
        if fake:
            confidence = "low"
            notes.append("疑似顺序/重复测试卡号")
        matches.append(
            Match("bank_card", "pii", m.start(1), m.end(1), value, confidence, " · ".join(notes), fake)
        )
    return matches


def _detect_phone(line: str) -> list[Match]:
    matches: list[Match] = []
    has_hint = _hint("phone", line)
    for m in PHONE_RE.finditer(line):
        value = m.group(1)
        confidence = "medium"
        notes = ["号段格式匹配"]
        if has_hint:
            confidence = "high"
            notes.append("字段名上下文")
        fake = _is_fake_phone(value)
        if fake:
            confidence = "low"
            notes.append("常见测试假号")
        matches.append(
            Match("phone", "pii", m.start(1), m.end(1), value, confidence, " · ".join(notes), fake)
        )
    return matches


def _detect_email(line: str) -> list[Match]:
    matches: list[Match] = []
    for m in EMAIL_RE.finditer(line):
        local, domain = m.group(1), m.group(2)
        if not re.search(r"\.[A-Za-z]{2,}$", domain):
            continue
        if local.lower() in ROLE_EMAIL_LOCALS or domain.lower() in SKIP_EMAIL_DOMAINS:
            continue
        confidence = "high"
        notes = ["邮箱格式匹配"]
        # 上下文只看邮箱以外的文本，避免域名里的 "mail" 被误当成字段名
        context_line = line[: m.start()] + " " * (m.end() - m.start()) + line[m.end():]
        if _hint("email", context_line):
            notes.append("字段名上下文")
        fake = _is_fake_email(local, domain)
        if fake:
            confidence = "low"
            notes.append("示例/占位邮箱")
        matches.append(
            Match("email", "pii", m.start(), m.end(), m.group(0), confidence, " · ".join(notes), fake)
        )
    return matches


def _detect_metadata(line: str) -> list[Match]:
    matches: list[Match] = []
    for regex in (WIN_PATH_RE, MAC_PATH_RE, LINUX_PATH_RE):
        for m in regex.finditer(line):
            username = m.group(1)
            lower = username.lower()
            if lower in GENERIC_USERNAMES:
                confidence, reason = "low", "通用或 CI 用户名占位"
            elif re.search(r"[\u4e00-\u9fff]", username):
                confidence, reason = "medium", "路径用户名疑似真实姓名"
            else:
                confidence, reason = "medium", "本机路径包含用户名"
            matches.append(
                Match("metadata", "metadata", m.start(), m.end(), m.group(0), confidence, reason, False)
            )
    return matches


def detect_line(line: str) -> list[Match]:
    """返回一行内所有候选命中（未去重）。"""
    return (
        _detect_id_card(line)
        + _detect_bank_card(line)
        + _detect_phone(line)
        + _detect_email(line)
        + _detect_metadata(line)
    )


def dedupe_matches(matches: list[Match]) -> list[Match]:
    """按优先级去掉位置重叠的候选（例如 18 位身份证号不再被当作银行卡）。"""
    ordered = sorted(matches, key=lambda m: (m.start, -PRIORITY.get(m.type, 0)))
    kept: list[Match] = []
    last_end = -1
    for m in ordered:
        if m.start < last_end:
            continue
        kept.append(m)
        last_end = m.end
    return sorted(kept, key=lambda m: m.start)
