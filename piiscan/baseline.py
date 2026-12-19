"""基线文件：只保存带盐哈希指纹，不保存明文隐私数据。"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import tempfile
from pathlib import Path

from .validators import normalize_value

DEFAULT_BASELINE_FILE = ".piiscan-baseline.json"
BASELINE_VERSION = 1


def make_salt() -> str:
    return secrets.token_hex(8)


def compute_fingerprint(type_: str, path: str, value: str, salt: str = "") -> str:
    """指纹 = sha256(盐:类型:文件路径:归一化值) 的前 16 位十六进制。"""
    normalized = normalize_value(type_, value)
    raw = f"{salt}:{type_}:{path}:{normalized}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def load_baseline(path) -> tuple[set[str], str]:
    """读取基线，返回 (指纹集合, 盐)。文件不存在时返回空。"""
    p = Path(path)
    if not p.exists():
        return set(), ""
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"无法读取基线文件 {p}：{exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("fingerprints"), list):
        raise ValueError(f"基线文件格式不正确：{p}")
    version = data.get("version", BASELINE_VERSION)
    if version != BASELINE_VERSION:
        raise ValueError(f"不支持的基线文件版本：{version}（{p}）")
    raw_fingerprints = data["fingerprints"]
    if any(not isinstance(item, str) for item in raw_fingerprints):
        raise ValueError(f"基线文件格式不正确：{p}")
    salt = data.get("salt", "")
    if not isinstance(salt, str):
        raise ValueError(f"基线文件格式不正确：{p}")
    return set(raw_fingerprints), salt


def save_baseline(path, fingerprints, salt: str = "") -> int:
    items = sorted(set(fingerprints))
    payload = {"version": BASELINE_VERSION, "salt": salt, "fingerprints": items}
    p = Path(path)
    directory = p.parent if str(p.parent) else Path(".")
    fd, tmp_name = tempfile.mkstemp(prefix=p.name + ".", suffix=".tmp", dir=str(directory))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        os.replace(tmp_name, p)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return len(items)
