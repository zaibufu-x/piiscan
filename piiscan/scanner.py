"""文件遍历、上下文抑制、聚集检测与基线过滤。"""
from __future__ import annotations

import fnmatch
import os
import re
import subprocess
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import baseline as baseline_mod
from .detectors import detect_line, dedupe_matches
from .models import CONFIDENCE_ORDER, Finding

DEFAULT_MAX_BYTES = 2 * 1024 * 1024
CLUSTER_MIN = 5
CLUSTER_TYPES = {"id_card", "bank_card"}

BUILTIN_IGNORED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".idea", ".vscode",
    "dist", "build", "site-packages", ".next", ".nuxt", ".parcel-cache", "coverage",
}

BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tiff", ".psd",
    ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war",
    ".class", ".so", ".dll", ".dylib", ".exe", ".bin", ".o", ".a", ".pyc", ".pyo",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi",
    ".wav", ".flac", ".ogg", ".sqlite", ".db", ".pack", ".idx", ".map",
}

IGNORED_FILENAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "poetry.lock",
    "uv.lock", "pipfile.lock", "composer.lock", "gemfile.lock", "go.sum",
}

NON_PROD_TEST_SEGMENTS = {
    "test", "tests", "__tests__", "spec", "specs", "fixtures", "fixture",
    "testdata", "test_data", "test-data", "mocks", "__mocks__", "stories",
}
NON_PROD_DOC_SEGMENTS = {"doc", "docs", "example", "examples", "sample", "samples"}
NON_PROD_FILE_PATTERNS = ("test_*", "*_test.*", "*.test.*", "*.spec.*", "conftest.py")


class ScanCancelled(Exception):
    """扫描被用户取消。"""


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    skipped: dict[str, int] = field(default_factory=dict)
    ignored: int = 0
    baselined: int = 0
    hidden_by_confidence: int = 0
    baseline_written: int = 0
    baseline_path: str = ""

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1


class IgnoreRules:
    """极简 .gitignore 匹配：支持注释、目录模式、/ 锚定、* 通配；忽略 ! 取反。"""

    def __init__(self, patterns=None):
        self.patterns: list[tuple[str, bool, bool]] = patterns or []

    @classmethod
    def from_root(cls, root: str) -> "IgnoreRules":
        path = Path(root) / ".gitignore"
        if not path.is_file():
            return cls()
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return cls()
        patterns: list[tuple[str, bool, bool]] = []
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("!"):
                continue
            dir_only = line.endswith("/")
            pat = line.strip("/")
            if not pat:
                continue
            anchored = line.startswith("/") or "/" in pat
            patterns.append((pat, anchored, dir_only))
        return cls(patterns)

    def match(self, rel: str, is_dir: bool = False) -> bool:
        parts = rel.split("/")
        segments = parts if is_dir else parts[:-1]
        name = parts[-1]
        for pat, anchored, dir_only in self.patterns:
            if anchored:
                if not dir_only and fnmatch.fnmatch(rel, pat):
                    return True
                for i in range(1, len(parts) + (1 if is_dir else 0)):
                    prefix = "/".join(parts[:i])
                    if fnmatch.fnmatch(prefix, pat):
                        return True
            elif dir_only:
                if any(fnmatch.fnmatch(seg, pat) for seg in segments):
                    return True
            else:
                if any(fnmatch.fnmatch(seg, pat) for seg in segments) or fnmatch.fnmatch(name, pat):
                    return True
        return False


def _matches_exclude(rel: str, excludes) -> bool:
    parts = rel.split("/")
    for pat in excludes:
        if "/" in pat:
            if fnmatch.fnmatch(rel, pat):
                return True
        elif any(fnmatch.fnmatch(seg, pat) for seg in parts):
            return True
    return False


def _is_binary_name(low_name: str) -> bool:
    if low_name.endswith((".min.js", ".min.css")):
        return True
    return Path(low_name).suffix in BINARY_SUFFIXES


def path_context(relpath: str) -> str | None:
    """判断文件是否位于测试/示例/文档路径；命中返回中文标签。"""
    parts = [p.lower() for p in relpath.split("/")]
    dirs, name = parts[:-1], parts[-1]
    if any(seg in NON_PROD_TEST_SEGMENTS for seg in dirs) or any(
        fnmatch.fnmatch(name, pattern) for pattern in NON_PROD_FILE_PATTERNS
    ):
        return "测试/示例"
    if any(seg in NON_PROD_DOC_SEGMENTS for seg in dirs) or name.startswith("readme") or name.endswith(".md"):
        return "文档/示例"
    return None


def _downgrade(confidence: str) -> str:
    order = ("low", "medium", "high")
    return order[max(0, order.index(confidence) - 1)]


def decode_text(data: bytes) -> str:
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _apply_cluster(findings: list[Finding], fake_flags: list[bool]) -> None:
    counts = Counter(
        f.type for f, fake in zip(findings, fake_flags) if not fake and f.type in CLUSTER_TYPES
    )
    for f, fake in zip(findings, fake_flags):
        n = counts.get(f.type, 0)
        if not fake and f.type in CLUSTER_TYPES and n >= CLUSTER_MIN:
            f.confidence = "high"
            f.reason = f"{f.reason}；同文件聚集命中（共 {n} 处）"


_LINE_BREAK_RE = re.compile(r"\r\n|\n|\r")


def scan_text(display_path: str, text: str, cancel_event=None) -> list[Finding]:
    """扫描一段文本，返回附带文件位置的命中列表。"""
    findings: list[Finding] = []
    fake_flags: list[bool] = []
    context_label = path_context(display_path)
    for lineno, line in enumerate(_LINE_BREAK_RE.split(text), 1):
        if cancel_event is not None and lineno % 200 == 0 and cancel_event.is_set():
            raise ScanCancelled()
        if not line.strip():
            continue
        for m in dedupe_matches(detect_line(line)):
            confidence = m.confidence
            reason = m.reason
            if m.category != "metadata" and context_label:
                confidence = _downgrade(confidence)
                reason = f"{reason}；位于{context_label}路径，置信度降级"
            findings.append(
                Finding(m.type, m.category, display_path, lineno, m.start + 1, m.value, confidence, reason)
            )
            fake_flags.append(m.fake)
    _apply_cluster(findings, fake_flags)
    return findings


def _display_path(abs_path: str, base_dir: str) -> str:
    try:
        return os.path.relpath(abs_path, base_dir).replace(os.sep, "/")
    except ValueError:
        # Windows 上目标与基准不在同一盘符时 relpath 会抛 ValueError，退回绝对路径
        return os.path.abspath(abs_path).replace(os.sep, "/")


def _process_file(
    result: ScanResult, abs_path: str, base_dir: str, max_bytes: int, cancel_event=None
) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelled()
    display = _display_path(abs_path, base_dir)
    low_name = os.path.basename(abs_path).lower()
    if _is_binary_name(low_name):
        result.skip("binary")
        return
    if low_name in IGNORED_FILENAMES:
        result.skip("lock")
        return
    try:
        size = os.path.getsize(abs_path)
    except OSError:
        result.skip("unreadable")
        return
    if size > max_bytes:
        result.skip("too_large")
        return
    try:
        with open(abs_path, "rb") as fh:
            data = fh.read()
    except OSError:
        result.skip("unreadable")
        return
    if b"\0" in data[:8192]:
        result.skip("binary")
        return
    result.files_scanned += 1
    result.findings.extend(scan_text(display, decode_text(data), cancel_event))


def _collect_files(
    root_abs: str, excludes, result: ScanResult, base_dir: str, cancel_event=None
) -> list[str]:
    rules = IgnoreRules.from_root(root_abs)
    files: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root_abs):
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled()
        rel_dir = os.path.relpath(dirpath, root_abs).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir
        kept_dirs = []
        for d in sorted(dirnames):
            if d in BUILTIN_IGNORED_DIRS:
                continue
            rel = f"{rel_dir}/{d}" if rel_dir else d
            display = _display_path(os.path.join(dirpath, d), base_dir)
            if rules.match(rel, is_dir=True) or _matches_exclude(display, excludes):
                result.ignored += 1
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fn in sorted(filenames):
            rel = f"{rel_dir}/{fn}" if rel_dir else fn
            abs_path = os.path.join(dirpath, fn)
            display = _display_path(abs_path, base_dir)
            if rules.match(rel, is_dir=False) or _matches_exclude(display, excludes):
                result.ignored += 1
                continue
            if os.path.isfile(abs_path):
                files.append(abs_path)
    return files


def _git(args, cwd: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", cwd, *args], capture_output=True)


def _staged_blob_sizes(repo_root: str, names: list[str]) -> dict[str, int] | None:
    """批量查询暂存区 blob 大小，避免把超大文件整个读进内存。失败时返回 None。"""
    if not names:
        return {}
    payload = "".join(f":{name}\n" for name in names).encode("utf-8", "replace")
    completed = subprocess.run(
        ["git", "-C", repo_root, "cat-file", "--batch-check"],
        input=payload,
        capture_output=True,
    )
    if completed.returncode != 0:
        return None
    lines = completed.stdout.decode("utf-8", "replace").splitlines()
    if len(lines) != len(names):
        return None
    sizes: dict[str, int] = {}
    for name, line in zip(names, lines):
        parts = line.split()
        if len(parts) == 3 and parts[2].isdigit():
            sizes[name] = int(parts[2])
        elif parts and parts[-1] == "missing":
            sizes[name] = -1
        else:
            return None
    return sizes


def _scan_staged(
    result: ScanResult, base_dir: str, excludes, max_bytes: int, cancel_event=None
) -> None:
    top = _git(["rev-parse", "--show-toplevel"], base_dir)
    if top.returncode != 0:
        raise RuntimeError("当前目录不在 git 仓库中，无法使用 --staged")
    repo_root = top.stdout.decode("utf-8", "replace").strip()
    diff = _git(["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"], repo_root)
    if diff.returncode != 0:
        raise RuntimeError("读取 git 暂存区失败：" + diff.stderr.decode("utf-8", "replace").strip())
    names = [n for n in diff.stdout.decode("utf-8", "replace").split("\0") if n]
    sizes = _staged_blob_sizes(repo_root, names)
    for name in names:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled()
        abs_path = os.path.join(repo_root, name)
        display = _display_path(abs_path, base_dir)
        if display == ".." or display.startswith("../"):
            continue
        low_name = name.rsplit("/", 1)[-1].lower()
        if _is_binary_name(low_name):
            result.skip("binary")
            continue
        if low_name in IGNORED_FILENAMES:
            result.skip("lock")
            continue
        if _matches_exclude(display, excludes):
            result.ignored += 1
            continue
        if sizes is not None:
            blob_size = sizes.get(name)
            if blob_size == -1:
                result.skip("unreadable")
                continue
            if blob_size is not None and blob_size > max_bytes:
                result.skip("too_large")
                continue
        blob = subprocess.run(["git", "-C", repo_root, "show", f":{name}"], capture_output=True)
        if blob.returncode != 0:
            result.skip("unreadable")
            continue
        data = blob.stdout
        if len(data) > max_bytes:
            result.skip("too_large")
            continue
        if b"\0" in data[:8192]:
            result.skip("binary")
            continue
        result.files_scanned += 1
        result.findings.extend(scan_text(display, decode_text(data), cancel_event))


def scan(
    paths,
    *,
    staged: bool = False,
    excludes=(),
    max_bytes: int = DEFAULT_MAX_BYTES,
    baseline_fingerprints=None,
    baseline_salt: str = "",
    base_dir: str | None = None,
    cancel_event=None,
) -> ScanResult:
    """扫描文件或目录。base_dir 用于计算展示路径（默认当前工作目录）。"""
    result = ScanResult()
    base = os.path.abspath(base_dir) if base_dir else os.getcwd()
    excludes = tuple(excludes or ())
    seen_files: set[str] = set()
    seen_roots: set[str] = set()

    def first_time(path: str) -> bool:
        key = os.path.normcase(os.path.abspath(path))
        if key in seen_files:
            return False
        seen_files.add(key)
        return True

    if staged:
        _scan_staged(result, base, excludes, max_bytes, cancel_event)
    else:
        for raw in paths:
            if cancel_event is not None and cancel_event.is_set():
                raise ScanCancelled()
            p = Path(raw)
            if not p.exists():
                raise FileNotFoundError(f"路径不存在：{raw}")
            if p.is_file():
                abs_path = str(p.resolve())
                display = _display_path(abs_path, base)
                if _matches_exclude(display, excludes):
                    result.ignored += 1
                    continue
                if not first_time(abs_path):
                    continue
                _process_file(result, abs_path, base, max_bytes, cancel_event)
            else:
                root_abs = str(p.resolve())
                root_key = os.path.normcase(os.path.abspath(root_abs))
                if root_key in seen_roots:
                    continue
                seen_roots.add(root_key)
                for abs_path in _collect_files(root_abs, excludes, result, base, cancel_event):
                    if not first_time(abs_path):
                        continue
                    _process_file(result, abs_path, base, max_bytes, cancel_event)
    result.findings.sort(key=lambda f: (f.file, f.line, f.column, f.type))
    for f in result.findings:
        f.fingerprint = baseline_mod.compute_fingerprint(f.type, f.file, f.value, baseline_salt)
    if baseline_fingerprints is not None:
        kept = [f for f in result.findings if f.fingerprint not in baseline_fingerprints]
        result.baselined = len(result.findings) - len(kept)
        result.findings = kept
    return result


def filter_by_confidence(result: ScanResult, min_confidence: str) -> None:
    threshold = CONFIDENCE_ORDER[min_confidence]
    kept = [f for f in result.findings if CONFIDENCE_ORDER.get(f.confidence, 0) >= threshold]
    result.hidden_by_confidence += len(result.findings) - len(kept)
    result.findings = kept


def write_result_baseline(
    result: ScanResult,
    path: str,
    *,
    existing_fingerprints=None,
    salt: str | None = None,
    clear_findings: bool = True,
) -> int:
    """把当前命中写成基线（不写明文）。

    传入 existing_fingerprints 与 salt 时复用已有盐并合并旧指纹
    （用于在已加载基线的基础上追加新命中）；否则生成新盐覆盖写入。
    """
    if existing_fingerprints is not None and salt is not None and (salt or existing_fingerprints):
        use_salt = salt
        fingerprints = list(existing_fingerprints) + [
            baseline_mod.compute_fingerprint(f.type, f.file, f.value, use_salt)
            for f in result.findings
        ]
    else:
        use_salt = baseline_mod.make_salt()
        fingerprints = [
            baseline_mod.compute_fingerprint(f.type, f.file, f.value, use_salt)
            for f in result.findings
        ]
    count = baseline_mod.save_baseline(path, fingerprints, use_salt)
    result.baseline_written = count
    result.baseline_path = str(path)
    if clear_findings:
        result.findings = []
    return count
