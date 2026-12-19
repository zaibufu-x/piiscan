"""命令行入口：piiscan [选项] [路径...]。"""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from . import baseline as baseline_mod
from .report import render_json, render_terminal
from .scanner import DEFAULT_MAX_BYTES, filter_by_confidence, scan, write_result_baseline


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"无效的整数：{value}") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("必须为正整数")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="piiscan",
        description="离线、低误报的代码隐私信息扫描器（中国 PII 优先）",
    )
    parser.add_argument("paths", nargs="*", help="要扫描的文件或目录，默认当前目录")
    parser.add_argument("--staged", action="store_true", help="只扫描 git 暂存区（pre-commit 场景）")
    parser.add_argument(
        "--format", choices=("terminal", "json"), default="terminal", help="输出格式（默认 terminal）"
    )
    parser.add_argument(
        "--min-confidence",
        choices=("low", "medium", "high"),
        default="medium",
        help="最低报告置信度（默认 medium）",
    )
    parser.add_argument("--baseline", metavar="FILE", help="读取基线文件，忽略已登记的命中")
    parser.add_argument(
        "--write-baseline",
        nargs="?",
        const="",
        metavar="FILE",
        help="把当前全部命中写入基线（默认 .piiscan-baseline.json）",
    )
    parser.add_argument(
        "--exclude", action="append", default=[], metavar="PATTERN", help="额外排除路径模式，可重复"
    )
    parser.add_argument(
        "--max-size", type=_positive_int, default=DEFAULT_MAX_BYTES, metavar="BYTES", help="单文件大小上限（默认 2 MiB）"
    )
    parser.add_argument("--include-raw", action="store_true", help="输出完整原始值（默认脱敏）")
    parser.add_argument("--no-color", action="store_true", help="禁用终端颜色")
    parser.add_argument("--gui", action="store_true", help="启动 tkinter 图形界面")
    parser.add_argument("--version", action="version", version=f"piiscan {__version__}")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.gui:
        try:
            from .gui import main as gui_main
        except ImportError as exc:
            print(
                "错误：无法加载 tkinter 图形界面（" + str(exc) + "）。"
                "Linux 可安装 python3-tk 后重试，或改用命令行模式。",
                file=sys.stderr,
            )
            return 2
        return gui_main()

    if args.staged and args.paths:
        parser.error("--staged 不能与具体路径同时使用")
    paths = args.paths or ["."]

    baseline_set = None
    salt = ""
    if args.baseline and args.write_baseline is None:
        try:
            baseline_set, salt = baseline_mod.load_baseline(args.baseline)
        except ValueError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 2

    try:
        result = scan(
            paths,
            staged=args.staged,
            excludes=args.exclude,
            max_bytes=args.max_size,
            baseline_fingerprints=baseline_set,
            baseline_salt=salt,
        )
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2

    if args.write_baseline is not None:
        target = args.write_baseline or args.baseline or baseline_mod.DEFAULT_BASELINE_FILE
        try:
            write_result_baseline(result, target)
        except OSError as exc:
            print(f"错误：无法写入基线 {target}：{exc}", file=sys.stderr)
            return 2

    filter_by_confidence(result, args.min_confidence)

    if args.format == "json":
        print(render_json(result, include_raw=args.include_raw))
    else:
        color = bool(sys.stdout.isatty()) and not args.no_color and not os.environ.get("NO_COLOR")
        print(render_terminal(result, color=color, include_raw=args.include_raw))
    return 1 if result.findings else 0


if __name__ == "__main__":
    sys.exit(main())
