#!/usr/bin/env python3
"""便捷启动脚本：python run.py ... 等价于 python -m piiscan ..."""
from __future__ import annotations

import os
import sys


def main() -> int:
    project_root = os.path.dirname(os.path.abspath(__file__))
    if project_root not in sys.path:
        sys.path.insert(0, project_root)
    from piiscan.cli import main as cli_main

    return cli_main()


if __name__ == "__main__":
    raise SystemExit(main())
