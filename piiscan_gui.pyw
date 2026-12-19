"""Windows 双击启动图形界面（用 pythonw 运行时没有黑色控制台窗口）。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def _show_error(message: str) -> None:
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(0, message, "piiscan", 0x10)
    except Exception:
        print(message, file=sys.stderr)


try:
    from piiscan.gui import main
except ImportError as exc:
    if exc.name and (exc.name == "tkinter" or exc.name.startswith("tkinter.")):
        _show_error(
            "无法加载 tkinter 图形界面：" + str(exc) + "\n\n"
            "请重新运行 Python 安装程序，选择 Modify，勾选 “tcl/tk and IDLE” 后再试。"
        )
    else:
        _show_error("启动 piiscan 图形界面失败：" + str(exc))
    raise SystemExit(2)

if __name__ == "__main__":
    raise SystemExit(main())
