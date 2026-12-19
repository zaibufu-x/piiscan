"""tkinter 图形界面（标准库实现，不引入额外依赖）。

用法：piiscan --gui 或 piiscan-gui；也可以在终端运行 python -m piiscan.gui。
"""
from __future__ import annotations

import json
import os
import queue
import threading
import tkinter as tk
from collections import Counter
from dataclasses import replace
from tkinter import filedialog, messagebox, ttk
from tkinter import font as tkfont

from . import __version__
from . import baseline as baseline_mod
from .models import CONFIDENCE_LABELS, CONFIDENCE_ORDER, TYPE_LABELS
from .report import build_json
from .scanner import ScanCancelled, scan, write_result_baseline
from .validators import mask_value

CONF_VIEW_OPTIONS = ("低（显示全部）", "中（默认）", "高（仅高置信）")
CONF_VIEW_TO_KEY = {"低（显示全部）": "low", "中（默认）": "medium", "高（仅高置信）": "high"}
TYPE_VIEW_ALL = "全部类型"
DEFAULT_MAX_BYTES = 2 * 1024 * 1024

ROW_COLORS = {
    "high": {"background": "#fde8e8", "foreground": "#9b1c1c"},
    "medium": {"background": "#fff4e0", "foreground": "#92400e"},
    "low": {"background": "#f3f4f6", "foreground": "#4b5563"},
}


class PiiscanApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(f"piiscan {__version__} · 代码隐私信息扫描器")
        self.root.geometry("1120x700")
        self.root.minsize(900, 580)

        self._queue: queue.Queue = queue.Queue()
        self._worker: threading.Thread | None = None
        self._cancel_event: threading.Event | None = None
        self._busy = False
        self._closing = False
        self._result = None
        self._visible: list = []
        self._baseline_context = None

        self._setup_style()
        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.bind("<F5>", lambda _event: self._start_scan())
        self.root.after(100, self._poll_queue)

    # ---- 样式与布局 ---------------------------------------------------------

    def _setup_style(self) -> None:
        try:
            families = set(tkfont.families(self.root))
        except tk.TclError:
            families = set()
        preferred = [
            "Microsoft YaHei UI", "Microsoft YaHei", "PingFang SC",
            "Noto Sans CJK SC", "Source Han Sans SC", "WenQuanYi Micro Hei",
            "SimSun", "Arial Unicode MS",
        ]
        family = next((name for name in preferred if name in families), None)
        for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont", "TkTooltipFont"):
            try:
                font_obj = tkfont.nametofont(name)
                if family:
                    font_obj.configure(family=family)
                font_obj.configure(size=10)
            except tk.TclError:
                pass

        style = ttk.Style(self.root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Treeview", rowheight=27)
        style.configure("Hint.TLabel", foreground="#6b7280")
        style.configure("Primary.TButton", padding=(12, 4))
        if family:
            style.configure("Treeview.Heading", font=(family, 10, "bold"))
            style.configure("Title.TLabel", font=(family, 14, "bold"))
        else:
            style.configure("Treeview.Heading", font="TkHeadingFont")

    def _build_ui(self) -> None:
        outer = ttk.Frame(self.root, padding=(14, 10))
        outer.pack(fill="both", expand=True)

        # 标题行
        title_row = ttk.Frame(outer)
        title_row.pack(fill="x")
        ttk.Label(title_row, text="piiscan · 代码隐私信息扫描器", style="Title.TLabel").pack(side="left")
        ttk.Label(title_row, text="离线运行 · 结果脱敏 · 不联网", style="Hint.TLabel").pack(side="right")

        # 路径行
        path_row = ttk.Frame(outer)
        path_row.pack(fill="x", pady=(10, 4))
        ttk.Label(path_row, text="扫描路径：").pack(side="left")
        self.path_var = tk.StringVar(value=os.getcwd())
        self.path_entry = ttk.Entry(path_row, textvariable=self.path_var)
        self.path_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Button(path_row, text="选择目录…", command=self._choose_dir).pack(side="left", padx=(0, 4))
        ttk.Button(path_row, text="选择文件…", command=self._choose_file).pack(side="left")

        # 选项行
        opt_row = ttk.Frame(outer)
        opt_row.pack(fill="x", pady=4)
        self.staged_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(opt_row, text="仅扫描 git 暂存区", variable=self.staged_var).pack(side="left")
        ttk.Label(opt_row, text="   最低置信度：").pack(side="left")
        self.conf_var = tk.StringVar(value="中（默认）")
        self.conf_box = ttk.Combobox(
            opt_row, textvariable=self.conf_var, values=CONF_VIEW_OPTIONS,
            width=13, state="readonly",
        )
        self.conf_box.pack(side="left")
        self.conf_box.bind("<<ComboboxSelected>>", lambda _event: self._refresh_view())
        ttk.Label(opt_row, text="   基线文件：").pack(side="left")
        self.baseline_var = tk.StringVar(value="")
        ttk.Entry(opt_row, textvariable=self.baseline_var, width=26).pack(side="left", padx=(0, 4))
        ttk.Button(opt_row, text="浏览…", command=self._choose_baseline).pack(side="left")
        self.scan_btn = ttk.Button(
            opt_row, text="开始扫描", style="Primary.TButton", command=self._start_scan
        )
        self.scan_btn.pack(side="right")
        self.stop_btn = ttk.Button(opt_row, text="停止", command=self._stop_scan, state="disabled")
        self.stop_btn.pack(side="right", padx=(0, 6))

        # 筛选与摘要行
        filter_row = ttk.Frame(outer)
        filter_row.pack(fill="x", pady=(8, 4))
        ttk.Label(filter_row, text="类型筛选：").pack(side="left")
        self.type_var = tk.StringVar(value=TYPE_VIEW_ALL)
        self.type_box = ttk.Combobox(
            filter_row, textvariable=self.type_var,
            values=(TYPE_VIEW_ALL,) + tuple(TYPE_LABELS.values()),
            width=12, state="readonly",
        )
        self.type_box.pack(side="left")
        self.type_box.bind("<<ComboboxSelected>>", lambda _event: self._refresh_view())
        self.summary_var = tk.StringVar(value="尚未扫描")
        ttk.Label(filter_row, textvariable=self.summary_var, style="Hint.TLabel").pack(side="right")

        # 结果表格
        table_frame = ttk.Frame(outer)
        table_frame.pack(fill="both", expand=True, pady=(4, 6))
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)
        columns = ("confidence", "type", "file", "line", "value", "reason")
        headings = {
            "confidence": ("置信度", 72, "center", False),
            "type": ("类型", 90, "center", False),
            "file": ("文件", 300, "w", True),
            "line": ("行", 60, "e", False),
            "value": ("内容（已脱敏）", 190, "w", False),
            "reason": ("说明", 330, "w", True),
        }
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")
        for col, (text, width, anchor, stretch) in headings.items():
            self.tree.heading(col, text=text, anchor="w" if anchor != "center" else "center")
            self.tree.column(col, width=width, anchor=anchor, stretch=stretch)
        for tag, colors in ROW_COLORS.items():
            self.tree.tag_configure(tag, **colors)
        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Double-1>", lambda _event: self._copy_location())

        # 详情区
        self.detail = tk.Text(
            outer, height=4, wrap="word", relief="solid", borderwidth=1,
            background="#fafafa", state="disabled", font=tkfont.nametofont("TkTextFont"),
        )
        self.detail.pack(fill="x", pady=(0, 8))

        # 操作行
        actions = ttk.Frame(outer)
        actions.pack(fill="x")
        self.copy_btn = ttk.Button(
            actions, text="复制 文件:行", command=self._copy_location, state="disabled"
        )
        self.copy_btn.pack(side="left")
        self.export_btn = ttk.Button(
            actions, text="导出 JSON…", command=self._export_json, state="disabled"
        )
        self.export_btn.pack(side="left", padx=(6, 0))
        self.baseline_btn = ttk.Button(
            actions, text="写入基线…", command=self._write_baseline, state="disabled"
        )
        self.baseline_btn.pack(side="left", padx=(6, 0))

        # 状态行
        status_row = ttk.Frame(outer)
        status_row.pack(fill="x", pady=(10, 0))
        self.status_var = tk.StringVar(value="就绪。选择路径后点击“开始扫描”（F5）。")
        ttk.Label(status_row, textvariable=self.status_var, style="Hint.TLabel").pack(side="left")
        self.progress = ttk.Progressbar(status_row, mode="indeterminate", length=150)
        self.progress.pack(side="right")

    # ---- 选择器 -------------------------------------------------------------

    def _initial_dir(self) -> str:
        raw = self.path_var.get().strip()
        if raw:
            path = os.path.abspath(raw)
            if os.path.isdir(path):
                return path
            if os.path.isfile(path):
                return os.path.dirname(path)
        return os.getcwd()

    def _choose_dir(self) -> None:
        chosen = filedialog.askdirectory(title="选择要扫描的目录", initialdir=self._initial_dir())
        if chosen:
            self.path_var.set(chosen)

    def _choose_file(self) -> None:
        chosen = filedialog.askopenfilename(title="选择要扫描的文件", initialdir=self._initial_dir())
        if chosen:
            self.path_var.set(chosen)

    def _choose_baseline(self) -> None:
        chosen = filedialog.askopenfilename(
            title="选择基线文件", initialdir=self._initial_dir(),
            filetypes=[("JSON", "*.json"), ("所有文件", "*.*")],
        )
        if chosen:
            self.baseline_var.set(chosen)

    # ---- 扫描流程 -----------------------------------------------------------

    def _start_scan(self) -> None:
        if self._busy:
            return
        raw_path = self.path_var.get().strip() or "."
        staged = bool(self.staged_var.get())
        if staged:
            if not os.path.isdir(raw_path):
                messagebox.showwarning("路径无效", "“仅扫描 git 暂存区”需要选择一个目录（仓库或其子目录）。")
                return
        elif not os.path.exists(raw_path):
            messagebox.showwarning("路径不存在", f"找不到路径：\n{raw_path}")
            return

        baseline_set = None
        salt = ""
        baseline_path = self.baseline_var.get().strip()
        if baseline_path:
            try:
                baseline_set, salt = baseline_mod.load_baseline(baseline_path)
            except ValueError as exc:
                messagebox.showerror("基线文件错误", str(exc))
                return

        if staged:
            base_dir = os.path.abspath(raw_path)
            scan_paths = [raw_path]
        else:
            scan_paths = [raw_path]
            abs_path = os.path.abspath(raw_path)
            base_dir = abs_path if os.path.isdir(abs_path) else os.path.dirname(abs_path)

        self._result = None
        self._visible = []
        self._baseline_context = (baseline_set, salt) if baseline_path else None
        self.tree.delete(*self.tree.get_children())
        self.summary_var.set("正在扫描…")
        self._set_detail("扫描进行中…")
        self.status_var.set("正在扫描…")
        self._set_busy(True)

        canceller = threading.Event()
        self._cancel_event = canceller

        def worker() -> None:
            try:
                result = scan(
                    scan_paths,
                    staged=staged,
                    max_bytes=DEFAULT_MAX_BYTES,
                    baseline_fingerprints=baseline_set,
                    baseline_salt=salt,
                    base_dir=base_dir,
                    cancel_event=canceller,
                )
                self._queue.put(("done", result))
            except ScanCancelled:
                self._queue.put(("cancelled", None))
            except Exception as exc:  # noqa: BLE001 - 线程内异常统一交给主线程弹窗
                self._queue.put(("error", exc))

        self._worker = threading.Thread(target=worker, daemon=True)
        self._worker.start()

    def _stop_scan(self) -> None:
        if self._cancel_event is not None:
            self._cancel_event.set()
            self.status_var.set("正在停止…")

    def _poll_queue(self) -> None:
        if self._closing:
            return
        try:
            while True:
                kind, payload = self._queue.get_nowait()
                self._handle_event(kind, payload)
        except queue.Empty:
            pass
        if not self._closing:
            self.root.after(100, self._poll_queue)

    def _handle_event(self, kind: str, payload) -> None:
        if kind == "done":
            self._result = payload
            self._set_busy(False)
            self._refresh_view()
            extra = f"，{payload.baselined} 处已被基线忽略" if payload.baselined else ""
            self.status_var.set(f"扫描完成：扫描 {payload.files_scanned} 个文件，{len(payload.findings)} 处命中{extra}")
        elif kind == "cancelled":
            self._set_busy(False)
            self.summary_var.set("已取消扫描")
            self._set_detail("已取消本次扫描。")
            self.status_var.set("已取消扫描")
        elif kind == "error":
            self._set_busy(False)
            self.summary_var.set("扫描失败")
            self._set_detail("扫描失败。")
            self.status_var.set("扫描失败")
            messagebox.showerror("扫描失败", str(payload))

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        self.scan_btn.config(state="disabled" if busy else "normal")
        self.stop_btn.config(state="normal" if busy else "disabled")
        has_result = (self._result is not None) and not busy
        self.export_btn.config(state="normal" if has_result else "disabled")
        self.baseline_btn.config(state="normal" if has_result else "disabled")
        if not has_result:
            self.copy_btn.config(state="disabled")
        if busy:
            self.progress.start(12)
        else:
            self.progress.stop()

    # ---- 结果展示 -----------------------------------------------------------

    def _set_detail(self, text: str) -> None:
        self.detail.config(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.config(state="disabled")

    def _refresh_view(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self._visible = []
        self.copy_btn.config(state="disabled")
        if self._result is None:
            self.summary_var.set("正在扫描…" if self._busy else "尚未扫描")
            return

        threshold = CONF_VIEW_TO_KEY.get(self.conf_var.get(), "medium")
        type_name = self.type_var.get()
        wanted_type = None
        if type_name != TYPE_VIEW_ALL:
            wanted_type = next(
                (key for key, label in TYPE_LABELS.items() if label == type_name), None
            )
        visible = []
        for f in self._result.findings:
            if CONFIDENCE_ORDER[f.confidence] < CONFIDENCE_ORDER[threshold]:
                continue
            if wanted_type is not None and f.type != wanted_type:
                continue
            visible.append(f)
        self._visible = visible

        for index, f in enumerate(visible):
            self.tree.insert(
                "", "end", iid=str(index),
                values=(
                    CONFIDENCE_LABELS.get(f.confidence, f.confidence),
                    TYPE_LABELS.get(f.type, f.type),
                    f.file,
                    f.line,
                    mask_value(f.type, f.value),
                    f.reason,
                ),
                tags=(f.confidence,),
            )

        counts = Counter(f.confidence for f in visible)
        total = len(self._result.findings)
        parts = [
            f"显示 {len(visible)} / 共 {total} 处",
            f"高 {counts.get('high', 0)} · 中 {counts.get('medium', 0)} · 低 {counts.get('low', 0)}",
        ]
        if self._result.baselined:
            parts.append(f"基线忽略 {self._result.baselined} 处")
        self.summary_var.set("  ·  ".join(parts))
        self._set_detail("选中一条命中可查看详情；双击可复制“文件:行”。")

    def _on_select(self, _event=None) -> None:
        selection = self.tree.selection()
        if not selection:
            return
        try:
            index = int(selection[0])
        except ValueError:
            return
        if index >= len(self._visible):
            return
        f = self._visible[index]
        lines = [
            f"文件：{f.file}    位置：第 {f.line} 行，第 {f.column} 列    类型：{TYPE_LABELS.get(f.type, f.type)}（置信度：{CONFIDENCE_LABELS.get(f.confidence, f.confidence)}）",
            f"内容：{mask_value(f.type, f.value)}",
            f"说明：{f.reason}",
            f"指纹：{f.fingerprint}",
        ]
        self._set_detail("\n".join(lines))
        self.copy_btn.config(state="normal")

    def _copy_location(self) -> None:
        selection = self.tree.selection()
        if not selection:
            return
        try:
            index = int(selection[0])
        except ValueError:
            return
        if index >= len(self._visible):
            return
        f = self._visible[index]
        self.root.clipboard_clear()
        self.root.clipboard_append(f"{f.file}:{f.line}")
        self.root.update_idletasks()
        self.status_var.set(f"已复制位置：{f.file}:{f.line}")

    # ---- 导出与基线 ---------------------------------------------------------

    def _export_json(self) -> None:
        if self._result is None or self._busy:
            return
        path = filedialog.asksaveasfilename(
            title="导出扫描结果（JSON）",
            initialdir=self._initial_dir(),
            initialfile="piiscan-report.json",
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            export_result = replace(self._result, findings=list(self._visible))
            payload = build_json(export_result, include_raw=False)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        except OSError as exc:
            messagebox.showerror("导出失败", str(exc))
            return
        self.status_var.set(f"已导出 JSON：{path}（{len(self._visible)} 条）")

    def _write_baseline(self) -> None:
        if self._result is None or self._busy:
            return
        current = self.baseline_var.get().strip()
        initial = os.path.basename(current) if current else baseline_mod.DEFAULT_BASELINE_FILE
        initial_dir = os.path.dirname(current) if current else self._initial_dir()
        path = filedialog.asksaveasfilename(
            title="把当前全部命中写入基线",
            initialdir=initial_dir,
            initialfile=initial,
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("所有文件", "*.*")],
        )
        if not path:
            return
        existing, old_salt = (
            self._baseline_context if self._baseline_context is not None else (None, None)
        )
        try:
            count = write_result_baseline(
                self._result,
                path,
                existing_fingerprints=existing,
                salt=old_salt,
                clear_findings=False,
            )
        except OSError as exc:
            messagebox.showerror("写入失败", str(exc))
            return
        self.baseline_var.set(path)
        try:
            self._baseline_context = baseline_mod.load_baseline(path)
        except ValueError:
            self._baseline_context = None
        self.status_var.set(f"已写入基线：{path}（{count} 条指纹，不含明文）")
        messagebox.showinfo(
            "基线已写入",
            f"已把 {count} 条命中的指纹写入：\n{path}\n\n"
            "基线中只保存带盐哈希，不含明文隐私数据。\n"
            "下次扫描（指定该基线文件）会自动忽略这些条目，只报告新增命中。",
        )

    def _on_close(self) -> None:
        self._closing = True
        if self._cancel_event is not None:
            self._cancel_event.set()
        self.root.destroy()


def _enable_dpi_awareness() -> None:
    if os.name == "nt":
        try:
            import ctypes

            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:  # noqa: BLE001
            pass


def main() -> int:
    _enable_dpi_awareness()
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"无法启动图形界面（缺少显示环境或 tkinter）：{exc}")
        return 2
    app = PiiscanApp(root)
    root._piiscan_app = app  # 保持引用，避免被垃圾回收
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
