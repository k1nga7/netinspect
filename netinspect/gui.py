"""图形界面：巡检、资产管理、忽略项管理、历史记录与报告查看。"""
from __future__ import annotations

import os
import queue
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

from . import APP_NAME, APP_TITLE, TAGLINE, __version__
from .paths import app_root
from .vendors import is_network_os

_ROOT = app_root()
_INVENTORY = _ROOT / "config" / "inventory.yaml"
_THRESHOLDS = _ROOT / "config" / "thresholds.yaml"
_REPORTS = _ROOT / "reports"


def _enable_dpi() -> None:
    if os.name == "nt":
        try:
            import ctypes

            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:  # noqa: BLE001
            pass


def _open_path(target: Path) -> None:
    if os.name == "nt":
        try:
            os.startfile(str(target))  # type: ignore[attr-defined]
            return
        except Exception:  # noqa: BLE001
            pass
    webbrowser.open(target.resolve().as_uri())


def _apply_initial_geometry(root, width: int = 1180, height: int = 800,
                            min_width: int = 980, min_height: int = 660) -> None:  # noqa: ANN001
    """按屏幕大小自适应初始窗口尺寸并居中（默认更宽，便于容纳首页按钮与报告/资产信息）。"""
    try:
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        w = min(width, max(min_width, sw - 80), sw - 20)
        h = min(height, max(min_height, sh - 100), sh - 60)
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2 - 10)
        root.geometry(f"{w}x{h}+{x}+{y}")
        root.minsize(min(min_width, w), min(min_height, h))
    except Exception:  # noqa: BLE001
        root.geometry(f"{width}x{height}")
        root.minsize(min_width, min_height)


class InspectApp:
    def __init__(self, root) -> None:  # noqa: ANN001
        import tkinter as tk
        from tkinter import ttk

        self.tk = tk
        self.ttk = ttk
        self.root = root
        self.inventory_path = _INVENTORY
        self.q: "queue.Queue[tuple]" = queue.Queue()
        self.running = False
        self.started_at = 0.0
        self.task_label = "正在巡检中"
        self.last_report = _REPORTS / "latest.html"
        self.last_hardware_csv: Path | None = None
        self.asset_window: Any = None

        self.region_vars: dict[str, Any] = {}
        self.region_checks: dict[str, Any] = {}
        self.region_order: list[str] = []

        root.title(APP_TITLE)
        _apply_initial_geometry(root, 1180, 800, 980, 660)
        root.configure(bg="#f4f6fa")

        header = tk.Frame(root, bg="#1e3a8a", height=84)
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Label(header, text=APP_TITLE, bg="#1e3a8a", fg="#ffffff",
                 font=("Microsoft YaHei UI", 18, "bold")).pack(anchor="w", padx=22, pady=(10, 0))
        tk.Label(header, text=TAGLINE,
                 bg="#1e3a8a", fg="#c7d2fe", font=("Microsoft YaHei UI", 9)).pack(anchor="w", padx=23)

        self.notebook = ttk.Notebook(root)
        self.notebook.pack(fill="both", expand=True, padx=12, pady=(10, 8))

        self.tab_inspect = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(self.tab_inspect, text="  巡检  ")
        self._build_inspect_tab()

        from .gui_tabs import AssetTab, SuppressionTab

        self.tab_assets = AssetTab(self.notebook, self)
        self.notebook.add(self.tab_assets, text="  资产管理  ")
        # 监控汇总页控件较多，首次切换到该页时再构建，减少启动耗时
        self.tab_monitoring = None
        self._monitoring_placeholder = ttk.Frame(self.notebook)
        self.notebook.add(self._monitoring_placeholder, text="  监控汇总  ")
        self.tab_ignore = SuppressionTab(self.notebook, self)
        self.notebook.add(self.tab_ignore, text="  忽略项  ")

        from .gui_about import AboutTab

        self.tab_about = AboutTab(self.notebook, self)
        self.notebook.add(self.tab_about, text="  关于  ")

        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)
        self._refresh_buttons()
        self._append(f"欢迎使用 {APP_TITLE}。勾选巡检区域后点击“开始巡检”，将并发采集所选区域的启用资产（含监控汇总）；未选择区域时默认巡检全部启用主机。\n")
        self.root.after(120, self._poll_queue)
        # 后台检查 GitHub Releases 是否有新版本（仅只读查询并提示；可用 NETINSPECT_NO_UPDATE_CHECK=1 关闭）
        if os.environ.get("NETINSPECT_NO_UPDATE_CHECK", "").strip().lower() not in ("1", "true", "yes", "on"):
            self.root.after(1000, self._auto_check_update)

    # ------------------------------------------------------------------
    def _build_inspect_tab(self) -> None:
        tk = self.tk
        ttk = self.ttk
        main = self.tab_inspect

        opt = tk.Frame(main, bg="#ffffff", highlightbackground="#e5e7eb", highlightthickness=1)
        opt.pack(fill="x")
        inner = tk.Frame(opt, bg="#ffffff")
        inner.pack(fill="x", padx=14, pady=(10, 4))
        tk.Label(inner, text="巡检区域：", bg="#ffffff", font=("Microsoft YaHei UI", 10, "bold")).pack(side="left")
        self.region_row = tk.Frame(inner, bg="#ffffff")
        self.region_row.pack(side="left", padx=(4, 0))

        scope_row = tk.Frame(opt, bg="#ffffff")
        scope_row.pack(fill="x", padx=14, pady=(0, 4))
        self.range_label = tk.Label(scope_row, text="", bg="#ffffff", fg="#1d4ed8",
                                    font=("Microsoft YaHei UI", 9, "bold"), anchor="w")
        self.range_label.pack(side="left")
        self._rebuild_region_checks()
        self._refresh_scope()

        opt2 = tk.Frame(opt, bg="#ffffff")
        opt2.pack(fill="x", padx=14, pady=(0, 10))
        self.zabbix_var = tk.BooleanVar(value=True)
        self.auto_open_var = tk.BooleanVar(value=True)
        tk.Checkbutton(opt2, text="包含监控汇总", variable=self.zabbix_var, bg="#ffffff",
                       activebackground="#ffffff", font=("Microsoft YaHei UI", 9)).pack(side="left")
        tk.Checkbutton(opt2, text="完成后自动用浏览器打开报告", variable=self.auto_open_var, bg="#ffffff",
                       activebackground="#ffffff", font=("Microsoft YaHei UI", 9)).pack(side="left", padx=(18, 0))

        btns = tk.Frame(main, bg="#f4f6fa")
        btns.pack(fill="x", pady=(10, 8))
        self.btn_run = tk.Button(btns, text="▶  开始巡检", command=self.start_inspect,
                                 bg="#1d4ed8", fg="#ffffff", activebackground="#1e40af", activeforeground="#ffffff",
                                 font=("Microsoft YaHei UI", 11, "bold"), relief="flat", padx=20, pady=8,
                                 cursor="hand2")
        self.btn_run.pack(side="left")
        for text, cmd in (
            ("连通性检查", self.check_connectivity),
            ("配置差异", self.show_config_diff),
            ("打开最新报告", self.open_latest),
            ("资产信息", self.show_asset_info),
            ("打开报告目录", lambda: _open_path(_REPORTS)),
            ("历史记录", self.show_history),
            ("清理旧记录", self.cleanup_old_records),
        ):
            tk.Button(btns, text=text, command=cmd, bg="#ffffff", fg="#1f2937", activebackground="#e5e7eb",
                      font=("Microsoft YaHei UI", 9), relief="flat", padx=10, pady=8,
                      highlightbackground="#d1d5db", highlightthickness=1, cursor="hand2").pack(
                side="left", padx=(6, 0))

        self.status_var = tk.StringVar(value="就绪，点击“开始巡检”。")
        self.status_label = tk.Label(main, textvariable=self.status_var, bg="#f4f6fa", fg="#1f2937",
                                     font=("Microsoft YaHei UI", 10, "bold"), anchor="w")
        self.status_label.pack(fill="x", pady=(2, 4))
        self.progress = ttk.Progressbar(main, mode="indeterminate")
        self.progress.pack(fill="x", pady=(0, 8))

        log_frame = tk.Frame(main, bg="#0f172a")
        log_frame.pack(fill="both", expand=True)
        self.log = tk.Text(log_frame, bg="#0f172a", fg="#e2e8f0", insertbackground="#e2e8f0",
                           font=("Consolas", 10), relief="flat", wrap="word", padx=10, pady=8,
                           state="disabled", height=16)
        scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self.log.yview)
        self.log.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.log.pack(side="left", fill="both", expand=True)

        tk.Label(main, text="凭据可使用环境变量 / 本地加密密码 / 会话文件（Xshell、MobaXterm、SecureCRT）；报告中不含任何登录密码，配置差异敏感行已脱敏。",
                 bg="#f4f6fa", fg="#6b7280", font=("Microsoft YaHei UI", 8), anchor="w").pack(fill="x", pady=(6, 0))

    def _count_enabled(self, region: str) -> int:
        return self._counts_by_region().get(str(region).upper(), 0)

    def _counts_by_region(self) -> dict[str, int]:
        try:
            from .config import load_inventory

            inv = load_inventory(self.inventory_path)
        except Exception:  # noqa: BLE001
            return {}
        counts: dict[str, int] = {}
        for d in inv.devices:
            if d.enabled:
                r = d.region.upper()
                counts[r] = counts.get(r, 0) + 1
        return counts

    def _total_enabled(self) -> int:
        return sum(self._counts_by_region().values())

    def _load_known_regions(self) -> list[str]:
        try:
            from .config import load_inventory

            return list(load_inventory(self.inventory_path).regions)
        except Exception:  # noqa: BLE001
            return []

    def _selected_regions(self) -> list[str]:
        return [r for r in self.region_order if self.region_vars.get(r) is not None and self.region_vars[r].get()]

    def _rebuild_region_checks(self) -> None:
        """按资产清单动态重建区域复选框（支持自建区域）；保留已有勾选状态。"""
        tk = self.tk
        known = self._load_known_regions()
        for old in list(self.region_vars):
            if old not in known:
                self.region_vars.pop(old, None)
        for child in list(self.region_row.winfo_children()):
            try:
                child.destroy()
            except Exception:  # noqa: BLE001
                pass
        self.region_checks = {}
        self.region_order = known
        for idx, region in enumerate(known):
            if region not in self.region_vars:
                self.region_vars[region] = tk.BooleanVar(value=(idx == 0))
            cb = tk.Checkbutton(self.region_row, text="", variable=self.region_vars[region],
                                command=self._refresh_scope, bg="#ffffff", activebackground="#ffffff",
                                selectcolor="#ffffff", font=("Microsoft YaHei UI", 10, "bold"))
            cb.pack(side="left", padx=(10, 0))
            self.region_checks[region] = cb
        if not known:
            tk.Label(self.region_row, text="未划分区域（默认巡检全部启用主机）", bg="#ffffff", fg="#6b7280",
                     font=("Microsoft YaHei UI", 9)).pack(side="left", padx=(4, 0))

    def _refresh_scope(self) -> None:
        counts = self._counts_by_region()
        for region in self.region_order:
            cb = self.region_checks.get(region)
            if cb is not None:
                cb.configure(text=f"{region}（启用 {counts.get(region, 0)} 台）")
        total_enabled = sum(counts.values())
        selected = self._selected_regions()
        if not self.region_order:
            # 没有任何区域定义时：不要求勾选，展示“共计 N 台主机”
            self.range_label.configure(text=f"共计 {total_enabled} 台主机（将巡检全部启用主机）")
            return
        if not selected:
            self.range_label.configure(
                text=f"未选择区域 · 共计 {total_enabled} 台启用主机（请勾选上方巡检区域）")
            return
        parts = [f"{r} {counts.get(r, 0)} 台" for r in selected]
        total = sum(counts.get(r, 0) for r in selected)
        self.range_label.configure(text="本次巡检：" + " + ".join(parts) + f"（共计 {total} 台主机）")

    def _on_tab_changed(self, _event=None) -> None:  # noqa: ANN001
        try:
            current = self.notebook.index(self.notebook.select())
        except Exception:  # noqa: BLE001
            return
        if current == 0:
            self._rebuild_region_checks()
            self._refresh_scope()
        elif current == 1:
            self.tab_assets.refresh()
            self._rebuild_region_checks()
            self._refresh_scope()
        elif current == 2:
            self._ensure_monitoring_tab()
            self.tab_monitoring.refresh()
        elif current == 3:
            self.tab_ignore.refresh()
        elif current == 4:
            self.tab_about.ensure_auto_check()

    def _auto_check_update(self) -> None:
        try:
            self.tab_about.start_update_check(manual=False)
        except Exception:  # noqa: BLE001
            pass

    def on_update_found(self, info: dict[str, Any], manual: bool = False) -> None:
        """后台检查到新版本时的提示（仅提示并询问是否打开 GitHub 发布页，不自动下载/安装）。"""
        latest = str(info.get("latest") or info.get("tag") or "").lstrip("vV")
        current = str(info.get("current") or __version__)
        url = str(info.get("url") or "")
        self._append(f"发现新版本 v{latest}（当前 v{current}）：可在“关于”页查看并前往 GitHub 下载。")
        if manual or not url:
            return
        from tkinter import messagebox

        try:
            if messagebox.askyesno(
                "发现新版本",
                f"检测到 {APP_NAME} 新版本 v{latest}（当前 v{current}）。\n\n"
                f"{info.get('name') or ''}\n\n是否打开 GitHub 发布页查看更新？",
            ):
                webbrowser.open(url)
        except Exception:  # noqa: BLE001
            pass

    def _ensure_monitoring_tab(self) -> None:
        if self.tab_monitoring is not None:
            return
        from .gui_monitoring import MonitoringTab

        self.tab_monitoring = MonitoringTab(self._monitoring_placeholder, self)
        self.tab_monitoring.pack(fill="both", expand=True)

    def on_inventory_changed(self) -> None:
        self._rebuild_region_checks()
        self._refresh_scope()
        self._append("资产 / 忽略项 / 区域已更新，下次巡检立即生效。")
        if self.tab_monitoring is not None:
            try:
                self.tab_monitoring.refresh()
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------------
    def _refresh_buttons(self) -> None:
        has_report = self.last_report.is_file()
        self.btn_run.configure(state="disabled" if self.running else "normal")

    def _append(self, text: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", text)
        if not text.endswith("\n"):
            self.log.insert("end", "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def log_line(self, text: str) -> None:
        self._append(time.strftime("%H:%M:%S") + "  " + text)

    def start_inspect(self) -> None:
        if self.running:
            return
        from tkinter import messagebox

        regions = self._selected_regions()
        has_regions = bool(self.region_order)
        if has_regions and not regions:
            messagebox.showinfo("提示", "请先勾选至少一个巡检区域（可在“管理区域…”中自建区域）。")
            return
        counts = self._counts_by_region()
        enabled_total = sum(counts.get(r, 0) for r in regions) if regions else sum(counts.values())
        if enabled_total == 0:
            messagebox.showwarning("提示", "没有已启用的资产，请到“资产管理”中启用或新增资产。")
            return
        self.running = True
        self.started_at = time.time()
        self.task_label = "正在巡检中"
        self._refresh_buttons()
        self.status_var.set("正在巡检中，请稍候……")
        self.status_label.configure(fg="#1d4ed8")
        self.progress.start(12)
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")
        label = "、".join(regions) if regions else "全部启用主机"
        self._append(time.strftime("%Y-%m-%d %H:%M:%S") + f"  开始执行巡检：{label}（共计 {enabled_total} 台主机）……")
        threading.Thread(target=self._worker, args=(bool(self.zabbix_var.get()), regions or None), daemon=True).start()

    def _worker(self, use_zabbix: bool, regions: list[str] | None) -> None:
        try:
            from .config import load_dotenv, load_inventory
            from .runner import run_inspection

            load_dotenv([_ROOT / ".env"])
            inv = load_inventory(self.inventory_path)
            thresholds = _THRESHOLDS if _THRESHOLDS.is_file() else None
            result, paths = run_inspection(
                inv, regions=regions, use_zabbix=use_zabbix, use_history=True,
                thresholds_path=thresholds, echo=lambda line: self.q.put(("log", line)),
            )
            self.q.put(("done", result, paths))
        except Exception as exc:  # noqa: BLE001
            self.q.put(("error", f"{type(exc).__name__}: {exc}"))

    def _poll_queue(self) -> None:
        try:
            while True:
                item = self.q.get_nowait()
                kind = item[0]
                if kind == "log":
                    self._append(item[1])
                elif kind == "done":
                    self._on_done(item[1], item[2])
                elif kind == "error":
                    self._on_error(item[1])
                elif kind == "check_done":
                    self._on_check_done(int(item[1]))
                elif kind == "check_error":
                    self._on_check_error(str(item[1]))
        except queue.Empty:
            pass
        if self.running:
            elapsed = max(0.0, time.time() - self.started_at)
            self.status_var.set(f"{self.task_label}…… 已用时 {elapsed:.0f} 秒")
        self.root.after(120, self._poll_queue)

    def _on_done(self, result, paths: dict) -> None:  # noqa: ANN001
        self.running = False
        self.progress.stop()
        self.last_report = Path(paths.get("latest_html") or paths.get("html") or self.last_report)
        if paths.get("hardware_csv"):
            self.last_hardware_csv = Path(paths["hardware_csv"])
        sc = result.summary.get("severity_counts", {})
        health = result.summary.get("health", "ok")
        color = {"ok": "#059669", "warning": "#d97706", "critical": "#dc2626"}.get(health, "#1f2937")
        self.status_var.set(
            f"巡检完成：{result.summary.get('health_label', health)}"
            f"（严重 {sc.get('critical', 0)} / 警告 {sc.get('warning', 0)} / 提示 {sc.get('info', 0)}），"
            f"耗时 {result.duration_sec:.1f} 秒"
        )
        self.status_label.configure(fg=color)
        self._append("")
        self._append(f"报告已生成：{paths.get('html', '')}")
        self._refresh_buttons()
        if self.auto_open_var.get() and self.last_report.is_file():
            try:
                _open_path(self.last_report)
            except Exception:  # noqa: BLE001
                pass

    def _on_error(self, message: str) -> None:
        from tkinter import messagebox

        self.running = False
        self.progress.stop()
        self.status_var.set("巡检执行失败")
        self.status_label.configure(fg="#dc2626")
        self._append("发生错误：" + message)
        self._refresh_buttons()
        messagebox.showerror("巡检执行失败", message)

    def _on_check_done(self, bad: int) -> None:
        self.running = False
        self.progress.stop()
        self._refresh_buttons()
        if bad:
            self.status_var.set(f"连通性检查完成：{bad} 台资产不可达或缺少凭据，详见日志。")
            self.status_label.configure(fg="#d97706")
        else:
            self.status_var.set("连通性检查完成：全部资产可达且凭据可用。")
            self.status_label.configure(fg="#059669")

    def _on_check_error(self, message: str) -> None:
        from tkinter import messagebox

        self.running = False
        self.progress.stop()
        self._refresh_buttons()
        self.status_var.set("连通性检查失败")
        self.status_label.configure(fg="#dc2626")
        self._append("连通性检查失败：" + message)
        messagebox.showerror("连通性检查", message)

    def open_latest(self) -> None:
        if not self.last_report.is_file():
            from tkinter import messagebox

            messagebox.showinfo("提示", "还没有生成巡检报告，请先点击“开始巡检”。")
            return
        _open_path(self.last_report)

    def show_asset_info(self) -> None:
        """打开最近一次巡检的资产信息窗口（资产档案/CPU/内存/RAID/网卡/GPU/带外地址等）。"""
        from tkinter import messagebox

        from .gui_assets import AssetInfoWindow, load_latest_summary

        existing = getattr(self, "asset_window", None)
        if existing is not None:
            try:
                if existing.winfo_exists():
                    existing.reload()
                    existing.deiconify()
                    existing.lift()
                    existing.focus_force()
                    return
            except Exception:  # noqa: BLE001
                pass
        data = load_latest_summary(_REPORTS)
        if data is None:
            messagebox.showinfo("提示", "还没有资产信息，请先点击“开始巡检”生成报告。")
            return
        self.asset_window = AssetInfoWindow(
            self.root, _REPORTS, data, last_report=self.last_report,
            last_hardware_csv=self.last_hardware_csv,
        )

    # ------------------------------------------------------------------
    def check_connectivity(self) -> None:
        if self.running:
            return
        from tkinter import messagebox

        regions = self._selected_regions()
        if self.region_order and not regions:
            messagebox.showinfo("提示", "请先勾选至少一个巡检区域。")
            return
        self.running = True
        self.started_at = time.time()
        self.task_label = "正在检查连通性"
        self._refresh_buttons()
        self.status_var.set("正在检查连通性与凭据……")
        self.progress.start(12)
        threading.Thread(target=self._check_worker, args=(regions or None,), daemon=True).start()

    def _check_worker(self, regions: list[str] | None) -> None:
        try:
            from concurrent.futures import ThreadPoolExecutor

            from .config import load_inventory
            from .secrets import check_device_credentials

            inv = load_inventory(self.inventory_path)
            wanted = {r.upper() for r in regions} if regions else set()
            devices = [d for d in inv.devices if d.enabled and (not wanted or d.region.upper() in wanted)]
            label = "、".join(regions) if regions else "全部启用主机"
            self.q.put(("log", f"开始连通性检查：{label}，共计 {len(devices)} 台主机"))

            def probe(d) -> tuple[bool, str, str]:  # noqa: ANN001
                ok = False
                err = ""
                try:
                    with socket.create_connection((d.host, d.port), timeout=3):
                        ok = True
                except OSError as exc:
                    err = str(exc)
                try:
                    cred = check_device_credentials(d)
                except Exception as exc:  # noqa: BLE001
                    cred = f"缺失(检查异常：{exc})"
                return ok, err, cred

            bad = 0
            # 并发探测（TCP 超时 3 秒；避免多台不可达主机串行等待过久）
            with ThreadPoolExecutor(max_workers=min(8, max(1, len(devices)))) as pool:
                for d, (ok, err, cred) in zip(devices, pool.map(probe, devices)):
                    if not ok or cred.startswith("缺失"):
                        bad += 1
                    state = "TCP 可达" if ok else f"不可达（{err[:60]}）"
                    self.q.put(("log", f"  - {d.name} {d.host}:{d.port} {state}，凭据：{cred}"))
            self.q.put(("log", "连通性检查完成。" + (f" 存在 {bad} 台异常。" if bad else " 全部正常。")))
            self.q.put(("check_done", bad))
        except Exception as exc:  # noqa: BLE001
            self.q.put(("check_error", f"{type(exc).__name__}: {exc}"))

    def show_config_diff(self) -> None:
        if self.running:
            return
        try:
            from .config import load_inventory
            from .history import HistoryStore

            inv = load_inventory(self.inventory_path)
            selected = set(self._selected_regions())
            if self.region_order and not selected:
                from tkinter import messagebox

                messagebox.showinfo("提示", "请先在首页勾选至少一个巡检区域。")
                return
            store = HistoryStore(inv.data_dir() / "history.db")
            try:
                rows = []
                for d in inv.devices:
                    if not d.enabled or not is_network_os(d.os):
                        continue
                    if selected and d.region.upper() not in selected:
                        continue
                    snap = store.latest_snapshot(d.id)
                    if not snap:
                        rows.append(f"  - {d.name}: 暂无配置快照（下次巡检将建立基线）")
                    elif snap.get("diff_text"):
                        rows.append(f"  - {d.name}: 与上次相比有变化（{snap.get('run_id', '')}）\n"
                                    + "\n".join("      " + ln for ln in snap["diff_text"].splitlines()[:40]))
                    else:
                        rows.append(f"  - {d.name}: 与上次相比无变化（{snap.get('run_id', '')}）")
            finally:
                store.close()
        except Exception as exc:  # noqa: BLE001
            from tkinter import messagebox

            messagebox.showerror("配置差异", f"读取配置基线失败：{exc}")
            return
        self.log_line("网络设备配置基线：")
        for row in rows:
            self._append(row)
        if not rows:
            self._append("  （没有已启用的网络设备）")

    def cleanup_old_records(self) -> None:
        from tkinter import messagebox

        if self.running:
            messagebox.showinfo("提示", "巡检进行中，请稍后再清理。")
            return
        if not messagebox.askyesno("清理旧记录", "将删除旧巡检报告目录、旧历史记录与配置快照、缓存及 .bak 备份，\n"
                                                "仅保留最新一次巡检结果。确定继续吗？"):
            return
        try:
            from .cleanup import cleanup_old
            from .config import load_inventory

            inv = load_inventory(self.inventory_path)
            root = Path(self.inventory_path).resolve().parent.parent
            res = cleanup_old(root, data_subdir=str(inv.data_dir().resolve()),
                              reports_subdir=str(inv.report_dir().resolve()))
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("清理旧记录", f"清理失败：{exc}")
            return
        self.last_report = _REPORTS / "latest.html"
        latest_hw = _REPORTS / "latest_hardware.csv"
        self.last_hardware_csv = latest_hw if latest_hw.is_file() else None
        self._refresh_buttons()
        kept = res.get("kept_run") or "（无）"
        self.log_line(f"清理完成：保留最新巡检 {kept}；删除旧报告目录 {len(res.get('removed_report_dirs', []))} 个、"
                      f"旧历史 {res.get('removed_history_runs', 0)} 条、旧快照 {res.get('removed_history_snapshots', 0)} 条。")
        if hasattr(self, "tab_ignore"):
            try:
                self.tab_ignore.refresh()
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------------
    def show_history(self) -> None:
        from tkinter import messagebox

        tk = self.tk
        ttk = self.ttk
        if self.running:
            messagebox.showinfo("提示", "巡检进行中，请稍后再查看历史记录。")
            return
        try:
            from .config import load_inventory
            from .history import HistoryStore

            inv = load_inventory(self.inventory_path)
            store = HistoryStore(inv.data_dir() / "history.db")
            try:
                runs = store.list_runs(30)
            finally:
                store.close()
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("历史记录", f"读取历史记录失败：{exc}")
            return
        win = tk.Toplevel(self.root)
        win.title("巡检历史记录（最近 30 次）")
        win.geometry("780x430")
        win.configure(bg="#ffffff")
        cols = ("run_id", "started_at", "health", "targets", "critical", "warning", "info")
        tree = ttk.Treeview(win, columns=cols, show="headings")
        for cid, label, width in (
            ("run_id", "巡检编号", 150), ("started_at", "开始时间", 155), ("health", "状态", 70),
            ("targets", "目标", 55), ("critical", "严重", 55), ("warning", "警告", 55), ("info", "提示", 55),
        ):
            tree.heading(cid, text=label)
            tree.column(cid, width=width, anchor="center")
        for r in runs:
            s = r.get("summary", {})
            sev = s.get("severity_counts", {})
            tree.insert("", "end", values=(
                r["run_id"], r.get("started_at", ""),
                {"ok": "正常", "warning": "告警", "critical": "严重"}.get(r.get("health", ""), r.get("health", "")),
                s.get("total_targets", 0), sev.get("critical", 0), sev.get("warning", 0), sev.get("info", 0),
            ), tags=(r.get("report_dir", ""),))
        tk.Label(win, text="双击某条记录可打开对应报告", bg="#ffffff", fg="#6b7280",
                 font=("Microsoft YaHei UI", 9)).pack(side="bottom", pady=6)
        body = tk.Frame(win, bg="#ffffff")
        body.pack(fill="both", expand=True, padx=10, pady=(10, 0))
        scroll = ttk.Scrollbar(body, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)

        def _open_selected(_event=None) -> None:  # noqa: ANN001
            sel = tree.selection()
            if not sel:
                return
            for tag in tree.item(sel[0], "tags"):
                if tag:
                    p = Path(tag) / "report.html"
                    if p.is_file():
                        _open_path(p)
                        return
            messagebox.showinfo("提示", "该记录对应的报告文件不存在。")

        tree.bind("<Double-1>", _open_selected)


def main() -> int:
    _enable_dpi()
    try:
        from .paths import ensure_runtime_files

        ensure_runtime_files()
    except Exception:  # noqa: BLE001
        pass
    if sys.stdout is None or sys.stderr is None:
        try:
            devnull = open(os.devnull, "w", encoding="utf-8")
            if sys.stdout is None:
                sys.stdout = devnull
            if sys.stderr is None:
                sys.stderr = devnull
        except OSError:
            pass
    try:
        import tkinter as tk
        from tkinter import messagebox
    except Exception as exc:  # noqa: BLE001
        print(f"当前 Python 环境缺少 tkinter，无法启动图形界面：{exc}")
        return 3
    root = tk.Tk()
    try:
        from .paths import bundle_dir

        icon_path = bundle_dir() / "assets" / "icon.ico"
        if icon_path.is_file():
            root.iconbitmap(default=str(icon_path))
    except Exception:  # noqa: BLE001
        pass
    try:
        InspectApp(root)
    except Exception as exc:  # noqa: BLE001
        messagebox.showerror(APP_TITLE, f"启动失败：{exc}")
        root.destroy()
        return 3
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
