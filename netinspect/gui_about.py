# -*- coding: utf-8 -*-
"""“关于”标签页：关于（软件信息 / 作者 / GitHub / 在线更新检查）+ 帮助（使用说明）。"""
from __future__ import annotations

import queue
import threading
import webbrowser
import tkinter as tk
from tkinter import ttk
from typing import Any

from . import (
    APP_AUTHOR,
    APP_NAME,
    APP_TITLE,
    GITHUB_RELEASES_URL,
    GITHUB_REPO_URL,
    TAGLINE,
    __version__,
)
from .paths import bundle_dir
from .update_check import check_latest_release


def help_text() -> str:
    """“帮助（说明）”子页文本。"""
    return (
        f"{APP_TITLE} 使用说明\n"
        f"{TAGLINE}\n\n"
        "1. 巡检：在首页勾选巡检区域（可多选；默认勾选第一个区域，其余默认不勾选；未选择区域时显示“共计 N 台主机”并巡检全部启用主机），\n"
        "   点击“开始巡检”。资产启用/停用后，首页的区域台数会自动更新。\n"
        "   巡检结果生成中文 HTML / JSON / CSV（含 hardware.csv），保存在 reports 目录，并自动更新 latest.html。\n"
        "   首页“资产信息”按钮可查看最近一次巡检的资产档案/硬件清单，支持筛选、明细查看及打开硬件清单 CSV。\n\n"
        "2. 资产管理：可新增、编辑、批量删除（按住 Ctrl / Shift 多选）、恢复删除、管理区域、启用/停用、\n"
        "   一键读取会话文件（勾选 Xshell / MobaXterm / SecureCRT，自动读取本机会话并导入；Xshell 支持 7 及以上版本）、导入资产（CSV / YAML）。\n"
        "   新增/编辑时直接填写“密码 + 会话文件（可选）”：密码掩码输入，仅以加密形式保存在本机配置文件中，\n"
        "   不会明文显示或写入报告；导入 CSV 模板时可直接填写 password 列，导入时自动加密存储。\n"
        "   图形界面的修改写入 config/inventory.local.yaml，不修改带注释的基础清单；基础资产删除后可恢复。\n"
        "   资产编辑中可填写序列号/SN、资产标签、带外地址（BMC/iDRAC/iLO）等手工字段；勾选“采集资产/硬件信息”可采集\n"
        "   品牌/型号/CPU/内存条/RAID/盘槽/网卡/GPU/带外地址等只读资产档案，并在报告中新增“资产档案”与硬件明细表。\n"
        "   硬件命令因非 root、未安装厂商工具或虚拟机环境不可用时仅在“资产采集说明”中提示，不影响主巡检结果。\n\n"
        "2.1 监控汇总：独立“监控汇总”标签页可只读对接 Zabbix、Prometheus、Grafana、Nagios、Nightingale（夜莺）、WGCLOUD。\n"
        "   Zabbix：先在“资产管理”添加 Zabbix 服务器资产（主机、SSH 用户名、密码/会话文件），再到“监控汇总 → Zabbix”填写\n"
        "   API 地址、可选 API Token（本地加密保存）或启用 SSH 只读数据库回退并选择该服务器资产，设置网段白名单与排除关键字。\n"
        "   Prometheus / Grafana / Nagios / Nightingale / WGCLOUD：在对应子页填写服务地址、Token 或登录凭据后保存。\n"
        "   被监控对象由各监控平台自身维护，本工具仅只读拉取；Zabbix 主机可在资产编辑中填写“Zabbix 主机名”与 SSH 巡检对象关联。\n"
        "   首页“包含监控汇总”复选框控制本次巡检是否读取所有监控汇总，取消勾选即跳过。\n"
        "   Zabbix 扫描范围（内网网段）：只读取接口 IP 命中扫描范围的主机（未配置时默认 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、127.0.0.0/8）；\n"
        "   其它内网网段需一并加入，否则该网段主机会被当作非纳管主机跳过；IDC 等主机请用排除关键字过滤。\n"
        "   Zabbix SSH 只读数据库支持 MySQL 5.5+/5.7/8.x、MariaDB 10.x/11.x 与 PostgreSQL/TimescaleDB（默认自动识别客户端，也可手动指定数据库类型）。\n\n"
        "3. 巡检区域：可在“资产管理 → 管理区域…”中自建区域（字母、数字、汉字、-、_，最长 16 位）；\n"
        "   区域下仍有资产时不能删除该区域，需先把资产改到其他区域。\n\n"
        "4. 忽略项：对已确认正常的发现项设置忽略规则，命中后不计入异常统计与健康状态，\n"
        "   报告中会单独列出“已忽略项”及原因。rule_id 支持 * 或前缀通配（如 linux.disk.*）。\n\n"
        "5. 凭据优先级：环境变量 / .env > 本地加密存储（资产中填写的密码）> 会话文件（Xshell / MobaXterm / SecureCRT）> 交互输入。\n"
        "   工具只执行只读命令，不会连接 IDC 生产设备。\n\n"
        "6. 清理旧记录：仅保留最新一次巡检报告与历史快照，删除旧报告目录、旧历史记录、缓存与 .bak 备份。\n"
        "   配置差异展示最近一次网络设备配置变化（敏感行已脱敏）；历史记录可双击打开对应报告。\n\n"
        "7. 关于与更新：在“关于”页可查看软件信息、作者（k1nga7）与 GitHub 仓库链接；打开软件或点击“检查更新”时\n"
        "   会在后台只读查询 GitHub Releases 最新版本，发现新版本会提示并给出下载链接（不会自动下载或安装）。\n"
        f"   GitHub 仓库：{GITHUB_REPO_URL}\n"
        f"   发布页面：{GITHUB_RELEASES_URL}\n\n"
        "8. 许可证与安全：本项目采用 MIT License；安全问题请通过 GitHub 私密漏洞报告联系维护者，\n"
        "   请勿在公开 Issue/日志/截图中包含真实密码、Token、内网地址或设备敏感信息（详见 SECURITY.md）。\n\n"
        "命令行同样可用：netinspect run --region HQ --open / netinspect gui / netinspect check / netinspect cleanup\n"
    )


class AboutTab(ttk.Frame):
    """独立“关于”标签页，内含“关于”与“帮助（说明）”两个子页。"""

    def __init__(self, master: tk.Misc, app: Any) -> None:  # noqa: ANN401
        super().__init__(master, padding=(6, 2, 6, 2))
        self.app = app
        self._queue: "queue.Queue[tuple[dict[str, Any], bool]]" = queue.Queue()
        self._checking = False
        self._checked_once = False
        self._notified_update = False
        self._last_result: dict[str, Any] | None = None
        self._update_url = GITHUB_RELEASES_URL
        self._photos: list[Any] = []
        self._wrap_labels: list[tk.Label] = []

        self.sub = ttk.Notebook(self)
        self.sub.pack(fill="both", expand=True)
        self.tab_about = tk.Frame(self.sub, bg="#f4f6fa")
        self.tab_help = tk.Frame(self.sub, bg="#f4f6fa")
        self.sub.add(self.tab_about, text="  关于  ")
        self.sub.add(self.tab_help, text="  帮助（说明）  ")
        self._build_about_subtab()
        self._build_help_subtab()
        self.after(120, self._poll_queue)

    # ------------------------------------------------------------------
    def _load_photo(self, names: tuple[str, ...], max_size: int = 0) -> Any:
        for name in names:
            path = bundle_dir() / "assets" / name
            if not path.is_file():
                continue
            try:
                img = tk.PhotoImage(file=str(path))
                if max_size and img.width() > max_size:
                    factor = max(1, int(round(img.width() / max_size)))
                    img = img.subsample(factor)
                self._photos.append(img)
                return img
            except Exception:  # noqa: BLE001
                continue
        return None

    def _build_about_subtab(self) -> None:
        # 可滚动容器：窗口较小或高 DPI 时卡片底部（更新检查）仍可滚动查看
        canvas = tk.Canvas(self.tab_about, bg="#f4f6fa", highlightthickness=0, bd=0)
        vsb = ttk.Scrollbar(self.tab_about, orient="vertical", command=canvas.yview)
        outer = tk.Frame(canvas, bg="#f4f6fa", padx=14, pady=8)
        win = canvas.create_window((0, 0), window=outer, anchor="nw")
        outer.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.configure(yscrollcommand=vsb.set)
        canvas.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        def _on_canvas_configure(event: Any) -> None:  # noqa: ANN401
            canvas.itemconfigure(win, width=max(300, int(getattr(event, "width", 600))))

        canvas.bind("<Configure>", _on_canvas_configure)
        self._about_canvas = canvas
        try:
            self.winfo_toplevel().bind_all("<MouseWheel>", self._on_mousewheel, add="+")
        except Exception:  # noqa: BLE001
            pass

        card = tk.Frame(outer, bg="#ffffff", highlightbackground="#e5e7eb", highlightthickness=1)
        card.pack(fill="x", anchor="n")
        inner = tk.Frame(card, bg="#ffffff")
        inner.pack(fill="x", padx=26, pady=16)

        # 顶部：应用图标 + 名称 / 版本 / 一句话介绍
        hero = tk.Frame(inner, bg="#ffffff")
        hero.pack(fill="x")
        icon = self._load_photo(("icon_128.png", "icon.png"), max_size=112)
        if icon is not None:
            tk.Label(hero, image=icon, bg="#ffffff").pack(side="left", padx=(0, 20))
        title_col = tk.Frame(hero, bg="#ffffff")
        title_col.pack(side="left", fill="x", expand=True)
        tk.Label(title_col, text=APP_NAME, bg="#ffffff", fg="#111827",
                 font=("Microsoft YaHei UI", 22, "bold"), anchor="w").pack(anchor="w")
        tk.Label(title_col, text=f"版本 {__version__}", bg="#ffffff", fg="#6b7280",
                 font=("Microsoft YaHei UI", 10), anchor="w").pack(anchor="w", pady=(2, 0))
        tk.Label(title_col, text="网络设备 / 服务器 · 只读巡检工具", bg="#ffffff", fg="#1d4ed8",
                 font=("Microsoft YaHei UI", 11, "bold"), anchor="w").pack(anchor="w", pady=(10, 0))
        tk.Label(title_col, text=TAGLINE, bg="#ffffff", fg="#6b7280",
                 font=("Microsoft YaHei UI", 9), anchor="w").pack(anchor="w", pady=(2, 0))

        # 软件说明
        desc = tk.Frame(inner, bg="#ffffff")
        desc.pack(fill="x", pady=(12, 0))
        paragraphs = (
            ("NetInspect 是一款面向多区域网络的只读巡检桌面工具，支持华为、华三、思科、锐捷、深信服、"
             "绿盟、安恒、山石、天融信、启明星辰、迪普等网络设备与 Linux 服务器，自动生成中文 HTML / JSON / CSV 巡检报告。", True),
            ("支持 Xshell（支持 7 及以上版本）/ MobaXterm / SecureCRT 会话一键导入、本地加密凭据、网络设备配置基线 diff，"
             "以及 Zabbix、Prometheus、Grafana、Nagios、Nightingale（夜莺）、WGCLOUD 监控汇总。", False),
            ("所有设备侧命令均为只读，不修改任何设备配置；密码与 Token 仅以加密形式保存在本机，"
             "不写入报告、日志或历史库。", False),
        )
        for text, strong in paragraphs:
            lbl = tk.Label(desc, text=text, bg="#ffffff", fg="#1f2937" if strong else "#4b5563",
                           font=("Microsoft YaHei UI", 10, "bold" if strong else "normal"),
                           justify="left", anchor="w", wraplength=820)
            lbl.pack(fill="x", anchor="w", pady=(0, 4))
            self._wrap_labels.append(lbl)

        # 作者与 GitHub 链接
        author_row = tk.Frame(inner, bg="#ffffff")
        author_row.pack(fill="x", pady=(6, 0))
        tk.Label(author_row, text="作者：", bg="#ffffff", fg="#374151",
                 font=("Microsoft YaHei UI", 10)).pack(side="left")
        tk.Label(author_row, text=APP_AUTHOR, bg="#ffffff", fg="#111827",
                 font=("Microsoft YaHei UI", 10, "bold")).pack(side="left")
        gh_icon = self._load_photo(("github.png",))
        if gh_icon is not None:
            gh_label = tk.Label(author_row, image=gh_icon, bg="#ffffff", cursor="hand2")
            gh_label.pack(side="left", padx=(22, 6))
            gh_label.bind("<Button-1>", lambda _e: self._open_url(GITHUB_REPO_URL))
        link = tk.Label(author_row, text=f"GitHub：{GITHUB_REPO_URL}", bg="#ffffff", fg="#1d4ed8",
                        font=("Microsoft YaHei UI", 10, "underline"), cursor="hand2")
        link.pack(side="left")
        link.bind("<Button-1>", lambda _e: self._open_url(GITHUB_REPO_URL))

        # 分隔线 + 在线更新检查
        tk.Frame(inner, bg="#e5e7eb", height=1).pack(fill="x", pady=(12, 10))
        update_row = tk.Frame(inner, bg="#ffffff")
        update_row.pack(fill="x")
        self.update_btn = tk.Button(
            update_row, text="检查更新", command=lambda: self.start_update_check(manual=True),
            relief="flat", bg="#eef2ff", fg="#1d4ed8", activebackground="#e0e7ff", activeforeground="#1d4ed8",
            padx=12, pady=4, font=("Microsoft YaHei UI", 9), cursor="hand2",
        )
        self.update_btn.pack(side="left")
        self.update_status = tk.Label(
            update_row, text="尚未检查更新（打开软件后会在后台自动查询 GitHub Releases）",
            bg="#ffffff", fg="#4b5563", font=("Microsoft YaHei UI", 9), anchor="w", justify="left",
        )
        self.update_status.pack(side="left", padx=(12, 10))
        self.update_link = tk.Label(
            update_row, text="GitHub Releases", bg="#ffffff", fg="#1d4ed8",
            font=("Microsoft YaHei UI", 9, "underline"), cursor="hand2",
        )
        self.update_link.pack(side="left")
        self.update_link.bind("<Button-1>", lambda _e: self._open_url(self._update_url))

        tk.Label(
            outer,
            text="提示：在线检查更新仅只读访问 GitHub Releases API；发现新版本时只提示并打开 GitHub 发布页，不会自动下载或安装任何文件。",
            bg="#f4f6fa", fg="#6b7280", font=("Microsoft YaHei UI", 8), anchor="w", justify="left",
        ).pack(fill="x", padx=4, pady=(8, 0))

        card.bind("<Configure>", self._on_card_configure)

    def _on_card_configure(self, event: Any) -> None:  # noqa: ANN401
        wrap = max(360, int(getattr(event, "width", 900)) - 68)
        for lbl in self._wrap_labels:
            try:
                lbl.configure(wraplength=wrap)
            except Exception:  # noqa: BLE001
                pass

    def _on_mousewheel(self, event: Any) -> None:  # noqa: ANN401
        """指针位于“关于”子页时滚动其 Canvas（不拦截“监控汇总”等其他页面的滚轮）。"""
        try:
            widget = self.winfo_containing(event.x_root, event.y_root)
        except Exception:  # noqa: BLE001
            return
        node = widget
        inside = False
        while node is not None:
            if node is self.tab_about:
                inside = True
                break
            node = getattr(node, "master", None)
        if not inside:
            return
        delta = int(getattr(event, "delta", 0) or 0)
        if not delta:
            return
        steps = int(-delta / 120) or (-1 if delta > 0 else 1)
        try:
            self._about_canvas.yview_scroll(steps, "units")
        except Exception:  # noqa: BLE001
            pass

    def _build_help_subtab(self) -> None:
        box_frame = tk.Frame(self.tab_help, bg="#ffffff", highlightbackground="#e5e7eb", highlightthickness=1)
        box_frame.pack(fill="both", expand=True, padx=14, pady=12)
        box = tk.Text(box_frame, bg="#ffffff", fg="#1f2937", relief="flat", wrap="word",
                      font=("Microsoft YaHei UI", 10), padx=16, pady=12)
        scroll = ttk.Scrollbar(box_frame, orient="vertical", command=box.yview)
        box.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        box.pack(side="left", fill="both", expand=True)
        box.insert("1.0", help_text())
        box.configure(state="disabled")

    # ------------------------------------------------------------------
    def _open_url(self, url: str) -> None:
        try:
            webbrowser.open(str(url))
        except Exception:  # noqa: BLE001
            pass

    def _set_update_text(self, text: str, color: str = "#4b5563") -> None:
        try:
            self.update_status.configure(text=text, fg=color)
        except Exception:  # noqa: BLE001
            pass

    def _set_update_link(self, text: str, url: str) -> None:
        self._update_url = url or GITHUB_RELEASES_URL
        try:
            self.update_link.configure(text=text)
        except Exception:  # noqa: BLE001
            pass

    def ensure_auto_check(self) -> None:
        """切换到“关于”页时若尚未检查过则触发一次后台检查。"""
        if not self._checked_once:
            self.start_update_check(manual=False)

    def start_update_check(self, manual: bool = False) -> None:
        if self._checking:
            return
        if not manual and self._checked_once:
            return
        self._checking = True
        self._checked_once = True
        self._set_update_text("正在检查更新…（GitHub Releases）", "#4b5563")
        try:
            self.update_btn.configure(state="disabled", text="检查中…")
        except Exception:  # noqa: BLE001
            pass

        def worker() -> None:
            try:
                res = check_latest_release()
            except Exception as exc:  # noqa: BLE001
                res = {
                    "status": "error", "current": __version__, "message": f"{type(exc).__name__}: {exc}",
                    "releases_url": GITHUB_RELEASES_URL, "repo_url": GITHUB_REPO_URL,
                }
            self._queue.put((res, manual))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_queue(self) -> None:
        try:
            while True:
                res, manual = self._queue.get_nowait()
                self._apply_update_result(res, manual)
        except queue.Empty:
            pass
        except Exception:  # noqa: BLE001
            pass
        try:
            self.after(120, self._poll_queue)
        except Exception:  # noqa: BLE001
            pass

    def _apply_update_result(self, res: dict[str, Any], manual: bool) -> None:
        self._checking = False
        self._last_result = dict(res or {})
        try:
            self.update_btn.configure(state="normal", text="检查更新")
        except Exception:  # noqa: BLE001
            pass
        status = str(res.get("status") or "error")
        current = str(res.get("current") or __version__)
        if status == "ok" and res.get("update_available"):
            latest = str(res.get("latest") or res.get("tag") or "").lstrip("vV")
            self._set_update_text(f"发现新版本 v{latest}（当前 v{current}）", "#1d4ed8")
            self._set_update_link("前往 GitHub 下载最新版本 →", str(res.get("url") or GITHUB_RELEASES_URL))
            if not self._notified_update:
                self._notified_update = True
                callback = getattr(self.app, "on_update_found", None)
                if callable(callback):
                    try:
                        callback(self._last_result, manual)
                    except Exception:  # noqa: BLE001
                        pass
        elif status == "ok":
            latest = str(res.get("latest") or res.get("tag") or "").lstrip("vV")
            suffix = f"（GitHub 最新 v{latest}）" if latest and latest != current else ""
            self._set_update_text(f"当前已是最新版本 v{current}{suffix}", "#059669")
            self._set_update_link("查看 GitHub Releases", str(res.get("url") or GITHUB_RELEASES_URL))
        else:
            message = str(res.get("message") or "未知错误")
            self._set_update_text(f"暂时无法检查更新：{message}", "#b45309")
            self._set_update_link("前往 GitHub Releases 查看 →", GITHUB_RELEASES_URL)
