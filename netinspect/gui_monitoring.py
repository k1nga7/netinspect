"""“监控汇总”独立标签页：配置常用监控工具只读对接（Zabbix / Prometheus / Grafana / Nagios / Nightingale / WGCLOUD）。"""
from __future__ import annotations

import ipaddress
import queue
import re
import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any

from .config import load_inventory
from .credstore import encrypt_secret
from .monitoring import (
    DEFAULT_ZABBIX_INCLUDE_NETWORKS,
    TOOL_META,
    TOOL_ORDER,
    monitoring_summary_text,
    test_connection,
    tool_label,
)
from .overlay import load_overlay, local_path, save_overlay

_DEFAULT_TOKEN_ENV = {
    "prometheus": "PROMETHEUS_TOKEN",
    "grafana": "GRAFANA_TOKEN",
    "nagios": "NAGIOS_TOKEN",
    "nightingale": "NIGHTINGALE_TOKEN",
    "wgcloud": "WGCLOUD_TOKEN",
}
_DEFAULT_PASSWORD_ENV = {
    "prometheus": "PROMETHEUS_PASSWORD",
    "grafana": "GRAFANA_PASSWORD",
    "nagios": "NAGIOS_PASSWORD",
    "nightingale": "NIGHTINGALE_PASSWORD",
    "wgcloud": "WGCLOUD_PASSWORD",
}
_DB_TYPE_LABELS = {
    "auto": "自动识别（优先 MySQL，其次 PostgreSQL）",
    "mysql": "MySQL / MariaDB",
    "postgres": "PostgreSQL / TimescaleDB",
}
_DB_TYPE_VALUES = {v: k for k, v in _DB_TYPE_LABELS.items()}


def _split_list(value: str) -> list[str]:
    return [x.strip() for x in re.split(r"[,，;；\s]+", str(value or "")) if x.strip()]


def _scroll_frame(parent: tk.Misc) -> tk.Frame:
    canvas = tk.Canvas(parent, bg="#ffffff", highlightthickness=0, bd=0)
    vsb = ttk.Scrollbar(parent, orient="vertical", command=canvas.yview)
    inner = tk.Frame(canvas, bg="#ffffff", padx=16, pady=12)
    win = canvas.create_window((0, 0), window=inner, anchor="nw")
    inner.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
    canvas.configure(yscrollcommand=vsb.set)
    canvas.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")

    def _on_canvas(event) -> None:  # noqa: ANN001
        canvas.itemconfigure(win, width=max(200, event.width))

    canvas.bind("<Configure>", _on_canvas)
    canvas._scroll_inner = inner  # 供页面统一的鼠标滚轮处理器识别
    return inner


class MonitoringTab(ttk.Frame):
    def __init__(self, master: tk.Misc, app) -> None:  # noqa: ANN001
        super().__init__(master, padding=10)
        self.app = app
        self.vars: dict[str, dict[str, tk.Variable]] = {}
        self.zb_widgets: dict[str, Any] = {}
        self._testing = False
        self._test_q: "queue.Queue[tuple]" = queue.Queue()

        head = tk.Frame(self, bg="#f4f6fa")
        head.pack(fill="x")
        tk.Label(head, text="监控汇总设置", bg="#f4f6fa", font=("Microsoft YaHei UI", 11, "bold")).pack(side="left")
        self.summary_label = tk.Label(head, text="", bg="#f4f6fa", fg="#1d4ed8",
                                      font=("Microsoft YaHei UI", 9), anchor="w")
        self.summary_label.pack(side="left", padx=(14, 0))
        self.page_hint = tk.Label(self, text="只读对接：Zabbix / Prometheus / Grafana / Nagios / Nightingale / WGCLOUD；"
                                             "Token / 密码仅本机加密保存，不写入报告或日志。",
                                  bg="#f4f6fa", fg="#6b7280", font=("Microsoft YaHei UI", 8), anchor="w", justify="left")
        self.page_hint.pack(fill="x", pady=(4, 6))
        self.bind("<Configure>", lambda e: self.page_hint.configure(wraplength=max(200, e.width - 28)))

        bottom = tk.Frame(self, bg="#f4f6fa")
        bottom.pack(side="bottom", fill="x", pady=(8, 0))
        self.status_var = tk.StringVar(value="修改后点击“保存全部设置”，下次巡检生效；可先用“测试当前子页”检查地址。")
        tk.Label(bottom, textvariable=self.status_var, bg="#f4f6fa", fg="#374151",
                 font=("Microsoft YaHei UI", 9), anchor="w").pack(side="left")
        tk.Button(bottom, text="重新载入", command=self.refresh, relief="flat", bg="#e5e7eb",
                  activebackground="#d1d5db", padx=12, pady=5, font=("Microsoft YaHei UI", 9)).pack(side="right")
        self.test_button = tk.Button(bottom, text="测试当前子页", command=self._test_current_tab, relief="flat",
                                     bg="#eef2ff", fg="#1d4ed8", activebackground="#e0e7ff", padx=12, pady=5,
                                     font=("Microsoft YaHei UI", 9))
        self.test_button.pack(side="right", padx=(0, 8))
        tk.Button(bottom, text="保存全部设置", command=self.save_all, relief="flat", bg="#1d4ed8", fg="#ffffff",
                  activebackground="#1e40af", activeforeground="#ffffff", padx=16, pady=5,
                  font=("Microsoft YaHei UI", 9, "bold")).pack(side="right", padx=(0, 8))

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True)

        self._build_zabbix_tab()
        for tool in TOOL_ORDER:
            self._build_tool_tab(tool)
        # 统一的鼠标滚轮处理：指针位于任意监控子页的滚动区域时滚动对应 Canvas（修复子控件拦截滚轮事件）
        try:
            self.winfo_toplevel().bind_all("<MouseWheel>", self._on_mousewheel, add="+")
        except Exception:  # noqa: BLE001
            pass
        self.after(100, self._poll_test_queue)
        self.refresh()

    def _poll_test_queue(self) -> None:
        """主线程轮询后台连接测试结果（Tk 控件只能在主线程更新）。"""
        try:
            while True:
                tool, res, mode, orig_url = self._test_q.get_nowait()
                self._finish_test(tool, res, mode, orig_url)
        except queue.Empty:
            pass
        except Exception:  # noqa: BLE001
            pass
        try:
            self.after(100, self._poll_test_queue)
        except Exception:  # noqa: BLE001
            pass

    def _on_mousewheel(self, event) -> str | None:  # noqa: ANN001
        try:
            w = self.winfo_containing(event.x_root, event.y_root)
        except Exception:  # noqa: BLE001
            return None
        while w is not None:
            if isinstance(w, tk.Canvas) and hasattr(w, "_scroll_inner"):
                delta = getattr(event, "delta", 0)
                if delta:
                    steps = int(-delta / 120) or (-1 if delta > 0 else 1)
                    w.yview_scroll(steps, "units")
                return "break"
            w = getattr(w, "master", None)
        return None

    # ------------------------------------------------------------------
    def _build_zabbix_tab(self) -> None:
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="  Zabbix  ")
        inner = _scroll_frame(frame)
        v: dict[str, tk.Variable] = {}
        self.vars["zabbix"] = v

        def check(text: str, key: str, pady=(2, 4)) -> None:  # noqa: ANN001
            var = tk.BooleanVar(value=False)
            v[key] = var
            tk.Checkbutton(inner, text=text, variable=var, bg="#ffffff", activebackground="#ffffff",
                           font=("Microsoft YaHei UI", 9), anchor="w", justify="left",
                           wraplength=860).pack(anchor="w", pady=pady)

        def entry(label: str, key: str, *, width: int = 52, show: str = "", hint: str = "", state: str = "normal") -> tk.Entry:
            row = tk.Frame(inner, bg="#ffffff")
            row.pack(fill="x", pady=3)
            tk.Label(row, text=label, bg="#ffffff", font=("Microsoft YaHei UI", 9), width=24, anchor="w").pack(side="left")
            var = tk.StringVar(value="")
            v[key] = var
            ent = tk.Entry(row, textvariable=var, width=width, show=show, font=("Microsoft YaHei UI", 9), state=state)
            ent.pack(side="left")
            if hint:
                tk.Label(inner, text=hint, bg="#ffffff", fg="#6b7280", font=("Microsoft YaHei UI", 8),
                         anchor="w", justify="left").pack(anchor="w", padx=(190, 0))
            return ent

        check("启用 Zabbix 监控汇总（API 或 SSH 只读查询数据库）", "enabled")
        entry("Zabbix 地址（页面或 API）", "url", hint="可填管理页面地址(如 http://host/zabbix)，自动识别 api_jsonrpc.php；也可直接填完整 API 地址")
        entry("Token 环境变量名", "token_env", width=28, hint="默认 ZABBIX_TOKEN；环境变量 / .env 优先")
        self.zb_widgets["token_entry"] = entry("API Token（留空保持不变）", "token", show="●",
                                               hint="掩码输入，仅本机加密保存，不显示、不写入报告")
        self.zb_widgets["token_hint"] = tk.Label(inner, text="", bg="#ffffff", fg="#6b7280",
                                                 font=("Microsoft YaHei UI", 8), anchor="w")
        self.zb_widgets["token_hint"].pack(anchor="w", padx=(190, 0))
        v["clear_token"] = tk.BooleanVar(value=False)
        tk.Checkbutton(inner, text="清除已保存的 Token", variable=v["clear_token"], bg="#ffffff",
                       activebackground="#ffffff", font=("Microsoft YaHei UI", 8)).pack(anchor="w", pady=(0, 2))
        check("未配置 Token 时，经 Zabbix 服务器资产 SSH 只读查询本机数据库（仅 SELECT）", "ssh_db_fallback")
        row = tk.Frame(inner, bg="#ffffff")
        row.pack(fill="x", pady=2)
        tk.Label(row, text="Zabbix 服务器资产 ID", bg="#ffffff", font=("Microsoft YaHei UI", 9),
                 width=24, anchor="w").pack(side="left")
        v["ssh_device_id"] = tk.StringVar(value="")
        combo = ttk.Combobox(row, textvariable=v["ssh_device_id"], values=[""], width=34, state="readonly")
        combo.pack(side="left")
        self.zb_widgets["ssh_combo"] = combo
        tk.Label(inner, text="需先在“资产管理”添加该 Zabbix 服务器资产并配置 SSH 密码/会话文件（如 hq-monitor）",
                 bg="#ffffff", fg="#6b7280", font=("Microsoft YaHei UI", 8), anchor="w").pack(anchor="w", padx=(190, 0))
        entry("数据库配置路径", "db_conf", hint="默认 /etc/zabbix/zabbix_server.conf（读取其中的 DBHost/DBPort/DBName/DBUser/DBPassword）")
        db_row = tk.Frame(inner, bg="#ffffff")
        db_row.pack(fill="x", pady=2)
        tk.Label(db_row, text="数据库类型", bg="#ffffff", font=("Microsoft YaHei UI", 9),
                 width=24, anchor="w").pack(side="left")
        v["db_type"] = tk.StringVar(value=_DB_TYPE_LABELS["auto"])
        ttk.Combobox(db_row, textvariable=v["db_type"], values=list(_DB_TYPE_LABELS.values()),
                     width=36, state="readonly").pack(side="left")
        tk.Label(inner, text="SSH 只读数据库方式支持 MySQL 5.5+/5.7/8.x、MariaDB 10.x/11.x 与 PostgreSQL/TimescaleDB；"
                             "自动识别时优先使用 mysql/mariadb 客户端，失败再尝试 psql；两种客户端都有时可手动指定",
                 bg="#ffffff", fg="#6b7280", font=("Microsoft YaHei UI", 8), anchor="w", justify="left",
                 wraplength=860).pack(anchor="w", padx=(190, 0))
        tk.Label(inner, text="读取范围白名单", bg="#ffffff",
                 font=("Microsoft YaHei UI", 9, "bold")).pack(anchor="w", pady=(6, 0))
        entry(
            "监控网段白名单", "include_networks",
            hint="只读取接口 IP 命中以上网段的主机（逗号/空格分隔；其它内网网段请一并加入，否则会像“未读取”一样不显示）",
        )
        quick_net = tk.Frame(inner, bg="#ffffff")
        quick_net.pack(anchor="w", padx=(190, 0), pady=(0, 2))
        tk.Button(
            quick_net, text="填入常用内网网段（10/8、172.16/12、192.168/16、127/8）",
            command=lambda: v["include_networks"].set(", ".join(DEFAULT_ZABBIX_INCLUDE_NETWORKS)),
            relief="flat", bg="#eef2ff", fg="#1d4ed8", activebackground="#e0e7ff", activeforeground="#1d4ed8",
            padx=8, pady=2, font=("Microsoft YaHei UI", 8), cursor="hand2",
        ).pack(side="left")
        self.zb_widgets["net_warn"] = tk.Label(
            inner, text="", bg="#fff7ed", fg="#b45309", font=("Microsoft YaHei UI", 8),
            anchor="w", justify="left", wraplength=860, padx=6, pady=3,
        )
        self.zb_widgets["net_warn"].pack(fill="x", padx=(190, 0), pady=(0, 2))
        entry("排除主机名关键字", "exclude_name_keywords", hint="逗号分隔，如 IDC, excluded-host（名称含关键字的主机不读取）")
        nums = tk.Frame(inner, bg="#ffffff")
        nums.pack(fill="x", pady=(6, 2))
        for label, key, width, default in (
            ("每主机最多指标条目", "max_items_per_host", 6, "60"),
            ("API 超时(秒)", "timeout", 5, "20"),
            ("数据库查询超时(秒)", "db_timeout", 5, "45"),
        ):
            tk.Label(nums, text=label, bg="#ffffff", font=("Microsoft YaHei UI", 9)).pack(side="left")
            var = tk.StringVar(value=default)
            v[key] = var
            tk.Entry(nums, textvariable=var, width=width).pack(side="left", padx=(4, 14))
        tk.Label(inner, text="被监控主机由 Zabbix 平台维护，本工具仅只读拉取；可在资产管理中填写 Zabbix 主机名关联巡检对象。",
                 bg="#f9fafb", fg="#374151", font=("Microsoft YaHei UI", 8), justify="left", anchor="w",
                 wraplength=840, padx=6, pady=4).pack(fill="x", pady=(6, 0))

    def _build_tool_tab(self, tool: str) -> None:
        meta = TOOL_META[tool]
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text=f"  {meta['label']}  ")
        inner = _scroll_frame(frame)
        v: dict[str, tk.Variable] = {}
        self.vars[tool] = v

        def check(text: str, key: str, pady=(2, 4)) -> None:  # noqa: ANN001
            var = tk.BooleanVar(value=False)
            v[key] = var
            tk.Checkbutton(inner, text=text, variable=var, bg="#ffffff", activebackground="#ffffff",
                           font=("Microsoft YaHei UI", 9), anchor="w", justify="left",
                           wraplength=860).pack(anchor="w", pady=pady)

        def entry(label: str, key: str, *, width: int = 52, show: str = "", hint: str = "", state: str = "normal") -> tk.Entry:
            row = tk.Frame(inner, bg="#ffffff")
            row.pack(fill="x", pady=3)
            tk.Label(row, text=label, bg="#ffffff", font=("Microsoft YaHei UI", 9), width=24, anchor="w").pack(side="left")
            var = tk.StringVar(value="")
            v[key] = var
            ent = tk.Entry(row, textvariable=var, width=width, show=show, font=("Microsoft YaHei UI", 9), state=state)
            ent.pack(side="left")
            if hint:
                tk.Label(inner, text=hint, bg="#ffffff", fg="#6b7280", font=("Microsoft YaHei UI", 8),
                         anchor="w", justify="left").pack(anchor="w", padx=(190, 0))
            return ent

        label = meta["label"]
        check(f"启用 {label} 监控汇总（只读）", "enabled")
        tk.Label(inner, text=meta["description"], bg="#ffffff", fg="#374151", font=("Microsoft YaHei UI", 8),
                 anchor="w", justify="left").pack(anchor="w", pady=(0, 2))
        entry("服务地址（页面或 API）", "url", hint=meta["url_hint"] + "（可填管理页面地址，自动识别接口）")
        entry("Token（留空保持不变）", "token", show="●",
              hint=f"可选；环境变量 {_DEFAULT_TOKEN_ENV[tool]} 优先，仅本机加密保存")
        entry("用户名（Basic 认证，可选）", "username", width=30)
        entry("密码（留空保持不变）", "password", show="●",
              hint=f"可选（Basic 认证）；环境变量 {_DEFAULT_PASSWORD_ENV[tool]} 优先，仅本机加密保存")
        clr = tk.Frame(inner, bg="#ffffff")
        clr.pack(fill="x", pady=(0, 2))
        for key, text in (("clear_token", "清除已保存 Token"), ("clear_password", "清除已保存密码")):
            var = tk.BooleanVar(value=False)
            v[key] = var
            tk.Checkbutton(clr, text=text, variable=var, bg="#ffffff", activebackground="#ffffff",
                           font=("Microsoft YaHei UI", 8)).pack(side="left", padx=(0, 14))
        is_generic_path = tool in ("nagios", "nightingale", "wgcloud")
        path_tips = {
            "nagios": "默认 /cgi-bin/statusjson.cgi?query=servicelist&formatoptions=json（自动尝试 /nagios 子路径）",
            "nightingale": "默认 /api/n9e/self/status（不同版本路径不同，可改为返回主机/告警列表的 GET 接口）",
            "wgcloud": "默认 /api/host/list（不同版本 API 不同，可留空仅探测服务地址）",
        }
        entry("状态接口路径", "status_path", width=60,
              hint=path_tips.get(tool, meta["status_path_label"]),
              state="normal" if is_generic_path else "disabled")
        opts = tk.Frame(inner, bg="#ffffff")
        opts.pack(fill="x", pady=(8, 2))
        v["verify_ssl"] = tk.BooleanVar(value=True)
        tk.Checkbutton(opts, text="校验 TLS 证书（内网自签名证书可取消勾选）", variable=v["verify_ssl"], bg="#ffffff",
                       activebackground="#ffffff", font=("Microsoft YaHei UI", 9)).pack(side="left")
        tk.Label(opts, text="超时(秒)", bg="#ffffff", font=("Microsoft YaHei UI", 9)).pack(side="left", padx=(18, 4))
        v["timeout"] = tk.StringVar(value="15")
        tk.Entry(opts, textvariable=v["timeout"], width=5).pack(side="left")
        tk.Label(inner, text="仅执行只读 GET 请求；被监控对象由监控平台维护，本工具不会修改任何平台配置。",
                 bg="#f9fafb", fg="#374151", font=("Microsoft YaHei UI", 8), justify="left", anchor="w",
                 wraplength=840, padx=6, pady=4).pack(fill="x", pady=(6, 0))

    # ------------------------------------------------------------------
    def refresh(self) -> None:
        try:
            inv = load_inventory(self.app.inventory_path)
        except Exception as exc:  # noqa: BLE001
            self.status_var.set(f"读取监控设置失败：{exc}")
            return
        z = dict(inv.zabbix or {})
        v = self.vars["zabbix"]
        v["enabled"].set(bool(z.get("enabled", False)))
        v["url"].set(str(z.get("url", "") or ""))
        v["token_env"].set(str(z.get("token_env", "ZABBIX_TOKEN") or "ZABBIX_TOKEN"))
        v["token"].set("")
        v["clear_token"].set(False)
        v["ssh_db_fallback"].set(bool(z.get("ssh_db_fallback", True)))
        ids = [d.id for d in inv.devices]
        combo = self.zb_widgets["ssh_combo"]
        combo.configure(values=[""] + ids)
        cur = str(z.get("ssh_device_id", "") or "")
        v["ssh_device_id"].set(cur if cur in ids or cur == "" else cur)
        combo.configure(values=[""] + ids + ([cur] if cur and cur not in ids else []))
        v["db_conf"].set(str(z.get("db_conf", "/etc/zabbix/zabbix_server.conf") or "/etc/zabbix/zabbix_server.conf"))
        db_type = str(z.get("db_type", "auto") or "auto").strip().lower()
        v["db_type"].set(_DB_TYPE_LABELS.get(db_type, _DB_TYPE_LABELS["auto"]))
        z_nets = [str(x).strip() for x in (z.get("include_networks") or []) if str(x).strip()]
        v["include_networks"].set(", ".join(z_nets or DEFAULT_ZABBIX_INCLUDE_NETWORKS))
        # 老配置只有一个网段时给出显著提示（不静默放宽白名单；用户可点击“填入常用内网网段”后保存）
        warn = ""
        if len(z_nets) == 1:
            warn = (f"提示：当前扫描范围只包含 {z_nets[0]}，其它内网网段的 Zabbix 主机不会出现在报告中；"
                    "如需读取全部内网主机，请点击上方“填入常用内网网段”后保存。")
        elif not z_nets:
            warn = "当前未配置扫描范围，将默认使用常用内网网段：" + "、".join(DEFAULT_ZABBIX_INCLUDE_NETWORKS) + "；点击“保存全部设置”后生效。"
        try:
            self.zb_widgets["net_warn"].configure(text=warn)
        except Exception:  # noqa: BLE001
            pass
        v["exclude_name_keywords"].set(", ".join(str(x) for x in (z.get("exclude_name_keywords") or [])))
        v["max_items_per_host"].set(str(z.get("max_items_per_host", 60)))
        v["timeout"].set(str(z.get("timeout", 20)))
        v["db_timeout"].set(str(z.get("db_timeout", 45)))
        self.zb_widgets["token_hint"].configure(
            text="已加密保存 Token；留空保持不变，勾选下方可清除。环境变量值始终优先。"
            if z.get("token_enc") else "未保存本地 Token；可填写 Token，或启用下方 SSH 只读查询数据库。")

        monitoring = inv.monitoring if isinstance(inv.monitoring, dict) else {}
        for tool in TOOL_ORDER:
            cfg = monitoring.get(tool) or {}
            tv = self.vars[tool]
            tv["enabled"].set(bool(cfg.get("enabled", False)))
            tv["url"].set(str(cfg.get("url", "") or ""))
            tv["token"].set("")
            tv["username"].set(str(cfg.get("username", "") or ""))
            tv["password"].set("")
            tv["clear_token"].set(False)
            tv["clear_password"].set(False)
            tv["status_path"].set(str(cfg.get("status_path", "") or TOOL_META[tool].get("status_path", "")))
            tv["verify_ssl"].set(bool(cfg.get("verify_ssl", True)))
            tv["timeout"].set(str(cfg.get("timeout", 15)))
        self.summary_label.configure(text=monitoring_summary_text(z, monitoring))
        self.status_var.set("已载入当前配置；修改后点击“保存全部设置”，下次巡检立即生效。")

    def _err(self, msg: str) -> None:
        messagebox.showerror("监控汇总设置", msg, parent=self)

    @staticmethod
    def _pos_int(var: tk.Variable, label: str) -> int:
        try:
            val = int(str(var.get()).strip())
            if val <= 0:
                raise ValueError
            return val
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{label} 必须为正整数") from exc

    def _set_testing(self, busy: bool, status: str = "") -> None:
        try:
            self.test_button.configure(state="disabled" if busy else "normal",
                                       text="测试中…" if busy else "测试当前子页")
        except Exception:  # noqa: BLE001
            pass
        if status:
            self.status_var.set(status)

    def _on_test_done(self, tool: str, res: dict[str, Any], mode: str, orig_url: str) -> None:
        self._set_testing(False)
        try:
            if not self.winfo_exists():
                return
        except Exception:  # noqa: BLE001
            return
        if res.get("status") == "ok":
            resolved = str(res.get("resolved_url") or "")
            if mode == "zabbix":
                if resolved and resolved != orig_url:
                    self.vars["zabbix"]["url"].set(resolved)
                    msg = f"{res.get('message')}\n\n已自动填入“Zabbix 地址”，点击“保存全部设置”后生效。"
                else:
                    msg = str(res.get("message") or "连接成功")
                self.status_var.set(f"Zabbix 连接测试成功：已识别 {resolved or orig_url}")
                messagebox.showinfo("测试连接", msg + "\n\n（Token 与 SSH 数据库查询权限将在巡检时验证）", parent=self)
            else:
                if mode == "base" and resolved and resolved != orig_url:
                    self.vars[tool]["url"].set(resolved)
                tc = res.get("target_count")
                msg = (f"{tool_label(tool)} 连接成功：对象 {tc if tc is not None else '—'} 个，"
                       f"当前问题 {res.get('problem_count', 0)} 条。")
                if res.get("url"):
                    msg += f"\n实际读取地址：{res.get('url')}"
                if res.get("message"):
                    msg += f"\n{res.get('message')}"
                self.status_var.set(f"{tool_label(tool)} 连接测试成功")
                messagebox.showinfo("测试连接", msg + "\n\n（修改尚未保存，点击“保存全部设置”后生效）", parent=self)
        else:
            self.status_var.set(f"{tool_label(tool)} 连接测试失败")
            messagebox.showerror("测试连接", str(res.get("message") or "连接失败"), parent=self)

    def _test_current_tab(self) -> None:
        """后台线程测试当前子页的地址与凭据（不阻塞界面，不保存修改）。"""
        if getattr(self, "_testing", False):
            return
        idx = self.notebook.index(self.notebook.select())
        try:
            inv = load_inventory(self.app.inventory_path)
        except Exception as exc:  # noqa: BLE001
            self._err(f"读取当前配置失败：{exc}")
            return
        mode = ""
        orig_url = ""
        if idx == 0:
            tool = "zabbix"
            v = self.vars["zabbix"]
            url = str(v["url"].get()).strip()
            if not url:
                self._err("请先填写 Zabbix 地址（可填管理页面地址，如 http://host/zabbix）。")
                return
            try:
                z_timeout = self._pos_int(v["timeout"], "API 超时")
            except ValueError as exc:
                self._err(str(exc))
                return
            cfg = dict(inv.zabbix or {})
            cfg.update({"url": url, "timeout": z_timeout})
            mode, orig_url = "zabbix", url
        else:
            tool = TOOL_ORDER[idx - 1]
            tv = self.vars[tool]
            url = str(tv["url"].get()).strip()
            if not url:
                self._err(f"请先填写 {tool_label(tool)} 服务地址（可填管理页面地址）。")
                return
            try:
                t_timeout = self._pos_int(tv["timeout"], f"{tool_label(tool)} 超时")
            except ValueError as exc:
                self._err(str(exc))
                return
            cfg = dict((inv.monitoring or {}).get(tool) or {})
            cfg.update({
                "url": url,
                "username": str(tv["username"].get()).strip(),
                "status_path": str(tv["status_path"].get()).strip(),
                "verify_ssl": bool(tv["verify_ssl"].get()),
                "timeout": t_timeout,
            })
            if tv["clear_token"].get():
                cfg.pop("token_enc", None)
            if tv["clear_password"].get():
                cfg.pop("password_enc", None)
            tok = str(tv["token"].get()).strip()
            pw = str(tv["password"].get()).strip()
            try:
                if tok:
                    cfg["token_enc"] = encrypt_secret(tok)
                if pw:
                    cfg["password_enc"] = encrypt_secret(pw)
            except Exception as exc:  # noqa: BLE001
                self._err(f"凭据加密失败：{exc}")
                return
            mode, orig_url = ("base" if tool in ("prometheus", "grafana") else ""), url

        self._testing = True
        self._set_testing(True, f"正在后台测试 {tool_label(tool)} 连接，请稍候…（界面仍可正常操作）")

        def worker() -> None:
            try:
                res = test_connection(tool, cfg)
            except Exception as exc:  # noqa: BLE001
                res = {"status": "error", "message": f"{type(exc).__name__}: {exc}"}
            self._test_q.put((tool, res, mode, orig_url))

        threading.Thread(target=worker, daemon=True).start()

    def _finish_test(self, tool: str, res: dict[str, Any], mode: str, orig_url: str) -> None:
        self._testing = False
        self._on_test_done(tool, res, mode, orig_url)

    def save_all(self) -> None:
        try:
            inv = load_inventory(self.app.inventory_path)
            overlay = load_overlay(local_path(self.app.inventory_path))
        except Exception as exc:  # noqa: BLE001
            self._err(f"读取当前配置失败：{exc}")
            return

        # ---------- Zabbix ----------
        v = self.vars["zabbix"]
        zcfg = dict(inv.zabbix or {})
        enabled = bool(v["enabled"].get())
        url = str(v["url"].get()).strip()
        if enabled and not url:
            self._err("启用 Zabbix 监控汇总时请填写 Zabbix API 地址。")
            return
        networks: list[str] = []
        for item in _split_list(str(v["include_networks"].get())):
            try:
                net = ipaddress.ip_network(item, strict=False)
            except ValueError:
                self._err(f"Zabbix 网段格式不正确：{item}\n示例：192.0.2.0/24 或 127.0.0.0/8")
                return
            if net.version != 4:
                self._err(f"扫描范围目前仅支持 IPv4 网段：{item}\n示例：10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、127.0.0.0/8")
                return
            networks.append(str(net))
        if enabled and not networks:
            self._err("启用 Zabbix 监控汇总时，请至少填写一个监控网段白名单（可点击“填入常用内网网段”）。")
            return
        try:
            max_items = self._pos_int(v["max_items_per_host"], "每主机最多指标条目")
            z_timeout = self._pos_int(v["timeout"], "API 超时")
            db_timeout = self._pos_int(v["db_timeout"], "数据库查询超时")
        except ValueError as exc:
            self._err(str(exc))
            return
        ssh_id = str(v["ssh_device_id"].get()).strip()
        if enabled and v["ssh_db_fallback"].get() and not ssh_id:
            self._err("启用 Zabbix SSH 只读数据库回退时，请选择“Zabbix 服务器资产”。\n"
                      "如尚未添加，请先到“资产管理”新增 Zabbix 服务器资产并配置 SSH 凭据。")
            return
        zcfg.update({
            "enabled": enabled, "url": url,
            "token_env": str(v["token_env"].get()).strip() or "ZABBIX_TOKEN",
            "ssh_db_fallback": bool(v["ssh_db_fallback"].get()),
            "ssh_device_id": ssh_id,
            "db_conf": str(v["db_conf"].get()).strip() or "/etc/zabbix/zabbix_server.conf",
            "db_type": _DB_TYPE_VALUES.get(str(v["db_type"].get()).strip(), "auto"),
            "db_timeout": db_timeout, "timeout": z_timeout,
            "include_networks": networks,
            "exclude_name_keywords": _split_list(str(v["exclude_name_keywords"].get())),
            "max_items_per_host": max_items,
        })
        if v["clear_token"].get():
            # 置空而不是 pop：若基础清单中也有 token_enc，覆盖层需用空值覆盖才能生效
            zcfg["token_enc"] = ""
        new_token = str(v["token"].get()).strip()
        if new_token:
            try:
                zcfg["token_enc"] = encrypt_secret(new_token)
            except Exception as exc:  # noqa: BLE001
                self._err(f"Zabbix Token 加密失败：{exc}")
                return

        # ---------- 其他监控工具 ----------
        monitoring = dict(overlay.get("monitoring") or {})
        inv_monitoring = inv.monitoring if isinstance(inv.monitoring, dict) else {}
        for tool in TOOL_ORDER:
            tv = self.vars[tool]
            cfg = dict(inv_monitoring.get(tool) or {})
            t_enabled = bool(tv["enabled"].get())
            t_url = str(tv["url"].get()).strip()
            if t_enabled and not t_url:
                self._err(f"启用 {tool_label(tool)} 时请填写服务地址（URL）。")
                return
            if t_url and not re.match(r"^https?://", t_url, re.I):
                self._err(f"{tool_label(tool)} 服务地址需以 http:// 或 https:// 开头。")
                return
            try:
                t_timeout = self._pos_int(tv["timeout"], f"{tool_label(tool)} 超时")
            except ValueError as exc:
                self._err(str(exc))
                return
            cfg.update({
                "enabled": t_enabled, "url": t_url,
                "token_env": _DEFAULT_TOKEN_ENV[tool], "password_env": _DEFAULT_PASSWORD_ENV[tool],
                "username": str(tv["username"].get()).strip(),
                "verify_ssl": bool(tv["verify_ssl"].get()),
                "timeout": t_timeout,
                "status_path": str(tv["status_path"].get()).strip(),
            })
            if tv["clear_token"].get():
                cfg["token_enc"] = ""
            if tv["clear_password"].get():
                cfg["password_enc"] = ""
            tok = str(tv["token"].get()).strip()
            if tok:
                try:
                    cfg["token_enc"] = encrypt_secret(tok)
                except Exception as exc:  # noqa: BLE001
                    self._err(f"{tool_label(tool)} Token 加密失败：{exc}")
                    return
            pw = str(tv["password"].get()).strip()
            if pw:
                try:
                    cfg["password_enc"] = encrypt_secret(pw)
                except Exception as exc:  # noqa: BLE001
                    self._err(f"{tool_label(tool)} 密码加密失败：{exc}")
                    return
            monitoring[tool] = cfg

        try:
            overlay["zabbix"] = zcfg
            overlay["monitoring"] = monitoring
            save_overlay(local_path(self.app.inventory_path), overlay)
        except Exception as exc:  # noqa: BLE001
            self._err(f"保存失败：{exc}")
            return
        self.refresh()
        msg = "监控汇总设置已保存到本地覆盖清单（config/inventory.local.yaml），下次巡检立即生效。"
        self.status_var.set(msg)
        try:
            self.app.log_line(msg)
        except Exception:  # noqa: BLE001
            pass
        messagebox.showinfo("监控汇总设置", msg, parent=self)
