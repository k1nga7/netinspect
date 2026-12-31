"""图形界面的资产 / 忽略项编辑对话框。"""
from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable

from .credstore import encrypt_secret
from .overlay import normalize_device, validate_device, validate_region
from .vendors import SUPPORTED_OS, VENDOR_META

KNOWN_RULES = [
    "*",
    "linux.cpu.high", "linux.cpu.warn", "linux.load.high", "linux.load.warn",
    "linux.memory.high", "linux.memory.warn", "linux.swap.high", "linux.swap.warn",
    "linux.disk.*", "linux.inode.*", "linux.reboot_required", "linux.ntp.unsynced",
    "linux.timezone.unexpected", "linux.systemd.failed", "linux.docker.unhealthy",
    "linux.docker.exited", "linux.ssh.empty_password", "linux.ssh.root_password_login",
    "linux.ssh.password_auth", "linux.account.uid0", "linux.account.empty_password",
    "linux.ssh.bruteforce", "linux.network.no_up_interface", "linux.network.no_default_route",
    "linux.network.no_dns", "linux.cert.*",
]
for _meta in VENDOR_META.values():
    _prefix = str(_meta.get("rule_prefix") or "")
    if _prefix and _prefix != "linux":
        KNOWN_RULES += [
            f"{_prefix}.cpu.high", f"{_prefix}.cpu.warn",
            f"{_prefix}.memory.high", f"{_prefix}.memory.warn", f"{_prefix}.uptime.recent_reboot",
            f"{_prefix}.interface.*", f"{_prefix}.interfaces.errors", f"{_prefix}.routing.empty",
            f"{_prefix}.ntp.unsynced", f"{_prefix}.config.telnet", f"{_prefix}.config.ssh",
            f"{_prefix}.config.ntp", f"{_prefix}.config.loghost", f"{_prefix}.config.changed",
        ]
KNOWN_RULES += ["collect.partial", "connection.*"]


class DeviceDialog(tk.Toplevel):
    """新增 / 编辑资产：直接填写密码（掩码输入、加密保存）与会话文件（可选）。"""

    def __init__(self, master: tk.Misc, title: str, initial: dict[str, Any] | None,
                 on_save: Callable[[dict[str, Any]], None],
                 regions: list[str] | None = None) -> None:
        super().__init__(master)
        self.title(title)
        self.transient(master)
        self.resizable(False, False)
        self.configure(bg="#ffffff")
        self.on_save = on_save
        self.result: dict[str, Any] | None = None
        self.initial = dict(initial or {})
        data = dict(initial or {})
        data.setdefault("region", (regions[0] if regions else "HQ"))
        data.setdefault("os", "linux")
        data.setdefault("role", "server")
        data.setdefault("port", 22)
        data.setdefault("enabled", True)
        has_saved_password = bool(data.get("password_enc"))
        effective_session = str(data.get("session_file") or data.get("scrt_session") or "")

        region_values = [str(r).upper() for r in (regions or []) if str(r).strip()]
        if data.get("region") and str(data["region"]).upper() not in region_values:
            region_values.append(str(data["region"]).upper())
        if not region_values:
            region_values = ["HQ"]

        body = tk.Frame(self, bg="#ffffff", padx=18, pady=14)
        body.pack(fill="both", expand=True)
        self.vars: dict[str, tk.Variable] = {}
        rows = [
            ("id", "设备 ID *", "entry"),
            ("name", "名称 *", "entry"),
            ("region", "区域 *", "combo", region_values),
            ("os", "类型（os）*", "combo", list(SUPPORTED_OS)),
            ("role", "角色", "combo", ["server", "firewall", "switch", "router"]),
            ("host", "地址 *", "entry"),
            ("port", "SSH 端口", "entry"),
            ("username", "用户名", "entry"),
            ("model", "型号/系统（默认）", "entry"),
            ("serial", "序列号 / SN（可空，手工补录/覆盖）", "entry"),
            ("asset_tag", "资产标签 / 资产编号（可空）", "entry"),
            ("oob_address", "带外地址 BMC/iDRAC/iLO（可空）", "entry"),
            ("session_file", "会话文件（可选，自动读取其中保存的密码）", "session"),
            ("zabbix_host", "Zabbix 主机名（可空）", "entry"),
            ("tags", "标签（逗号分隔）", "entry"),
        ]
        row_index = 0
        for key, label, kind, *extra in rows:
            r, c = divmod(row_index, 2)
            row_index += 1
            cell = tk.Frame(body, bg="#ffffff")
            cell.grid(row=r, column=c, sticky="w", padx=(0, 18), pady=5)
            tk.Label(cell, text=label, bg="#ffffff", font=("Microsoft YaHei UI", 9)).pack(anchor="w")
            initial_val = effective_session if key == "session_file" else data.get(key, "")
            var = tk.StringVar(value=str(initial_val if initial_val is not None else ""))
            if kind == "combo":
                widget = ttk.Combobox(cell, textvariable=var, values=extra[0], width=28, state="readonly")
                widget.pack(anchor="w")
            elif kind == "session":
                line = tk.Frame(cell, bg="#ffffff")
                line.pack(anchor="w")
                widget = tk.Entry(line, textvariable=var, width=23)
                widget.pack(side="left")
                tk.Button(line, text="浏览…", command=lambda v=var: self._browse_session(v),
                          relief="flat", bg="#e5e7eb", activebackground="#d1d5db",
                          font=("Microsoft YaHei UI", 9), padx=6).pack(side="left", padx=(4, 0))
            else:
                widget = tk.Entry(cell, textvariable=var, width=30)
                widget.pack(anchor="w")
            self.vars[key] = var

        # 密码单独占一行，掩码输入；编辑时留空表示保持原密码不变
        pw_cell = tk.Frame(body, bg="#ffffff")
        pw_cell.grid(row=(row_index + 1) // 2, column=0, columnspan=2, sticky="w", padx=(0, 18), pady=5)
        pw_label = "密码（留空表示保持已保存密码不变）" if has_saved_password else "密码（可空；留空则使用环境变量或会话文件）"
        tk.Label(pw_cell, text=pw_label, bg="#ffffff", font=("Microsoft YaHei UI", 9)).pack(anchor="w")
        self.password_var = tk.StringVar(value="")
        self.password_entry = tk.Entry(pw_cell, textvariable=self.password_var, width=30, show="●")
        self.password_entry.pack(anchor="w")
        if has_saved_password:
            tk.Label(pw_cell, text="已加密保存密码（仅显示掩码，不会明文显示或写入报告）", bg="#ffffff",
                     fg="#059669", font=("Microsoft YaHei UI", 8)).pack(anchor="w")

        self.enabled_var = tk.BooleanVar(value=bool(data.get("enabled", True)))
        self.docker_var = tk.BooleanVar(value=bool(data.get("check_docker", False)))
        self.hardware_var = tk.BooleanVar(value=bool(data.get("collect_hardware", True)))
        opts = tk.Frame(body, bg="#ffffff")
        opts.grid(row=(row_index + 1) // 2 + 1, column=0, columnspan=2, sticky="w", pady=(6, 0))
        tk.Checkbutton(opts, text="启用巡检", variable=self.enabled_var, bg="#ffffff",
                       activebackground="#ffffff").pack(side="left")
        tk.Checkbutton(opts, text="检查 Docker", variable=self.docker_var, bg="#ffffff",
                       activebackground="#ffffff").pack(side="left", padx=(16, 0))
        tk.Checkbutton(opts, text="采集资产/硬件信息", variable=self.hardware_var, bg="#ffffff",
                       activebackground="#ffffff").pack(side="left", padx=(16, 0))

        tip = tk.Label(body, text="带 * 为必填。类型 os：linux、huawei_vrp、h3c_comware、cisco_ios、ruijie_os、sangfor、\n"
                                  "nsfocus、dbappsecurity、hillstone、topsec、venustech、dptech（也兼容常见中文/英文别名）。\n"
                                  "密码仅以加密形式保存在本机配置文件，不会写入报告或日志；会话文件可选，支持 Xshell / MobaXterm / SecureCRT。\n"
                                  "序列号/资产标签/带外地址为可选手工字段，留空时自动采集（序列号需 root 或免密 sudo 才能读取部分硬件信息）。",
                       bg="#ffffff", fg="#6b7280", font=("Microsoft YaHei UI", 8), justify="left")
        tip.grid(row=(row_index + 1) // 2 + 2, column=0, columnspan=2, sticky="w", pady=(6, 0))

        btns = tk.Frame(body, bg="#ffffff")
        btns.grid(row=(row_index + 1) // 2 + 3, column=0, columnspan=2, sticky="e", pady=(12, 0))
        tk.Button(btns, text="取消", command=self.destroy, width=10, relief="flat",
                  bg="#e5e7eb", activebackground="#d1d5db").pack(side="right", padx=(8, 0))
        tk.Button(btns, text="保存", command=self._save, width=10, relief="flat",
                  bg="#1d4ed8", fg="#ffffff", activebackground="#1e40af", activeforeground="#ffffff").pack(side="right")

        self.bind("<Escape>", lambda _e: self.destroy())
        self.grab_set()
        self.focus_force()

    def _browse_session(self, var: tk.StringVar) -> None:
        path = filedialog.askopenfilename(
            parent=self, title="选择会话文件",
            filetypes=[("会话文件", "*.ini *.xsh *.xts *.mxtsessions"), ("所有文件", "*.*")],
        )
        if path:
            var.set(path)

    def _save(self) -> None:
        raw: dict[str, Any] = {}
        for key, var in self.vars.items():
            value = var.get().strip()
            if key in ("session_file", "serial", "asset_tag", "oob_address"):
                raw[key] = value  # 总是写出，便于清空原有会话文件/手工资产字段
                continue
            if value != "":
                raw[key] = value
        raw["enabled"] = bool(self.enabled_var.get())
        raw["check_docker"] = bool(self.docker_var.get())
        raw["collect_hardware"] = bool(self.hardware_var.get())
        raw["scrt_session"] = ""  # 会话文件统一由 session_file 表示
        raw["region"] = str(raw.get("region", "")).strip().upper()
        err = validate_region(raw["region"])
        if err:
            messagebox.showerror("保存失败", err, parent=self)
            return
        plain_password = self.password_var.get()
        if plain_password:
            try:
                raw["password_enc"] = encrypt_secret(plain_password)
            except Exception as exc:  # noqa: BLE001
                messagebox.showerror("保存失败", f"密码加密失败：{exc}", parent=self)
                return
            # 直接填写的密码优先于旧的环境变量配置，避免界面填了密码却被 .env 覆盖
            raw["password_env"] = ""
        elif self.initial.get("password_enc"):
            raw["password_enc"] = self.initial["password_enc"]
            if self.initial.get("password_env"):
                raw["password_env"] = self.initial["password_env"]
        elif self.initial.get("password_env"):
            raw["password_env"] = self.initial["password_env"]
        device = normalize_device(raw)
        errors = validate_device(device)
        if errors:
            messagebox.showerror("保存失败", "请修正以下问题：\n\n" + "\n".join(f"· {e}" for e in errors), parent=self)
            return
        try:
            self.on_save(device)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("保存失败", str(exc), parent=self)
            return
        self.result = device
        self.password_var.set("")
        self.destroy()


class SuppressionDialog(tk.Toplevel):
    """新增 / 编辑忽略项。"""

    def __init__(self, master: tk.Misc, title: str, target_values: list[str],
                 initial: dict[str, Any] | None,
                 on_save: Callable[[dict[str, Any]], None]) -> None:
        super().__init__(master)
        self.title(title)
        self.transient(master)
        self.resizable(False, False)
        self.configure(bg="#ffffff")
        self.on_save = on_save
        data = dict(initial or {})

        body = tk.Frame(self, bg="#ffffff", padx=18, pady=14)
        body.pack(fill="both", expand=True)
        tk.Label(body, text="对象（target_id）", bg="#ffffff", font=("Microsoft YaHei UI", 9)).grid(row=0, column=0, sticky="w")
        self.target_var = tk.StringVar(value=str(data.get("target_id", "*") or "*"))
        ttk.Combobox(body, textvariable=self.target_var, values=["*"] + target_values, width=42).grid(
            row=1, column=0, sticky="w", pady=(2, 8))

        tk.Label(body, text="规则（rule_id，可用 * 或前缀通配如 linux.disk.*）", bg="#ffffff",
                 font=("Microsoft YaHei UI", 9)).grid(row=2, column=0, sticky="w")
        self.rule_var = tk.StringVar(value=str(data.get("rule_id", "") or ""))
        ttk.Combobox(body, textvariable=self.rule_var, values=KNOWN_RULES, width=42).grid(
            row=3, column=0, sticky="w", pady=(2, 8))

        tk.Label(body, text="详情匹配（可选，例如 nginx.service）", bg="#ffffff",
                 font=("Microsoft YaHei UI", 9)).grid(row=4, column=0, sticky="w")
        self.match_var = tk.StringVar(value=str(data.get("match", "") or ""))
        tk.Entry(body, textvariable=self.match_var, width=44).grid(row=5, column=0, sticky="w", pady=(2, 8))

        tk.Label(body, text="忽略原因（建议写清确认人和日期）", bg="#ffffff",
                 font=("Microsoft YaHei UI", 9)).grid(row=6, column=0, sticky="w")
        self.reason_var = tk.StringVar(value=str(data.get("reason", "") or ""))
        tk.Entry(body, textvariable=self.reason_var, width=44).grid(row=7, column=0, sticky="w", pady=(2, 8))

        tk.Label(body, text="命中后不计入异常统计与健康状态，报告中单列“已忽略项”。",
                 bg="#ffffff", fg="#6b7280", font=("Microsoft YaHei UI", 8)).grid(
            row=8, column=0, sticky="w", pady=(2, 0))

        btns = tk.Frame(body, bg="#ffffff")
        btns.grid(row=9, column=0, sticky="e", pady=(12, 0))
        tk.Button(btns, text="取消", command=self.destroy, width=10, relief="flat",
                  bg="#e5e7eb", activebackground="#d1d5db").pack(side="right", padx=(8, 0))
        tk.Button(btns, text="保存", command=self._save, width=10, relief="flat",
                  bg="#1d4ed8", fg="#ffffff", activebackground="#1e40af", activeforeground="#ffffff").pack(side="right")

        self.bind("<Escape>", lambda _e: self.destroy())
        self.grab_set()
        self.focus_force()

    def _save(self) -> None:
        rule_id = self.rule_var.get().strip()
        if not rule_id:
            messagebox.showerror("保存失败", "规则 rule_id 不能为空。", parent=self)
            return
        entry = {
            "target_id": self.target_var.get().strip() or "*",
            "rule_id": rule_id,
            "match": self.match_var.get().strip(),
            "reason": self.reason_var.get().strip(),
        }
        try:
            self.on_save(entry)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("保存失败", str(exc), parent=self)
            return
        self.destroy()
