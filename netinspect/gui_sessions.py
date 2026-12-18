"""一键读取会话文件对话框：勾选 Xshell / MobaXterm / SecureCRT 并导入为巡检资产（Xshell 支持 7 及以上版本）。"""
from __future__ import annotations

import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Any, Callable

from .config import load_inventory
from .overlay import validate_region
from .session_import import CLIENTS, CLIENT_LABELS, apply_session_import, infer_session_kind, scan_sessions
from .vendors import SUPPORTED_OS, normalize_os, os_short

_ROLE_LABELS = {"server": "服务器", "firewall": "防火墙", "switch": "交换机", "router": "路由器"}


def _role_label(role: str) -> str:
    return _ROLE_LABELS.get(str(role or "").strip().lower(), str(role or ""))

_ROLES = ["server", "firewall", "switch", "router"]


class SessionImportDialog(tk.Toplevel):
    def __init__(self, master: tk.Misc, inventory_path: str | Path,
                 on_imported: Callable[[dict[str, Any]], None] | None = None,
                 initial_clients: list[str] | None = None) -> None:
        super().__init__(master)
        self.inventory_path = Path(inventory_path)
        self.on_imported = on_imported
        self._busy = False
        self._import_q: "queue.Queue[tuple]" = queue.Queue()
        self.title("一键读取会话文件（Xshell / MobaXterm / SecureCRT）")
        self.configure(bg="#ffffff")
        self.resizable(True, True)
        parent = master.winfo_toplevel() if master is not None else None
        if parent is not None and parent is not self:
            self.transient(parent)

        try:
            inv = load_inventory(self.inventory_path)
            regions = list(inv.regions) or ["HQ"]
        except Exception:  # noqa: BLE001
            regions = ["HQ"]

        self.client_vars: dict[str, tk.BooleanVar] = {}
        checked = set(initial_clients or CLIENTS)
        self.sessions: list[dict[str, Any]] = []
        self.checked: list[bool] = []
        self._scan_info: dict[str, Any] = {}

        # 顶部说明
        tk.Label(self, text="一键读取会话文件并导入巡检资产", bg="#ffffff",
                 font=("Microsoft YaHei UI", 12, "bold")).pack(anchor="w", padx=16, pady=(14, 2))
        tk.Label(self, text="勾选要读取的巡检客户端（可多选），自动读取本机保存的会话；"
                            "仅读取主机、端口、用户名与会话文件路径，不解密也不显示密码。",
                 bg="#ffffff", fg="#6b7280", font=("Microsoft YaHei UI", 9), justify="left",
                 anchor="w").pack(fill="x", padx=16)

        # 客户端勾选
        clients_frame = tk.Frame(self, bg="#ffffff")
        clients_frame.pack(fill="x", padx=16, pady=(10, 2))
        tk.Label(clients_frame, text="巡检客户端：", bg="#ffffff",
                 font=("Microsoft YaHei UI", 9, "bold")).pack(side="left")
        for client in CLIENTS:
            var = tk.BooleanVar(value=(client in checked))
            self.client_vars[client] = var
            tk.Checkbutton(clients_frame, text=CLIENT_LABELS[client], variable=var, command=self._scan,
                           bg="#ffffff", activebackground="#ffffff",
                           font=("Microsoft YaHei UI", 9)).pack(side="left", padx=(6, 2))
        tk.Button(clients_frame, text="重新读取", command=self._scan, relief="flat",
                  bg="#1d4ed8", fg="#ffffff", activebackground="#1e40af", activeforeground="#ffffff",
                  padx=10, pady=2, font=("Microsoft YaHei UI", 9)).pack(side="left", padx=(12, 0))

        self.client_status = tk.Label(self, text="", bg="#ffffff", fg="#4b5563",
                                      font=("Microsoft YaHei UI", 8), justify="left", anchor="w", wraplength=900)
        self.client_status.pack(fill="x", padx=16, pady=(2, 4))

        # 导入参数
        opts = tk.Frame(self, bg="#ffffff")
        opts.pack(fill="x", padx=16, pady=(2, 6))
        tk.Label(opts, text="默认区域：", bg="#ffffff", font=("Microsoft YaHei UI", 9)).pack(side="left")
        self.region_var = tk.StringVar(value=regions[0])
        ttk.Combobox(opts, textvariable=self.region_var, values=regions, width=12).pack(side="left", padx=(2, 12))
        tk.Label(opts, text="类型（os）：", bg="#ffffff", font=("Microsoft YaHei UI", 9)).pack(side="left")
        self.os_var = tk.StringVar(value="linux")
        os_combo = ttk.Combobox(opts, textvariable=self.os_var, values=list(SUPPORTED_OS), width=15, state="readonly")
        os_combo.pack(side="left", padx=(2, 12))
        tk.Label(opts, text="角色：", bg="#ffffff", font=("Microsoft YaHei UI", 9)).pack(side="left")
        self.role_var = tk.StringVar(value="server")
        role_combo = ttk.Combobox(opts, textvariable=self.role_var, values=_ROLES, width=10, state="readonly")
        role_combo.pack(side="left", padx=(2, 6))
        tk.Label(self, text="导入后可在“资产管理”中修改名称、区域、类型、角色；会话名称/路径含 FW/防火墙/Switch/交换机 等时自动识别为网络设备，"
                            "SSH 端口从各客户端会话配置读取（如非 22 端口）；服务器会话沿用上方默认类型。",
                 bg="#ffffff", fg="#6b7280", font=("Microsoft YaHei UI", 8), anchor="w", justify="left").pack(
            fill="x", padx=16, pady=(0, 3))
        self.opt_hint = self.winfo_children()[-1]

        def _refresh_suggested() -> None:
            for iid in self.tree.get_children():
                try:
                    self.tree.item(iid, values=self._row_values(int(iid)))
                except Exception:  # noqa: BLE001
                    pass

        def _os_changed(_event=None) -> None:  # noqa: ANN001
            if self.os_var.get() != "linux" and self.role_var.get() == "server":
                self.role_var.set("switch")
            elif self.os_var.get() == "linux":
                self.role_var.set("server")
            _refresh_suggested()

        os_combo.bind("<<ComboboxSelected>>", _os_changed)
        role_combo.bind("<<ComboboxSelected>>", lambda _e: _refresh_suggested())
        self.bind("<Configure>", lambda e: (self.opt_hint.configure(wraplength=max(300, e.width - 40))
                                            if hasattr(self, "opt_hint") else None))

        # 会话列表
        body = tk.Frame(self, bg="#ffffff")
        body.pack(fill="both", expand=True, padx=16, pady=(2, 4))
        cols = ("sel", "client", "name", "host", "port", "user", "password", "suggested")
        self.tree = ttk.Treeview(body, columns=cols, show="headings", selectmode="browse", height=13)
        headings = {"sel": "选择", "client": "客户端", "name": "会话名称", "host": "主机地址",
                    "port": "端口", "user": "用户名", "password": "密码", "suggested": "导入类型（自动识别）"}
        widths = {"sel": 44, "client": 86, "name": 185, "host": 125, "port": 46, "user": 92,
                  "password": 58, "suggested": 128}
        for cid in cols:
            self.tree.heading(cid, text=headings[cid])
            self.tree.column(cid, width=widths[cid], anchor="center" if cid in ("sel", "port", "password", "suggested") else "w")
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<Button-1>", self._on_click)
        self.tree.bind("<space>", self._on_space)

        # 选择辅助 + 提示
        sel_row = tk.Frame(self, bg="#ffffff")
        sel_row.pack(fill="x", padx=16, pady=(0, 2))
        tk.Button(sel_row, text="全选", command=lambda: self._toggle_all(True), relief="flat",
                  bg="#e5e7eb", activebackground="#d1d5db", padx=8, font=("Microsoft YaHei UI", 8)).pack(side="left")
        tk.Button(sel_row, text="全不选", command=lambda: self._toggle_all(False), relief="flat",
                  bg="#e5e7eb", activebackground="#d1d5db", padx=8, font=("Microsoft YaHei UI", 8)).pack(side="left", padx=(6, 10))
        tk.Label(sel_row, text="点击列表中的行或按空格可切换是否导入该会话。", bg="#ffffff",
                 fg="#6b7280", font=("Microsoft YaHei UI", 8)).pack(side="left")

        # 底部状态与按钮（先按 bottom 放置，保证不被裁切）
        btns = tk.Frame(self, bg="#ffffff")
        btns.pack(side="bottom", fill="x", padx=16, pady=(4, 12))
        self.status_var = tk.StringVar(value="正在读取所选客户端的会话文件…")
        tk.Label(self, textvariable=self.status_var, bg="#ffffff", fg="#374151",
                 font=("Microsoft YaHei UI", 9), anchor="w", justify="left", wraplength=900).pack(
            side="bottom", fill="x", padx=16, pady=(2, 0))
        tk.Button(btns, text="关闭", command=self.destroy, relief="flat", bg="#e5e7eb",
                  activebackground="#d1d5db", padx=14, pady=5, font=("Microsoft YaHei UI", 9)).pack(side="right")
        self.import_button = tk.Button(btns, text="导入选中会话", command=self._import, relief="flat",
                                       bg="#1d4ed8", fg="#ffffff", activebackground="#1e40af",
                                       activeforeground="#ffffff", padx=16, pady=5,
                                       font=("Microsoft YaHei UI", 9, "bold"))
        self.import_button.pack(side="right", padx=(0, 8))

        self.protocol("WM_DELETE_WINDOW", self.destroy)
        self._center(980, 680)
        self.after(120, self._scan)
        self.after(60, self._poll_import_queue)

    def _poll_import_queue(self) -> None:
        """主线程轮询后台导入结果（导入写盘放到后台线程，避免窗口白屏卡顿）。"""
        try:
            while True:
                kind, payload = self._import_q.get_nowait()
                self._on_import_done(kind, payload)
        except queue.Empty:
            pass
        except Exception:  # noqa: BLE001
            pass
        try:
            if self.winfo_exists():
                self.after(60, self._poll_import_queue)
        except Exception:  # noqa: BLE001
            pass

    def _on_import_done(self, kind: str, payload: Any) -> None:  # noqa: ANN401
        self._busy = False
        try:
            if not self.winfo_exists():
                return
            self.import_button.configure(state="normal", text="导入选中会话")
        except Exception:  # noqa: BLE001
            return
        if kind != "ok":
            self.status_var.set("导入会话失败，请查看提示。")
            messagebox.showerror("导入会话", f"写入资产失败：{payload}", parent=self)
            return
        result = payload
        msg = f"已导入会话：新增 {result['created']} 台资产，更新/绑定已有资产 {result['updated']} 台。"
        if result.get("skipped"):
            msg += f"\n\n跳过 {len(result['skipped'])} 条：\n" + "\n".join(result["skipped"][:10])
        if result["created"] or result["updated"]:
            msg += "\n\n导入的资产已写入本地覆盖清单（config/inventory.local.yaml），可在“资产管理”中继续编辑类型、区域、角色或手动填写密码替换会话文件。"
        self.status_var.set(f"导入完成：新增 {result['created']} 台，更新/绑定 {result['updated']} 台。")
        messagebox.showinfo("导入会话", msg, parent=self)
        if result["created"] or result["updated"]:
            try:
                self.destroy()
            except Exception:  # noqa: BLE001
                pass
            if self.on_imported is not None:
                self.on_imported(result)

    def _center(self, w: int, h: int) -> None:
        self.update_idletasks()
        parent = self.master.winfo_toplevel() if self.master is not None else None
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        try:
            if parent is not None and parent.winfo_viewable() and parent.winfo_width() > 1:
                px, py = parent.winfo_rootx(), parent.winfo_rooty()
                pw, ph = parent.winfo_width(), parent.winfo_height()
            else:
                px, py, pw, ph = 0, 0, sw, sh
        except Exception:  # noqa: BLE001
            px, py, pw, ph = 0, 0, sw, sh
        w = min(w, max(720, sw - 60))
        h = min(h, max(480, sh - 100))
        x = max(0, min(px + (pw - w) // 2, sw - w))
        y = max(0, min(py + (ph - h) // 2, sh - h - 60))
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.minsize(min(820, w), min(520, h))

    def _selected_clients(self) -> list[str]:
        return [c for c in CLIENTS if self.client_vars[c].get()]

    def _scan(self) -> None:
        clients = self._selected_clients()
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self.sessions = []
        self.checked = []
        if not clients:
            self.client_status.configure(text="尚未勾选任何巡检客户端，请至少勾选一个。", fg="#b91c1c")
            self.status_var.set("未勾选客户端。")
            return
        try:
            info = scan_sessions(clients)
        except Exception as exc:  # noqa: BLE001
            self.client_status.configure(text=f"读取会话文件失败：{exc}", fg="#b91c1c")
            self.status_var.set("读取失败。")
            return
        self._scan_info = info
        self.sessions = list(info.get("sessions") or [])
        self.checked = [True] * len(self.sessions)
        lines = []
        for c in clients:
            st = (info.get("status") or {}).get(c) or {}
            cnt = st.get("count", 0)
            lines.append(f"{CLIENT_LABELS[c]}：{st.get('message', '')}（SSH 会话 {cnt} 个）")
        extra = f"；解析告警 {len(info.get('errors') or [])} 条" if info.get("errors") else ""
        self.client_status.configure(text="\n".join(lines) + extra, fg="#4b5563")
        for idx, s in enumerate(self.sessions):
            self.tree.insert("", "end", iid=str(idx), values=self._row_values(idx))
        if self.sessions:
            self.status_var.set(f"共读取 {len(self.sessions)} 个 SSH 会话，已全部勾选；可点击行取消不需要的会话，"
                                f"然后点击“导入选中会话”。")
        else:
            self.status_var.set("所选客户端中未读取到 SSH 会话；请确认客户端已安装并保存过会话，或手动选择资产导入。")

    def _suggested_label(self, s: dict[str, Any]) -> str:
        inf_os, inf_role = infer_session_kind(s)
        if inf_os:
            return f"{os_short(inf_os)}/{_role_label(inf_role or 'switch')}"
        cur_os = normalize_os(self.os_var.get()) or "linux"
        cur_role = self.role_var.get().strip() or ("server" if cur_os == "linux" else "switch")
        return f"默认 {os_short(cur_os)}/{_role_label(cur_role)}"

    def _row_values(self, idx: int) -> tuple:
        s = self.sessions[idx]
        return (
            "☑" if self.checked[idx] else "☐",
            s.get("client_label", ""),
            s.get("name", ""),
            s.get("host", ""),
            s.get("port", 22),
            s.get("username", "") or "—",
            "已保存" if s.get("has_password") else "未保存",
            self._suggested_label(s),
        )

    def _toggle(self, idx: int) -> None:
        if 0 <= idx < len(self.checked):
            self.checked[idx] = not self.checked[idx]
            iid = str(idx)
            if self.tree.exists(iid):
                self.tree.item(iid, values=self._row_values(idx))
            self._update_status()

    def _on_click(self, event) -> None:  # noqa: ANN001
        iid = self.tree.identify_row(event.y)
        if iid:
            self._toggle(int(iid))
            return "break"
        return None

    def _on_space(self, _event) -> str:
        sel = self.tree.selection()
        if sel:
            self._toggle(int(sel[0]))
        elif self.sessions:
            self._toggle(0)
        return "break"

    def _toggle_all(self, flag: bool) -> None:
        self.checked = [flag] * len(self.sessions)
        for idx in range(len(self.sessions)):
            iid = str(idx)
            if self.tree.exists(iid):
                self.tree.item(iid, values=self._row_values(idx))
        self._update_status()

    def _update_status(self) -> None:
        n = sum(1 for x in self.checked if x)
        if self.sessions:
            self.status_var.set(f"共读取 {len(self.sessions)} 个 SSH 会话，已勾选 {n} 个；点击“导入选中会话”写入本地覆盖清单。")

    def _import(self) -> None:
        if self._busy:
            return
        chosen = [s for s, ok in zip(self.sessions, self.checked) if ok]
        if not chosen:
            messagebox.showinfo("导入会话", "请至少勾选一个要导入的会话（或先点击“重新读取”）。", parent=self)
            return
        region = self.region_var.get().strip().upper()
        err = validate_region(region)
        if err:
            messagebox.showerror("导入会话", err, parent=self)
            return
        os_name = normalize_os(self.os_var.get()) or "linux"
        role = self.role_var.get().strip() or ("server" if os_name == "linux" else "switch")
        self._busy = True
        try:
            self.import_button.configure(state="disabled", text="正在导入…")
        except Exception:  # noqa: BLE001
            pass
        self.status_var.set(f"正在后台导入 {len(chosen)} 个会话，请稍候…（界面仍可正常操作）")
        inventory_path = self.inventory_path

        def worker() -> None:
            try:
                result = apply_session_import(inventory_path, chosen, region=region, os_name=os_name, role=role)
                self._import_q.put(("ok", result))
            except Exception as exc:  # noqa: BLE001
                self._import_q.put(("error", f"{type(exc).__name__}: {exc}"))

        threading.Thread(target=worker, daemon=True).start()
