"""图形界面的资产管理 / 忽略项管理页。"""
from __future__ import annotations

import dataclasses
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from .config import load_inventory
from .gui_forms import DeviceDialog, SuppressionDialog
from .overlay import (
    add_region,
    add_suppression,
    base_device_ids,
    base_suppressions,
    delete_device,
    import_devices,
    load_overlay,
    local_path,
    normalize_device,
    normalize_region,
    remove_region,
    remove_suppression,
    restore_device,
    save_overlay,
    upsert_device,
    validate_device,
    validate_region,
)
from .vendors import os_label


def device_model_display(model: object, os_name: object) -> str:
    """“型号/系统”列显示：优先显示型号；会话导入等未填写型号时回退显示设备类型/系统名称。"""
    text = str(model or "").strip()
    return text or os_label(os_name)


class AssetTab(ttk.Frame):
    def __init__(self, master: tk.Misc, app) -> None:  # noqa: ANN001
        super().__init__(master, padding=10)
        self.app = app
        self.base_ids: set[str] = set()
        self.devices: dict[str, Any] = {}

        toolbar = tk.Frame(self, bg="#f4f6fa")
        toolbar.pack(fill="x")
        for text, cmd in (
            ("＋ 新增资产", self.add_device),
            ("编辑选中", self.edit_device),
            ("一键读取会话…", self.import_from_sessions),
            ("导入资产…", self.import_from_file),
            ("批量删除", self.delete_selected),
            ("恢复删除", self.restore_selected),
            ("管理区域…", self.manage_regions),
            ("启用 / 停用", self.toggle_enabled),
            ("刷新", self.refresh),
        ):
            tk.Button(toolbar, text=text, command=cmd, relief="flat", bg="#ffffff", fg="#1f2937",
                      activebackground="#e5e7eb", padx=10, pady=5,
                      highlightbackground="#d1d5db", highlightthickness=1).pack(side="left", padx=(0, 6))

        opts = tk.Frame(self, bg="#f4f6fa")
        opts.pack(fill="x", pady=(6, 6))
        self.show_deleted = tk.BooleanVar(value=False)
        tk.Checkbutton(opts, text="显示已删除资产", variable=self.show_deleted, command=self.refresh,
                       bg="#f4f6fa", activebackground="#f4f6fa").pack(side="left")
        tk.Label(opts, text="双击可编辑；按住 Ctrl / Shift 可多选后批量删除；密码以加密方式保存在本机（仅显示掩码），不会明文显示或写入报告。",
                 bg="#f4f6fa", fg="#6b7280", font=("Microsoft YaHei UI", 8)).pack(side="left", padx=(12, 0))

        body = tk.Frame(self, bg="#ffffff")
        body.pack(fill="both", expand=True)
        cols = ("id", "name", "region", "os", "host", "user", "model", "enabled", "source")
        self.tree = ttk.Treeview(body, columns=cols, show="headings", selectmode="extended")
        widths = {"id": 150, "name": 165, "region": 50, "os": 95, "host": 120,
                  "user": 90, "model": 150, "enabled": 55, "source": 70}
        labels = {"id": "ID", "name": "名称", "region": "区域", "os": "类型", "host": "地址",
                  "user": "用户", "model": "型号 / 系统", "enabled": "启用", "source": "来源"}
        for cid in cols:
            self.tree.heading(cid, text=labels[cid])
            self.tree.column(cid, width=widths[cid], anchor="w" if cid in ("name", "model", "host") else "center")
        self.tree.tag_configure("deleted", foreground="#9ca3af")
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<Double-1>", lambda _e: self.edit_device())

        self.status = tk.Label(self, text="", bg="#f4f6fa", fg="#6b7280",
                               font=("Microsoft YaHei UI", 8), anchor="w")
        self.status.pack(fill="x", pady=(6, 0))
        self.refresh()

    # ------------------------------------------------------------------
    def refresh(self) -> None:
        try:
            inv = load_inventory(self.app.inventory_path)
        except Exception as exc:  # noqa: BLE001
            self.status.configure(text=f"读取资产清单失败：{exc}")
            return
        overlay = load_overlay(local_path(self.app.inventory_path))
        self.base_ids = base_device_ids(self.app.inventory_path)
        self.devices = {d.id: d for d in inv.devices}
        for item in self.tree.get_children():
            self.tree.delete(item)
        for d in inv.devices:
            self.tree.insert("", "end", values=(
                d.id, d.name, d.region, d.os, d.host, d.username, device_model_display(d.model, d.os),
                "是" if d.enabled else "否", "本地" if d.id not in self.base_ids else "基础",
            ))
        if self.show_deleted.get():
            for did in overlay.get("deleted_devices") or []:
                did = str(did)
                if did in self.base_ids:
                    self.tree.insert("", "end", values=(did, "（已删除）", "", "", "", "", "", "否", "已删除"),
                                     tags=("deleted",))
        self.status.configure(text=f"共 {len(inv.devices)} 台启用/停用资产（基础清单 + 本地覆盖）。"
                                   f"本地覆盖文件：{local_path(self.app.inventory_path)}")

    def _selected(self) -> tuple[str, str] | None:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先在列表中选择一台资产。")
            return None
        vals = self.tree.item(sel[0], "values")
        return str(vals[0]), str(vals[-1])

    def _save(self, overlay: dict[str, Any]) -> None:
        save_overlay(local_path(self.app.inventory_path), overlay)
        self.refresh()
        self.app.on_inventory_changed()

    def _region_values(self) -> list[str]:
        try:
            return list(load_inventory(self.app.inventory_path).regions)
        except Exception:  # noqa: BLE001
            return []

    def add_device(self) -> None:
        regions = self._region_values()

        def save(dev: dict[str, Any]) -> None:
            overlay = load_overlay(local_path(self.app.inventory_path))
            upsert_device(overlay, dev)
            self._save(overlay)
            self.app.log_line(f"已新增资产：{dev.get('id')} {dev.get('name')}")

        DeviceDialog(self, "新增资产", {"region": regions[0] if regions else "HQ", "os": "linux", "role": "server", "port": 22},
                     save, regions=regions)

    def edit_device(self) -> None:
        picked = self._selected()
        if not picked:
            return
        did, source = picked
        if source == "已删除":
            messagebox.showinfo("提示", "该资产已删除，请先点击“恢复删除”。")
            return
        dev = self.devices.get(did)
        if dev is None:
            return
        initial = dataclasses.asdict(dev)
        initial["tags"] = ", ".join(initial.get("tags") or [])
        initial["monitored_interfaces"] = ", ".join(initial.get("monitored_interfaces") or [])

        def save(new_dev: dict[str, Any]) -> None:
            if new_dev["id"] != did:
                overlay = load_overlay(local_path(self.app.inventory_path))
                delete_device(overlay, did, is_base=did in self.base_ids)
                save_overlay(local_path(self.app.inventory_path), overlay)
            overlay = load_overlay(local_path(self.app.inventory_path))
            upsert_device(overlay, new_dev)
            self._save(overlay)
            self.app.log_line(f"已保存资产：{new_dev.get('id')} {new_dev.get('name')}")

        DeviceDialog(self, f"编辑资产 · {dev.name}", initial, save, regions=self._region_values())

    def manage_regions(self) -> None:
        """管理巡检区域：可自建区域，删除无资产的自定义/空区域。"""
        self._regions_snapshot: list[str] = []
        try:
            load_inventory(self.app.inventory_path)
            load_overlay(local_path(self.app.inventory_path))
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("管理区域", f"读取资产或本地配置失败：{exc}")
            return

        win = tk.Toplevel(self)
        win.title("管理巡检区域")
        win.configure(bg="#ffffff")
        win.transient(self)
        win.resizable(True, True)

        tk.Label(win, text="自建巡检区域（区域代码将显示在首页区域勾选中）", bg="#ffffff",
                 font=("Microsoft YaHei UI", 10, "bold")).pack(anchor="w", padx=14, pady=(12, 4))
        desc_label = tk.Label(win, text="区域代码支持字母、数字、汉字、-、_，最长 16 位；删除区域前需先移走或删除该区域下的资产。",
                              bg="#ffffff", fg="#6b7280", font=("Microsoft YaHei UI", 8),
                              wraplength=440, justify="left", anchor="w")
        desc_label.pack(anchor="w", fill="x", padx=14)

        # 先按 bottom 放置底部按钮、提示与输入行，再让列表区域填充剩余空间：
        # 这样在高 DPI 缩放或窗口较矮时底部按钮不会被裁切，窗口也可自由拉伸。
        btns = tk.Frame(win, bg="#ffffff")
        btns.pack(side="bottom", fill="x", padx=14, pady=(4, 12))
        tip_var = tk.StringVar(value="")
        tip_label = tk.Label(win, textvariable=tip_var, bg="#ffffff", fg="#059669",
                             font=("Microsoft YaHei UI", 9), wraplength=440, justify="left", anchor="w")
        tip_label.pack(side="bottom", anchor="w", fill="x", padx=14)

        entry_row = tk.Frame(win, bg="#ffffff")
        entry_row.pack(side="bottom", fill="x", padx=14, pady=(6, 6))
        tk.Label(entry_row, text="新增区域：", bg="#ffffff", font=("Microsoft YaHei UI", 9)).pack(side="left")
        new_var = tk.StringVar()
        new_entry = tk.Entry(entry_row, textvariable=new_var, width=16)
        new_entry.pack(side="left", padx=(4, 6))

        tree_frame = tk.Frame(win, bg="#ffffff")
        tree_frame.pack(fill="both", expand=True, padx=14, pady=(8, 2))
        tree = ttk.Treeview(tree_frame, columns=("region", "count"), show="headings", selectmode="browse", height=5)
        tree.heading("region", text="区域代码")
        tree.heading("count", text="资产台数（含停用）")
        tree.column("region", width=180, anchor="center")
        tree.column("count", width=160, anchor="center")
        tree_scroll = ttk.Scrollbar(tree_frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=tree_scroll.set)
        tree_scroll.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)

        def rebuild() -> None:
            for iid in tree.get_children():
                tree.delete(iid)
            try:
                inv = load_inventory(self.app.inventory_path)
            except Exception as exc:  # noqa: BLE001
                tip_var.set(f"读取资产清单失败：{exc}")
                return
            self._regions_snapshot = list(inv.regions)
            for code in inv.regions:
                n = sum(1 for d in inv.devices if d.region.upper() == code.upper())
                tree.insert("", "end", values=(code, n))

        def apply_overlay(ov: dict[str, Any], message: str) -> None:
            save_overlay(local_path(self.app.inventory_path), ov)
            self.refresh()
            self.app.on_inventory_changed()
            self.app.log_line(message)
            tip_label.configure(fg="#059669")
            tip_var.set(message)
            rebuild()

        def add() -> None:
            code = new_var.get().strip()
            err = validate_region(code)
            if err:
                tip_label.configure(fg="#dc2626")
                tip_var.set(err)
                return
            clean = normalize_region(code)
            if clean in self._regions_snapshot:
                tip_label.configure(fg="#dc2626")
                tip_var.set(f"区域 {clean} 已存在。")
                return
            overlay = load_overlay(local_path(self.app.inventory_path))
            try:
                clean = add_region(overlay, clean)
            except ValueError as exc:
                tip_label.configure(fg="#dc2626")
                tip_var.set(str(exc))
                return
            new_var.set("")
            apply_overlay(overlay, f"已新增巡检区域：{clean}")

        def delete() -> None:
            sel = tree.selection()
            if not sel:
                tip_label.configure(fg="#dc2626")
                tip_var.set("请先选择要删除的区域。")
                return
            code = normalize_region(str(tree.item(sel[0], "values")[0]))
            n = int(tree.item(sel[0], "values")[1])
            if n > 0:
                tip_label.configure(fg="#dc2626")
                tip_var.set(f"区域 {code} 下仍有 {n} 台资产，请先在资产管理中把资产改到其他区域或删除后再删除区域。")
                return
            if not messagebox.askyesno("删除区域", f"确定删除巡检区域 {code} 吗？", parent=win):
                return
            overlay = load_overlay(local_path(self.app.inventory_path))
            remove_region(overlay, code)
            apply_overlay(overlay, f"已删除巡检区域：{code}")

        tk.Button(entry_row, text="添加区域", command=add, relief="flat", bg="#1d4ed8", fg="#ffffff",
                  activebackground="#1e40af", activeforeground="#ffffff", padx=10, pady=3).pack(side="left")
        tk.Button(btns, text="删除选中区域", command=delete, relief="flat", bg="#fee2e2", fg="#b91c1c",
                  activebackground="#fecaca", padx=10, pady=4).pack(side="left")
        tk.Button(btns, text="关闭", command=win.destroy, relief="flat", bg="#e5e7eb",
                  activebackground="#d1d5db", padx=14, pady=4).pack(side="right")

        def _on_resize(event) -> None:  # noqa: ANN001
            if event.widget is not win:
                return
            wrap = max(220, event.width - 36)
            desc_label.configure(wraplength=wrap)
            tip_label.configure(wraplength=wrap)

        win.bind("<Configure>", _on_resize)
        win.bind("<Return>", lambda _e: add())
        rebuild()

        # 按内容实际所需高度自适应（兼容不同 DPI 缩放），并限制在屏幕范围内
        win.update_idletasks()
        req_w = max(480, win.winfo_reqwidth())
        req_h = win.winfo_reqheight()
        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        w = min(req_w, max(360, sw - 60))
        h = min(req_h + 12, max(260, sh - 100))
        parent = self.winfo_toplevel()
        try:
            px, py = parent.winfo_rootx(), parent.winfo_rooty()
            pw, ph = parent.winfo_width(), parent.winfo_height()
            if pw <= 1 or ph <= 1:
                px, py, pw, ph = 0, 0, sw, sh
        except Exception:  # noqa: BLE001
            px, py, pw, ph = 0, 0, sw, sh
        x = max(0, min(px + (pw - w) // 2, sw - w))
        y = max(0, min(py + (ph - h) // 2, sh - h - 80))
        win.geometry(f"{w}x{h}+{x}+{y}")
        win.minsize(min(420, w), min(300, h))
        win.grab_set()
        win.after(50, new_entry.focus_set)

    def delete_selected(self) -> None:
        """批量删除选中资产（Treeview 支持 Ctrl / Shift 多选；单条也可用）。"""
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先在列表中选择要删除的资产（按住 Ctrl / Shift 可多选）。")
            return
        picked: list[tuple[str, str, str]] = []
        for iid in sel:
            vals = self.tree.item(iid, "values")
            if not vals:
                continue
            did, source = str(vals[0]), str(vals[-1])
            if source == "已删除":
                continue
            dev = self.devices.get(did)
            picked.append((did, source, dev.name if dev else did))
        if not picked:
            messagebox.showinfo("提示", "选中的资产已在删除列表中。")
            return
        if len(picked) == 1:
            did, _source, name = picked[0]
            title = "删除资产"
            question = f"确定删除资产“{name}”吗？\n\n基础清单中的资产会写入本地覆盖的删除列表，不会修改基础文件。"
        else:
            title = "批量删除资产"
            names = "\n".join(f"· {name}（{did}）" for did, _source, name in picked[:12])
            more = f"\n… 以及另外 {len(picked) - 12} 台" if len(picked) > 12 else ""
            question = (f"确定删除选中的 {len(picked)} 台资产吗？\n\n{names}{more}\n\n"
                        "基础清单中的资产会写入本地覆盖的删除列表（可在“显示已删除资产”中恢复），不会修改基础文件；"
                        "本地新增的资产会从覆盖层移除。")
        if not messagebox.askyesno(title, question):
            return
        overlay = load_overlay(local_path(self.app.inventory_path))
        for did, _source, _name in picked:
            delete_device(overlay, did, is_base=did in self.base_ids)
        self._save(overlay)
        if len(picked) == 1:
            self.app.log_line(f"已删除资产：{picked[0][0]} {picked[0][2]}")
        else:
            self.app.log_line("已批量删除资产：" + ", ".join(f"{did} {name}" for did, _s, name in picked))

    def toggle_enabled(self) -> None:
        picked = self._selected()
        if not picked:
            return
        did, source = picked
        if source == "已删除":
            return
        dev = self.devices.get(did)
        if dev is None:
            return
        overlay = load_overlay(local_path(self.app.inventory_path))
        upsert_device(overlay, {"id": did, "enabled": not dev.enabled})
        self._save(overlay)
        self.app.log_line(f"资产 {did} 已{'停用' if dev.enabled else '启用'}")

    def restore_selected(self) -> None:
        picked = self._selected()
        if not picked:
            return
        did, source = picked
        if source != "已删除":
            messagebox.showinfo("提示", "请勾选“显示已删除资产”后选择要恢复的资产。")
            return
        overlay = load_overlay(local_path(self.app.inventory_path))
        restore_device(overlay, did)
        self._save(overlay)
        self.app.log_line(f"已恢复资产：{did}")

    def import_from_file(self) -> None:
        path = filedialog.askopenfilename(
            title="导入资产（CSV 或 YAML）",
            filetypes=[("资产文件", "*.csv *.yaml *.yml"), ("CSV", "*.csv"), ("YAML", "*.yaml *.yml"), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            items = import_devices(path)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("导入失败", str(exc))
            return
        if not items:
            messagebox.showinfo("导入资产", "文件中没有可导入的设备。")
            return
        overlay = load_overlay(local_path(self.app.inventory_path))
        errors: list[str] = []
        ok = 0
        for raw in items:
            dev = normalize_device(raw)
            errs = validate_device(dev)
            if errs:
                errors.append(f"{dev.get('id') or '?'}: {'；'.join(errs)}")
                continue
            upsert_device(overlay, dev)
            ok += 1
        if ok:
            self._save(overlay)
            self.app.log_line(f"已从 {Path(path).name} 导入/更新 {ok} 台资产")
        msg = f"成功导入/更新 {ok} 台资产。"
        if errors:
            msg += f"\n\n跳过 {len(errors)} 条：\n" + "\n".join(errors[:12])
        messagebox.showinfo("导入资产", msg)

    def import_from_sessions(self) -> None:
        """一键读取本机会话文件（Xshell / MobaXterm / SecureCRT）并按勾选导入资产。"""
        from .gui_sessions import SessionImportDialog

        def on_imported(result: dict[str, Any]) -> None:
            self.refresh()
            self.app.on_inventory_changed()
            self.app.log_line(f"一键读取会话：新增 {result['created']} 台资产，更新/绑定 {result['updated']} 台"
                              + (f"，跳过 {len(result['skipped'])} 条" if result.get("skipped") else ""))

        SessionImportDialog(self, self.app.inventory_path, on_imported=on_imported)


class SuppressionTab(ttk.Frame):
    def __init__(self, master: tk.Misc, app) -> None:  # noqa: ANN001
        super().__init__(master, padding=10)
        self.app = app
        self.entries: list[dict[str, Any]] = []

        toolbar = tk.Frame(self, bg="#f4f6fa")
        toolbar.pack(fill="x")
        for text, cmd in (
            ("＋ 新增忽略项", self.add_entry),
            ("编辑选中", self.edit_selected),
            ("删除选中", self.delete_selected),
            ("刷新", self.refresh),
        ):
            tk.Button(toolbar, text=text, command=cmd, relief="flat", bg="#ffffff", fg="#1f2937",
                      activebackground="#e5e7eb", padx=10, pady=5,
                      highlightbackground="#d1d5db", highlightthickness=1).pack(side="left", padx=(0, 6))
        tk.Label(self, text="命中忽略项后不计入异常统计与健康状态，报告中会单列“已忽略项”。"
                            "规则支持 * 或前缀通配（如 linux.disk.*）。",
                 bg="#f4f6fa", fg="#6b7280", font=("Microsoft YaHei UI", 8), anchor="w").pack(fill="x", pady=(6, 6))

        body = tk.Frame(self, bg="#ffffff")
        body.pack(fill="both", expand=True)
        cols = ("target", "rule", "match", "reason", "source")
        self.tree = ttk.Treeview(body, columns=cols, show="headings", selectmode="browse")
        labels = {"target": "对象（target_id）", "rule": "规则（rule_id）", "match": "详情匹配",
                  "reason": "忽略原因", "source": "来源"}
        widths = {"target": 150, "rule": 220, "match": 170, "reason": 330, "source": 60}
        for cid in cols:
            self.tree.heading(cid, text=labels[cid])
            self.tree.column(cid, width=widths[cid], anchor="w")
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<Double-1>", lambda _e: self.edit_selected())

        self.status = tk.Label(self, text="", bg="#f4f6fa", fg="#6b7280",
                               font=("Microsoft YaHei UI", 8), anchor="w")
        self.status.pack(fill="x", pady=(6, 0))
        self.refresh()

    def refresh(self) -> None:
        try:
            inv = load_inventory(self.app.inventory_path)
        except Exception as exc:  # noqa: BLE001
            self.status.configure(text=f"读取清单失败：{exc}")
            return
        self.entries = list(inv.suppressions)
        base_keys = {(s["target_id"], s["rule_id"], s["match"].lower())
                     for s in base_suppressions(self.app.inventory_path)}
        for item in self.tree.get_children():
            self.tree.delete(item)
        for s in self.entries:
            key = (s["target_id"], s["rule_id"], s["match"].lower())
            self.tree.insert("", "end", values=(
                s["target_id"], s["rule_id"], s["match"] or "—", s["reason"] or "—",
                "基础" if key in base_keys else "本地",
            ))
        self.status.configure(text=f"当前生效忽略项 {len(self.entries)} 条。删除基础清单中的忽略项会写入本地覆盖的移除列表。")

    def _target_values(self) -> list[str]:
        try:
            inv = load_inventory(self.app.inventory_path)
            return [d.id for d in inv.devices]
        except Exception:  # noqa: BLE001
            return []

    def _selected(self) -> dict[str, Any] | None:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先选择一条忽略项。")
            return None
        vals = self.tree.item(sel[0], "values")
        return {"target_id": vals[0], "rule_id": vals[1],
                "match": "" if vals[2] == "—" else vals[2],
                "reason": "" if vals[3] == "—" else vals[3]}

    def _save(self, overlay: dict[str, Any]) -> None:
        save_overlay(local_path(self.app.inventory_path), overlay)
        self.refresh()
        self.app.on_inventory_changed()

    def add_entry(self) -> None:
        def save(entry: dict[str, Any]) -> None:
            overlay = load_overlay(local_path(self.app.inventory_path))
            add_suppression(overlay, entry)
            self._save(overlay)
            self.app.log_line(f"已新增忽略项：{entry.get('target_id')} / {entry.get('rule_id')}")

        SuppressionDialog(self, "新增忽略项", self._target_values(), None, save)

    def edit_selected(self) -> None:
        current = self._selected()
        if not current:
            return

        def save(entry: dict[str, Any]) -> None:
            overlay = load_overlay(local_path(self.app.inventory_path))
            remove_suppression(overlay, current)
            add_suppression(overlay, entry)
            self._save(overlay)
            self.app.log_line(f"已修改忽略项：{entry.get('target_id')} / {entry.get('rule_id')}")

        SuppressionDialog(self, "编辑忽略项", self._target_values(), current, save)

    def delete_selected(self) -> None:
        current = self._selected()
        if not current:
            return
        if not messagebox.askyesno("删除忽略项",
                                   f"确定删除忽略项 {current['target_id']} / {current['rule_id']} 吗？\n\n"
                                   "删除后该项会重新计入异常统计。"):
            return
        overlay = load_overlay(local_path(self.app.inventory_path))
        remove_suppression(overlay, current)
        self._save(overlay)
        self.app.log_line(f"已删除忽略项：{current['target_id']} / {current['rule_id']}")
