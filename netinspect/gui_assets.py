# -*- coding: utf-8 -*-
"""首页“资产信息”窗口：读取最近一次巡检的资产档案/硬件清单（summary.json / hardware.csv）并展示。"""
from __future__ import annotations

import json
import os
import re
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Any

from .vendors import os_label

_RUN_DIR_RE = re.compile(r"^\d{8}_\d{6}(?:-\d+)?$")
_COLUMNS = ("region", "name", "type", "brand", "model", "serial", "cpu", "memory", "storage", "gpu", "oob", "note")
_COLUMN_LABELS = {
    "region": "区域", "name": "对象", "type": "设备类型", "brand": "品牌/厂商", "model": "型号",
    "serial": "序列号(SN)", "cpu": "CPU", "memory": "内存", "storage": "RAID / 磁盘",
    "gpu": "GPU", "oob": "带外地址", "note": "状态/说明",
}
_COLUMN_WIDTHS = {
    "region": 55, "name": 140, "type": 120, "brand": 125, "model": 150, "serial": 140,
    "cpu": 210, "memory": 120, "storage": 150, "gpu": 150, "oob": 110, "note": 200,
}


def _open_path(target: Path) -> None:
    if os.name == "nt":
        try:
            os.startfile(str(target))  # type: ignore[attr-defined]
            return
        except Exception:  # noqa: BLE001
            pass
    try:
        import webbrowser

        webbrowser.open(Path(target).resolve().as_uri())
    except Exception:  # noqa: BLE001
        pass


def _fmt_num(value: Any) -> str:
    if value is None or value == "":
        return ""
    try:
        f = float(value)
    except (TypeError, ValueError):
        return str(value)
    return str(int(f)) if f.is_integer() else f"{f:.2f}".rstrip("0").rstrip(".")


def _join(*values: Any, sep: str = " / ") -> str:
    parts = [str(v).strip() for v in values if v not in (None, "")]
    return sep.join(parts)


def _unique_join(values: list[Any], sep: str = " / ") -> str:
    out: list[str] = []
    for v in values:
        s = str(v or "").strip()
        if s and s not in out:
            out.append(s)
    return sep.join(out)


def _run_dirs(reports_dir: Path) -> list[Path]:
    try:
        return sorted([p for p in reports_dir.iterdir() if p.is_dir() and _RUN_DIR_RE.match(p.name)],
                      key=lambda p: p.name)
    except OSError:
        return []


def load_latest_summary(reports_dir: str | Path) -> dict[str, Any] | None:
    """读取最近一次巡检的 summary（优先 latest_summary.json，其次最新巡检目录下的 summary.json）。"""
    root = Path(reports_dir)
    candidates = [root / "latest_summary.json"]
    dirs = _run_dirs(root)
    if dirs:
        candidates.append(dirs[-1] / "summary.json")
        candidates.extend(d / "summary.json" for d in reversed(dirs[:-1]))
    for path in candidates:
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            return data
    return None


def find_latest_hardware_csv(reports_dir: str | Path, data: dict[str, Any] | None = None,
                             preferred: str | Path | None = None) -> Path | None:
    """定位最近一次巡检的 hardware.csv。"""
    root = Path(reports_dir)
    candidates: list[Path] = []
    if preferred:
        candidates.append(Path(preferred))
    candidates.append(root / "latest_hardware.csv")
    run_id = str((data or {}).get("run_id") or "").strip()
    if run_id and _RUN_DIR_RE.match(run_id):
        candidates.append(root / run_id / "hardware.csv")
    for d in reversed(_run_dirs(root)):
        candidates.append(d / "hardware.csv")
    for p in candidates:
        if p.is_file():
            return p
    return None


def _hardware(target: dict[str, Any]) -> dict[str, Any]:
    metrics = target.get("metrics") if isinstance(target.get("metrics"), dict) else {}
    hw = metrics.get("hardware")
    return hw if isinstance(hw, dict) else {}


def _cpu_summary(cpu: dict[str, Any]) -> str:
    if not cpu:
        return ""
    model = str(cpu.get("model") or "").strip()
    phys = cpu.get("physical_cores")
    logical = cpu.get("logical_cpus")
    sockets = cpu.get("sockets")
    extra = ""
    if phys and logical:
        extra = f"{phys}C/{logical}T"
    elif logical:
        extra = f"{logical}T"
    if sockets and int(sockets) > 1 and extra:
        extra = f"{sockets}路 {extra}"
    return _join(model, f"（{extra}）" if extra else "")


def _memory_summary(target: dict[str, Any], hw: dict[str, Any]) -> str:
    metrics = target.get("metrics") if isinstance(target.get("metrics"), dict) else {}
    mem_inv = hw.get("memory") if isinstance(hw.get("memory"), dict) else {}
    base = metrics.get("memory") if isinstance(metrics.get("memory"), dict) else {}
    total = mem_inv.get("total_mb") if mem_inv.get("total_mb") is not None else base.get("mem_total_mb")
    if total in (None, ""):
        return ""
    text = f"{_fmt_num(total)} MB"
    if mem_inv.get("slots_total"):
        text += f"（{mem_inv.get('slots_used', 0)}/{mem_inv.get('slots_total')} 槽）"
    return text


def _storage_summary(hw: dict[str, Any]) -> str:
    if not hw:
        return ""
    if hw.get("kind") == "network":
        comps = hw.get("components") or []
        return f"部件 {len(comps)} 个" if comps else ""
    parts: list[str] = []
    raid = hw.get("raid") if isinstance(hw.get("raid"), dict) else {}
    ctrls = len(raid.get("controllers") or [])
    lds = len(raid.get("logical_drives") or [])
    pds = len(raid.get("physical_drives") or [])
    disks = len(hw.get("disks") or [])
    if ctrls:
        parts.append(f"控制器 {ctrls}")
    if lds:
        parts.append(f"逻辑盘 {lds}")
    if pds:
        parts.append(f"物理盘槽位 {pds}")
    if disks:
        parts.append(f"块设备 {disks}")
    return " / ".join(parts)


def _gpu_summary(hw: dict[str, Any]) -> str:
    gpus = hw.get("gpus") or []
    if not gpus:
        return ""
    names = _unique_join([g.get("model") or g.get("name") for g in gpus], sep="; ")
    return names


def asset_summary_row(target: dict[str, Any]) -> dict[str, str]:
    """把 summary.json 中单个巡检对象转换为资产信息表格行。"""
    hw = _hardware(target)
    asset = hw.get("asset") if isinstance(hw.get("asset"), dict) else {}
    cpu_inv = hw.get("cpu") if isinstance(hw.get("cpu"), dict) else {}
    type_text = _join(asset.get("type_label"),
                      asset.get("platform") if asset.get("platform") != asset.get("type_label") else "")
    if not type_text:
        type_text = "Linux 服务器" if target.get("os") == "linux" else os_label(target.get("os"))
    if not hw:
        note = "未采集资产/硬件信息"
    elif target.get("error"):
        note = str(target.get("error"))
    else:
        notes = hw.get("notes") or []
        note = str(notes[0]) + (f"（共 {len(notes)} 条）" if len(notes) > 1 else "") if notes else ""
    return {
        "region": str(target.get("region") or ""),
        "name": str(target.get("name") or target.get("id") or ""),
        "type": type_text,
        "brand": str(asset.get("brand") or ""),
        "model": str(asset.get("model") or target.get("model") or ""),
        "serial": str(asset.get("serial") or ""),
        "cpu": _cpu_summary(cpu_inv),
        "memory": _memory_summary(target, hw),
        "storage": _storage_summary(hw),
        "gpu": _gpu_summary(hw),
        "oob": str(asset.get("oob_address") or ""),
        "note": note,
    }


def format_asset_detail(target: dict[str, Any]) -> str:
    """生成单个对象的资产/硬件信息明细文本（用于窗口下方详情区）。"""
    lines: list[str] = []
    hw = _hardware(target)
    asset = hw.get("asset") if isinstance(hw.get("asset"), dict) else {}
    metrics = target.get("metrics") if isinstance(target.get("metrics"), dict) else {}
    lines.append(f"【对象信息】")
    lines.append(f"对象：{target.get('name', '')}（{target.get('id', '')}）  区域：{target.get('region', '')}")
    lines.append(f"管理地址：{target.get('username', '')}@{target.get('host', '')}:{target.get('port', '')}"
                 f"  巡检状态：{target.get('status_label') or target.get('status', '')}")
    lines.append(f"型号/系统：{target.get('model', '')}  采集时间：{target.get('collected_at', '')}")
    if target.get("error"):
        lines.append(f"错误/提示：{target.get('error')}")
    if not hw:
        lines.append("")
        lines.append("【资产档案】")
        lines.append("暂无资产/硬件信息（可能未启用“采集资产/硬件信息”、设备连接失败或报告由旧版本生成）。")
        return "\n".join(lines) + "\n"

    if hw.get("kind") == "network":
        components = hw.get("components") or []
        lines.append("")
        lines.append("【资产档案】")
        for label, val in (
            ("设备类型", _join(asset.get("type_label"), asset.get("platform") if asset.get("platform") != asset.get("type_label") else "")),
            ("厂商/品牌", asset.get("brand")), ("型号", asset.get("model") or target.get("model")),
            ("序列号(SN)", asset.get("serial")), ("SN 来源", asset.get("serial_source")),
            ("资产标签", asset.get("asset_tag")), ("带外地址", asset.get("oob_address")),
            ("带外地址来源", asset.get("oob_source")),
        ):
            if val not in (None, ""):
                lines.append(f"{label}：{val}")
        if components:
            lines.append("")
            lines.append(f"【硬件部件清单】（{len(components)} 项）")
            for c in components:
                model = c.get("model") or c.get("name") or ""
                desc = _join(c.get("vendor"), c.get("description"), sep="；")
                line = f"- {c.get('slot') or c.get('name') or '-'}：{model}"
                if c.get("serial"):
                    line += f"  SN：{c.get('serial')}"
                if c.get("mac"):
                    line += f"  MAC：{c.get('mac')}"
                if desc:
                    line += f"  {desc}"
                lines.append(line)
    else:
        sysinfo = metrics.get("system") if isinstance(metrics.get("system"), dict) else {}
        base_mem = metrics.get("memory") if isinstance(metrics.get("memory"), dict) else {}
        cpu_inv = hw.get("cpu") if isinstance(hw.get("cpu"), dict) else {}
        mem_inv = hw.get("memory") if isinstance(hw.get("memory"), dict) else {}
        bmc = hw.get("bmc") if isinstance(hw.get("bmc"), dict) else {}
        lines.append("")
        lines.append("【资产档案】")
        for label, val in (
            ("设备类型", _join(asset.get("type_label"), asset.get("platform") if asset.get("platform") != asset.get("type_label") else "")),
            ("品牌/厂商", asset.get("brand")), ("型号", asset.get("model") or target.get("model")),
            ("序列号(SN)", asset.get("serial")), ("SN 来源", asset.get("serial_source")),
            ("UUID", asset.get("uuid")), ("资产标签", asset.get("asset_tag")),
            ("主板", _join(asset.get("board_manufacturer"), asset.get("board_model"))),
            ("BIOS", _join(asset.get("bios_vendor"), asset.get("bios_version"), asset.get("bios_date"))),
            ("机箱类型", asset.get("chassis_type")), ("操作系统", sysinfo.get("os")),
            ("带外地址", asset.get("oob_address")), ("带外地址来源", asset.get("oob_source")),
        ):
            if val not in (None, ""):
                lines.append(f"{label}：{val}")
        if bmc:
            bmc_text = _join(
                bmc.get("vendor"),
                f"Product ID {bmc.get('product_id')}" if bmc.get("product_id") else "",
                f"固件 {bmc.get('firmware')}" if bmc.get("firmware") else "",
                f"IPMI {bmc.get('ipmi_version')}" if bmc.get("ipmi_version") else "",
                f"IP {bmc.get('ip')}" if bmc.get("ip") else "",
                sep=" / ",
            )
            if bmc_text:
                lines.append(f"BMC 信息：{bmc_text}")

        if cpu_inv:
            lines.append("")
            lines.append("【CPU 硬件】")
            for label, val in (
                ("CPU 型号", cpu_inv.get("model")), ("架构", cpu_inv.get("architecture")),
                ("插槽数", cpu_inv.get("sockets")),
                ("每槽核心/线程", _join(cpu_inv.get("cores_per_socket"), cpu_inv.get("threads_per_core"))),
                ("物理核/逻辑核", _join(cpu_inv.get("physical_cores"), cpu_inv.get("logical_cpus"))),
                ("当前/最大主频(MHz)", _join(cpu_inv.get("mhz"), cpu_inv.get("max_mhz"))),
                ("厂商", cpu_inv.get("vendor")),
                ("家族/型号/步进", _join(cpu_inv.get("family"), cpu_inv.get("model_id"), cpu_inv.get("stepping"))),
                ("缓存 L1d/L1i/L2/L3", _join(cpu_inv.get("cache_l1d"), cpu_inv.get("cache_l1i"),
                                             cpu_inv.get("cache_l2"), cpu_inv.get("cache_l3"))),
                ("虚拟化支持", cpu_inv.get("virtualization")),
            ):
                if val not in (None, ""):
                    lines.append(f"{label}：{val}")

        lines.append("")
        lines.append("【内存硬件】")
        total = mem_inv.get("total_mb") if mem_inv.get("total_mb") is not None else base_mem.get("mem_total_mb")
        if total is not None:
            used = base_mem.get("mem_used_mb")
            pct = base_mem.get("mem_used_percent")
            extra = f"（已用 {_fmt_num(used)} MB，{pct}%）" if used is not None else ""
            lines.append(f"总内存：{_fmt_num(total)} MB{extra}")
        if mem_inv.get("slots_total"):
            lines.append(f"内存条槽位：{mem_inv.get('slots_used', 0)} / {mem_inv.get('slots_total')}")
        modules = mem_inv.get("modules") or []
        if modules:
            lines.append(f"内存条（{len(modules)} 条）：")
            for mod in modules:
                line = (f"- {mod.get('locator') or '-'}: {_fmt_num(mod.get('size_gb'))} GB"
                        f" {mod.get('type', '')} {mod.get('configured_speed') or mod.get('speed') or ''}")
                if mod.get("manufacturer"):
                    line += f" {mod.get('manufacturer')}"
                if mod.get("part_number"):
                    line += f" PN:{mod.get('part_number')}"
                if mod.get("serial"):
                    line += f" SN:{mod.get('serial')}"
                lines.append(line)

        disks = hw.get("disks") or []
        if disks:
            lines.append("")
            lines.append(f"【物理磁盘 / 块设备】（{len(disks)} 块）")
            for d in disks:
                line = (f"- {d.get('path') or d.get('name')}: {_fmt_num(d.get('size_gb'))} GB"
                        f" {d.get('media', '')} {d.get('tran', '')}")
                model = _join(d.get("vendor"), d.get("model"), sep=" ")
                if model:
                    line += f" 型号:{model}"
                if d.get("serial"):
                    line += f" SN:{d.get('serial')}"
                if d.get("virtual"):
                    line += " [虚拟盘]"
                lines.append(line)

        raid = hw.get("raid") if isinstance(hw.get("raid"), dict) else {}
        controllers = raid.get("controllers") or []
        lds = raid.get("logical_drives") or []
        pds = raid.get("physical_drives") or []
        if controllers or lds or pds:
            lines.append("")
            lines.append("【RAID / 存储】")
            for c in controllers:
                line = f"- 控制器：{c.get('model', '')}"
                if c.get("serial"):
                    line += f" SN:{c.get('serial')}"
                if c.get("firmware"):
                    line += f" 固件:{c.get('firmware')}"
                if c.get("status"):
                    line += f" 状态:{c.get('status')}"
                if c.get("source"):
                    line += f" 来源:{c.get('source')}"
                lines.append(line)
            for ld in lds:
                ctl = ld.get("controller")
                ctl_text = f"控制器 {ctl} " if isinstance(ctl, int) else ""
                if ld.get("source") == "mdadm":
                    ident = ld.get("name") or ""
                    members = ld.get("member_devices") or _unique_join(
                        [f"{m.get('device', '')}({m.get('state', '')})" for m in ld.get("members") or []], sep=", ")
                else:
                    ident = f"{ld.get('dg', '')}/{ld.get('vd', '')}" if ld.get("dg") not in (None, "") else str(ld.get("vd", ""))
                    members = ld.get("name") or ""
                line = (f"- RAID逻辑盘 {ctl_text}{ident}: {ld.get('raid_level', '')}"
                        f" {ld.get('state_label') or ld.get('state', '')} {_fmt_num(ld.get('size_gb'))} GB")
                if members:
                    line += f" 成员/备注:{members}"
                lines.append(line)
            for p in pds:
                ctl = p.get("controller")
                ctl_text = f"控制器 {ctl} " if isinstance(ctl, int) else ""
                line = (f"- RAID物理盘 {ctl_text}槽位 {p.get('slot_label') or p.get('slot') or '-'}:"
                        f" {_fmt_num(p.get('size_gb'))} GB {p.get('media') or p.get('interface', '')}")
                if p.get("model"):
                    line += f" 型号:{p.get('model')}"
                if p.get("serial"):
                    line += f" SN:{p.get('serial')}"
                state = p.get("state_label") or p.get("state")
                if state:
                    line += f" 状态:{state}"
                lines.append(line)

        nics = hw.get("nics") or []
        if nics:
            lines.append("")
            lines.append(f"【网卡清单】（{len(nics)} 个）")
            for n in nics:
                line = f"- {n.get('name') or '-'}"
                if n.get("pci"):
                    line += f" [{n.get('pci')}]"
                line += f": {n.get('model', '')}"
                if n.get("driver"):
                    line += f" 驱动:{_join(n.get('driver'), n.get('driver_version'))}"
                if n.get("firmware"):
                    line += f" 固件:{n.get('firmware')}"
                if n.get("speed_mbps"):
                    line += f" 速率:{n.get('speed_mbps')} Mb/s"
                if n.get("mac"):
                    line += f" MAC:{n.get('mac')}"
                if n.get("virtual"):
                    line += " [虚拟]"
                lines.append(line)

        gpus = hw.get("gpus") or []
        if gpus:
            lines.append("")
            lines.append(f"【GPU 卡】（{len(gpus)} 张）")
            for g in gpus:
                line = f"- #{g.get('index', '')} {g.get('model') or g.get('name', '')}"
                if g.get("memory_total_mb") is not None:
                    line += f" 显存:{_fmt_num(g.get('memory_total_mb'))} MB"
                    if g.get("memory_used_mb") is not None:
                        line += f"（已用 {_fmt_num(g.get('memory_used_mb'))} MB）"
                if g.get("serial"):
                    line += f" SN:{g.get('serial')}"
                if g.get("uuid"):
                    line += f" UUID:{g.get('uuid')}"
                if g.get("driver"):
                    line += f" 驱动:{g.get('driver')}"
                if g.get("vbios"):
                    line += f" VBIOS:{g.get('vbios')}"
                if g.get("pci") or g.get("pci_key"):
                    line += f" PCI:{g.get('pci') or g.get('pci_key')}"
                if g.get("source"):
                    line += f" 来源:{g.get('source')}"
                if g.get("virtual"):
                    line += " [虚拟]"
                lines.append(line)

    notes = hw.get("notes") or []
    if notes:
        lines.append("")
        lines.append(f"【资产采集说明】（{len(notes)} 条）")
        for n in notes:
            lines.append(f"- {n}")
    return "\n".join(lines) + "\n"


class AssetInfoWindow(tk.Toplevel):
    """展示最近一次巡检的资产/硬件信息，支持筛选、查看详情、打开 CSV 与报告。"""

    def __init__(self, master: tk.Misc, reports_dir: str | Path, data: dict[str, Any],
                 last_report: str | Path | None = None,
                 last_hardware_csv: str | Path | None = None) -> None:
        super().__init__(master)
        self.reports_dir = Path(reports_dir)
        self.data = data if isinstance(data, dict) else {}
        self.last_report = Path(last_report) if last_report else self.reports_dir / "latest.html"
        self._preferred_csv = Path(last_hardware_csv) if last_hardware_csv else None
        self._targets: list[dict[str, Any]] = []
        self._rows: dict[str, tuple[dict[str, Any], dict[str, str]]] = {}
        self._filtered_iids: list[str] = []
        self._hw_csv: Path | None = None

        self.title("资产信息 - NetInspect")
        self.configure(bg="#f4f6fa")
        width, height = 1180, 800
        try:
            sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
            w = min(width, max(900, sw - 80))
            h = min(height, max(600, sh - 100))
            x = max(0, (sw - w) // 2)
            y = max(0, (sh - h) // 2 - 10)
            self.geometry(f"{w}x{h}+{x}+{y}")
            self.minsize(min(920, w), min(620, h))
        except Exception:  # noqa: BLE001
            self.geometry("1180x800")
            self.minsize(920, 620)
        self._build_ui()
        self._populate()
        self.bind("<Escape>", lambda _e: self.destroy())

    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        top = tk.Frame(self, bg="#ffffff", highlightbackground="#e5e7eb", highlightthickness=1)
        top.pack(fill="x", padx=12, pady=(12, 8))
        tk.Label(top, text="资产信息（最近一次巡检）", bg="#ffffff", fg="#1f2937",
                 font=("Microsoft YaHei UI", 12, "bold")).pack(anchor="w", padx=14, pady=(10, 0))
        self.summary_var = tk.StringVar(value="")
        tk.Label(top, textvariable=self.summary_var, bg="#ffffff", fg="#4b5563",
                 font=("Microsoft YaHei UI", 9), anchor="w", justify="left").pack(fill="x", padx=14, pady=(2, 4))
        filter_row = tk.Frame(top, bg="#ffffff")
        filter_row.pack(fill="x", padx=14, pady=(0, 10))
        tk.Label(filter_row, text="筛选（对象/区域/型号/SN/IP）：", bg="#ffffff", fg="#6b7280",
                 font=("Microsoft YaHei UI", 9)).pack(side="left")
        self.filter_var = tk.StringVar(value="")
        entry = tk.Entry(filter_row, textvariable=self.filter_var, width=36)
        entry.pack(side="left", padx=(4, 8))
        entry.bind("<KeyRelease>", lambda _e: self._apply_filter())
        tk.Button(filter_row, text="清空", command=self._clear_filter, relief="flat", bg="#e5e7eb",
                  activebackground="#d1d5db", font=("Microsoft YaHei UI", 9), padx=8,
                  cursor="hand2").pack(side="left")
        tk.Label(filter_row, text="单击行查看下方完整明细；双击行可打开最新报告。", bg="#ffffff", fg="#8b5cf6",
                 font=("Microsoft YaHei UI", 8)).pack(side="right")

        paned = tk.PanedWindow(self, orient="vertical", sashwidth=6, sashrelief="raised", bg="#d1d5db")
        paned.pack(fill="both", expand=True, padx=12, pady=(0, 8))

        tree_frame = tk.Frame(paned, bg="#ffffff")
        cols = _COLUMNS
        self.tree = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="browse", height=10)
        for cid in cols:
            self.tree.heading(cid, text=_COLUMN_LABELS[cid])
            self.tree.column(cid, width=_COLUMN_WIDTHS[cid], minwidth=45,
                             anchor="w" if cid not in ("region",) else "center", stretch=False)
        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(tree_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        tree_frame.rowconfigure(0, weight=1)
        tree_frame.columnconfigure(0, weight=1)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Double-1>", lambda _e: self._open_report())
        paned.add(tree_frame, minsize=200, stretch="always")

        detail_frame = tk.Frame(paned, bg="#ffffff")
        dhead = tk.Frame(detail_frame, bg="#ffffff")
        dhead.pack(fill="x", padx=8, pady=(6, 2))
        tk.Label(dhead, text="资产 / 硬件明细", bg="#ffffff", fg="#1d4ed8",
                 font=("Microsoft YaHei UI", 9, "bold")).pack(side="left")
        self.detail_text = tk.Text(detail_frame, bg="#ffffff", fg="#1f2937", relief="flat", wrap="word",
                                   font=("Microsoft YaHei UI", 9), padx=10, pady=6, height=14, state="disabled")
        dvsb = ttk.Scrollbar(detail_frame, orient="vertical", command=self.detail_text.yview)
        self.detail_text.configure(yscrollcommand=dvsb.set)
        dvsb.pack(side="right", fill="y")
        self.detail_text.pack(side="left", fill="both", expand=True)
        self.detail_text.tag_configure("head", foreground="#1d4ed8", font=("Microsoft YaHei UI", 9, "bold"))
        self.detail_text.tag_configure("title", foreground="#111827", font=("Microsoft YaHei UI", 10, "bold"))
        paned.add(detail_frame, minsize=180, stretch="always")

        bottom = tk.Frame(self, bg="#f4f6fa")
        bottom.pack(fill="x", padx=12, pady=(0, 12))
        # 状态说明单独占一行：避免长路径挤压右侧按钮，导致“刷新”等按钮被裁切
        self.status_var = tk.StringVar(value="")
        self.status_label = tk.Label(bottom, textvariable=self.status_var, bg="#f4f6fa", fg="#6b7280",
                                     font=("Microsoft YaHei UI", 8), anchor="w", justify="left", wraplength=1100)
        self.status_label.pack(fill="x", pady=(0, 4))
        btn_row = tk.Frame(bottom, bg="#f4f6fa")
        btn_row.pack(fill="x")
        tk.Button(btn_row, text="关闭", command=self.destroy, bg="#e5e7eb", fg="#1f2937",
                  activebackground="#d1d5db", relief="flat", font=("Microsoft YaHei UI", 9),
                  padx=12, pady=5, cursor="hand2").pack(side="right", padx=(6, 0))
        tk.Button(btn_row, text="打开完整报告", command=self._open_report, bg="#ffffff", fg="#1f2937",
                  activebackground="#e5e7eb", relief="flat", font=("Microsoft YaHei UI", 9),
                  padx=12, pady=5, highlightbackground="#d1d5db", highlightthickness=1,
                  cursor="hand2").pack(side="right", padx=(6, 0))
        self.btn_csv = tk.Button(btn_row, text="打开硬件清单 CSV", command=self._open_csv, bg="#ffffff",
                                 fg="#1f2937", activebackground="#e5e7eb", relief="flat",
                                 font=("Microsoft YaHei UI", 9), padx=12, pady=5,
                                 highlightbackground="#d1d5db", highlightthickness=1, cursor="hand2")
        self.btn_csv.pack(side="right", padx=(6, 0))
        self.btn_refresh = tk.Button(btn_row, text="刷新（读取最新巡检）", command=self.reload, bg="#ffffff",
                                     fg="#1f2937", activebackground="#e5e7eb", relief="flat",
                                     font=("Microsoft YaHei UI", 9), padx=12, pady=5,
                                     highlightbackground="#d1d5db", highlightthickness=1, cursor="hand2")
        self.btn_refresh.pack(side="right", padx=(6, 0))
        btn_row.bind("<Configure>", self._on_bottom_resize)

    def _on_bottom_resize(self, event) -> None:  # noqa: ANN001
        try:
            self.status_label.configure(wraplength=max(300, event.width - 16))
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------
    def _populate(self) -> None:
        self._targets = [t for t in (self.data.get("targets") or []) if isinstance(t, dict)]
        self._rows = {}
        self._hw_csv = find_latest_hardware_csv(self.reports_dir, self.data, self._preferred_csv)
        hw_count = sum(1 for t in self._targets if _hardware(t))
        run_id = self.data.get("run_id", "")
        started = self.data.get("started_at", "")
        finished = self.data.get("finished_at", "")
        summary_text = (
            f"巡检编号：{run_id or '—'} · 开始：{started or '—'} · 完成：{finished or '—'}\n"
            f"巡检对象：{len(self._targets)} 台 · 已采集资产/硬件信息：{hw_count} 台"
        )
        if self._targets and hw_count == 0:
            summary_text += "\n提示：该报告未包含资产/硬件信息（可能为旧版本报告或未启用硬件采集），请用当前版本重新巡检后点击“刷新”。"
        self.summary_var.set(summary_text)
        for idx, t in enumerate(self._targets):
            iid = f"{idx}:{t.get('id', '')}"
            row = asset_summary_row(t)
            self._rows[iid] = (t, row)
        self._apply_filter(keep_selection=False)

    def _apply_filter(self, keep_selection: bool = True) -> None:
        selected = self.tree.selection() if keep_selection else ()
        q = self.filter_var.get().strip().lower()
        self.tree.delete(*self.tree.get_children())
        shown: list[str] = []
        for iid, (t, row) in self._rows.items():
            blob = " ".join([
                str(row.get(k, "")) for k in _COLUMNS
            ] + [str(t.get("id", "")), str(t.get("host", "")), str(t.get("os", ""))]).lower()
            if q and q not in blob:
                continue
            self.tree.insert("", "end", iid=iid, values=[row.get(c, "") for c in _COLUMNS])
            shown.append(iid)
        self._filtered_iids = shown
        csv_text = f"硬件清单：{self._hw_csv.name}" if self._hw_csv else "硬件清单 CSV：未找到"
        report_name = self.last_report.name if self.last_report else "latest.html"
        self.status_var.set(
            f"显示 {len(shown)} / {len(self._rows)} 台 · {csv_text} · 报告：{report_name}"
        )
        try:
            self.btn_csv.configure(state="normal" if self._hw_csv and self._hw_csv.is_file() else "disabled")
        except Exception:  # noqa: BLE001
            pass
        if selected and selected[0] in shown:
            self.tree.selection_set(selected[0])
        elif shown:
            self.tree.selection_set(shown[0])
            self.tree.focus(shown[0])
        else:
            self._set_detail("没有匹配的资产记录。")

    def _clear_filter(self) -> None:
        self.filter_var.set("")
        self._apply_filter()

    def _on_select(self, _event=None) -> None:  # noqa: ANN001
        sel = self.tree.selection()
        if not sel:
            return
        item = self._rows.get(sel[0])
        if item:
            self._set_detail(format_asset_detail(item[0]))

    def _set_detail(self, text: str) -> None:
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", "end")
        for line in text.splitlines():
            if line.startswith("【"):
                self.detail_text.insert("end", line + "\n", ("head",))
            elif line.startswith(("对象：", "管理地址：")):
                self.detail_text.insert("end", line + "\n", ("title",))
            else:
                self.detail_text.insert("end", line + "\n")
        self.detail_text.configure(state="disabled")
        self.detail_text.yview_moveto(0)

    def reload(self) -> None:
        fresh = load_latest_summary(self.reports_dir)
        if fresh is None:
            messagebox.showinfo("资产信息", "还没有生成巡检报告，请先点击“开始巡检”。", parent=self)
            return
        self.data = fresh
        self._preferred_csv = None
        self._populate()

    def _open_report(self) -> None:
        if not self.last_report.is_file():
            messagebox.showinfo("提示", "还没有生成巡检报告，请先点击“开始巡检”。", parent=self)
            return
        _open_path(self.last_report)

    def _open_csv(self) -> None:
        path = find_latest_hardware_csv(self.reports_dir, self.data, self._preferred_csv)
        if not path or not path.is_file():
            messagebox.showinfo("提示", "未找到硬件清单 CSV（可能未启用硬件采集或报告由旧版本生成）。", parent=self)
            return
        _open_path(path)
