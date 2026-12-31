# -*- coding: utf-8 -*-
"""网络设备硬件清单采集（只读 show / display 命令）+ 手工资产字段合并。

支持：华为 VRP / 华三 Comware `display device manuinfo`、思科 IOS `show inventory`，
锐捷 / 深信服 / 绿盟 / 安恒 / 山石 / 天融信 / 启明星辰 / 迪普尽力尝试 `show inventory` 等
只读命令；无法识别的命令不报错，仅记录说明。
"""
from __future__ import annotations

import re
from typing import Any

from ..config import Device
from ..connectors import CommandFailed, NetworkConnection
from ..vendors import normalize_os
from .hardware import clean, hardware_enabled, manual_fields, usable

_BRAND_LABELS = {
    "huawei_vrp": "华为 Huawei",
    "h3c_comware": "华三 H3C",
    "cisco_ios": "思科 Cisco",
    "ruijie_os": "锐捷 Ruijie",
    "sangfor": "深信服 Sangfor",
    "nsfocus": "绿盟 NSFOCUS",
    "dbappsecurity": "安恒 DBAPPSecurity",
    "hillstone": "山石 Hillstone",
    "topsec": "天融信 Topsec",
    "venustech": "启明星辰 Venustech",
    "dptech": "迪普 DPtech",
}

_INVENTORY_COMMANDS: dict[str, tuple[str, ...]] = {
    "huawei_vrp": ("display device manuinfo",),
    "h3c_comware": ("display device manuinfo",),
    "cisco_ios": ("show inventory",),
    "ruijie_os": ("show inventory", "show device"),
    "sangfor": ("show inventory",),
    "nsfocus": ("show inventory", "show device", "show system"),
    "dbappsecurity": ("show inventory", "show device", "show system"),
    "hillstone": ("show inventory", "show device", "show system"),
    "topsec": ("show inventory", "show device", "show system"),
    "venustech": ("show inventory", "show device", "show system"),
    "dptech": ("show inventory", "show device", "show system"),
}

_ERROR_HINTS = (
    "unrecognized command", "unknown command", "invalid input", "invalid command", "invalid parameter",
    "% invalid", "% unrecognized", "% incomplete", "% ambiguous", "% error", "error: ", "error:",
    "not supported", "command not found", "wrong parameter", "too many parameters", "not enough parameters",
)


def _component(slot: str = "", model: str = "", serial: str = "", mac: str = "",
               vendor: str = "", description: str = "") -> dict[str, str]:
    return {
        "slot": clean(slot), "name": clean(model), "model": clean(model),
        "serial": usable(serial), "mac": usable(mac), "vendor": usable(vendor),
        "description": clean(description),
    }


_KEY_MAP = {
    "DEVICE_NAME": "model", "BOARD_NAME": "model", "PRODUCT_NAME": "model", "NAME": "model",
    "MODEL": "model", "DEVICE_MODEL": "model", "PRODUCT_MODEL": "model", "HARDWARE_MODEL": "model",
    "DEVICE_SERIAL_NUMBER": "serial", "BOARD_SERIAL_NUMBER": "serial", "SERIAL_NUMBER": "serial",
    "SERIAL": "serial", "SN": "serial", "ESN": "serial", "DEVICE_SERIAL": "serial",
    "MAC_ADDRESS": "mac", "MAC": "mac", "BASE_MAC": "mac",
    "MANUFACTURER": "vendor", "VENDOR_NAME": "vendor", "VENDOR": "vendor",
    "BOARD_TYPE": "board_type", "ITEM": "item", "DESCRIPTION": "description",
    "MANUFACTURING_DATE": "manufacture_date", "MANUFACTURE_DATE": "manufacture_date",
    "BAR_CODE": "barcode", "SLOT_ID": "slot", "SLOT": "slot",
}


def parse_manuinfo(text: str, slot_hints: bool = True) -> list[dict[str, str]]:
    """解析华为/华三 `display device manuinfo` 的键值分块输出。"""
    components: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    slot_hint = ""

    def flush() -> None:
        nonlocal cur
        if cur and (cur.get("model") or cur.get("serial") or cur.get("mac")):
            comp = _component(
                slot=cur.get("slot") or slot_hint, model=cur.get("model", ""),
                serial=cur.get("serial", ""), mac=cur.get("mac", ""),
                vendor=cur.get("vendor", ""),
                description="; ".join(x for x in (
                    cur.get("board_type", ""), cur.get("item", ""), cur.get("description", ""),
                    cur.get("barcode", ""), cur.get("manufacture_date", ""),
                ) if x),
            )
            components.append(comp)
        cur = {}

    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or set(line) <= set("-=*_ "):
            if cur:
                flush()
            continue
        sm = re.match(r"^(Slot|Board|SubCard|Subcard|Fan|FAN|Power|PWR|MPU|LPU|SFU)\s*([A-Za-z0-9_-]*)\s*:?$", line)
        if sm:
            flush()
            slot_hint = clean(line.rstrip(":"))
            continue
        if re.match(r"^(?:Display|Info|Information|Copyright|Huawei|H3C|\(|HP)", line, re.I) and ":" not in line:
            continue
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        key = re.sub(r"\s+", "_", k.strip().upper())
        val = clean(v)
        if not key or not val:
            continue
        field = _KEY_MAP.get(key)
        if field is None:
            continue
        if field == "model" and cur.get("model") and cur.get("serial"):
            flush()
        cur[field] = val
    flush()
    return components


def parse_cisco_inventory(text: str) -> list[dict[str, str]]:
    """解析 Cisco `show inventory`（NAME/DESCR + PID/VID/SN）。"""
    components: list[dict[str, str]] = []
    pattern = re.compile(
        r'NAME:\s*"([^"]*)"\s*,\s*DESCR:\s*"([^"]*)"(?:\s*\r?\n\s*PID:\s*([^,\r\n]*?)\s*,'
        r'\s*VID:\s*([^,\r\n]*?)\s*,\s*SN:\s*([^\r\n]*))?',
        re.I,
    )
    for m in pattern.finditer(text or ""):
        name, descr, pid, vid, sn = (m.group(i) or "" for i in range(1, 6))
        extra = []
        if vid.strip():
            extra.append(f"VID: {vid.strip()}")
        comp = _component(slot=name.strip(), model=pid.strip() or descr.strip(), serial=sn.strip(),
                          vendor="Cisco" if pid or "cisco" in descr.lower() else "",
                          description="; ".join([descr.strip()] + extra))
        if comp["model"] or comp["serial"]:
            components.append(comp)
    if components:
        return components
    # 兼容按行拆分或行序不同的输出
    cur_name = cur_descr = cur_pid = cur_vid = cur_sn = ""
    for raw in (text or "").splitlines():
        line = raw.strip()
        m = re.match(r'^NAME:\s*"([^"]*)"\s*,\s*DESCR:\s*"([^"]*)"', line, re.I)
        if m:
            cur_name, cur_descr = m.group(1).strip(), m.group(2).strip()
            cur_pid = cur_vid = cur_sn = ""
            continue
        m = re.match(r"^PID:\s*([^,]*),\s*VID:\s*([^,]*),\s*SN:\s*(.*)$", line, re.I)
        if m and (cur_name or cur_descr):
            cur_pid, cur_vid, cur_sn = clean(m.group(1)), clean(m.group(2)), clean(m.group(3))
            desc = cur_descr + (f"; VID: {cur_vid}" if cur_vid else "")
            comp = _component(slot=cur_name, model=cur_pid or cur_descr, serial=cur_sn,
                              vendor="Cisco", description=desc)
            if comp["model"] or comp["serial"]:
                components.append(comp)
            cur_name = cur_descr = cur_pid = cur_vid = cur_sn = ""
    return components


def _parse_generic_inventory(text: str) -> list[dict[str, str]]:
    comps = parse_manuinfo(text)
    if comps:
        return comps
    return parse_cisco_inventory(text)


def extract_serial_from_version(text: str) -> str:
    for pat in (
        r"DEVICE_SERIAL_NUMBER\s*[:：]\s*([A-Za-z0-9_-]{4,})",
        r"BOARD_SERIAL_NUMBER\s*[:：]\s*([A-Za-z0-9_-]{4,})",
        r"(?:System\s+[Ss]erial\s+[Nn]umber|Processor\s+board\s+ID|Device\s+[Ss]erial\s+[Nn]umber)\s*[:：]\s*([A-Za-z0-9_-]{4,})",
        r"(?:Serial\s+[Nn]umber|Serial|SN|ESN)\s*[:：]\s*([A-Za-z0-9_-]{6,})",
    ):
        m = re.search(pat, text or "", re.I)
        if m:
            val = usable(m.group(1))
            if val:
                return val
    return ""


def _looks_like_error(out: str) -> bool:
    if not out or not out.strip():
        return True
    head = "\n".join(ln for ln in out.splitlines()[:8]).lower()
    return any(h in head for h in _ERROR_HINTS)


def collect_network_hardware(
    device: Device,
    conn: NetworkConnection,
    settings: dict[str, Any],
    version: dict[str, Any] | None = None,
    version_out: str = "",
) -> tuple[dict[str, Any], dict[str, str]]:
    settings = settings or {}
    timeout = int(settings.get("hardware_timeout", settings.get("command_timeout", 30)) or 30)
    timeout = max(8, min(timeout, 120))
    raw: dict[str, str] = {}
    notes: list[str] = []
    components: list[dict[str, str]] = []
    os_name = normalize_os(device.os) or device.os
    manual = manual_fields(device)
    version = version or {}

    if not hardware_enabled(device, settings):
        return {}, raw

    commands = _INVENTORY_COMMANDS.get(os_name, ("show inventory", "display device manuinfo"))
    used = ""
    for cmd in commands:
        try:
            out = conn.send(cmd, timeout=timeout)
        except CommandFailed as exc:
            raw[f"hw_inventory_{used or 'cmd'}"] = ""
            notes.append(f"{cmd}: {str(exc)[:120]}")
            continue
        if _looks_like_error(out):
            notes.append(f"设备不支持或未返回有效输出: {cmd}")
            continue
        raw["hw_inventory"] = out
        if os_name in ("huawei_vrp", "h3c_comware"):
            comps = parse_manuinfo(out)
        elif os_name in ("cisco_ios", "ruijie_os", "sangfor"):
            comps = parse_cisco_inventory(out) if re.search(r"NAME:\s*\"", out, re.I) else _parse_generic_inventory(out)
        else:
            comps = _parse_generic_inventory(out)
        if comps:
            components = comps
            used = cmd
            break
        notes.append(f"{cmd} 未解析到硬件部件信息")

    if not used:
        notes.append(f"{os_name} 未获取到硬件部件清单（已尝试: {', '.join(commands)}）；可在资产信息中手工填写 SN 等字段")
    elif used != commands[0]:
        notes.append(f"使用命令 {used} 采集到硬件部件清单")

    serials = [c.get("serial", "") for c in components if c.get("serial")]
    serial_auto = serials[0] if serials else extract_serial_from_version(version_out)
    serial = manual["serial"] or serial_auto
    brand = _BRAND_LABELS.get(os_name, clean(getattr(device, "vendor", "") or ""))
    model = usable(version.get("model")) or usable(device.model)
    asset = {
        "type": "network", "type_label": "网络设备", "platform": "网络设备",
        "detect_virt": "", "brand": brand, "model": model,
        "serial": serial, "serial_source": "手工登记" if manual["serial"] else ("设备命令" if serial_auto else ""),
        "serial_auto": serial_auto, "uuid": "", "asset_tag": manual["asset_tag"],
        "asset_tag_source": "手工登记" if manual["asset_tag"] else "",
        "board_manufacturer": "", "board_model": "", "board_serial": "",
        "bios_vendor": "", "bios_version": usable(version.get("software_version") or version.get("os_version") or ""),
        "bios_date": "", "chassis_type": "", "chassis_serial": serial_auto, "sku": "", "family": "",
        "oob_address": manual["oob_address"], "oob_source": "手工登记" if manual["oob_address"] else "",
        "oob_auto": "", "manual_asset_tag": manual["asset_tag"], "manual_serial": manual["serial"],
        "manual_oob_address": manual["oob_address"],
    }
    hw = {
        "kind": "network", "asset": asset, "components": components,
        "notes": list(dict.fromkeys(notes)),
    }
    return hw, raw
