"""多厂商网络设备采集：华为 VRP、华三 Comware、思科 IOS、锐捷 RGOS、深信服、
绿盟 NSFOCUS、安恒 DBAPPSecurity、山石 Hillstone、天融信 Topsec、启明星辰 Venustech、迪普 DPtech。

所有设备侧命令均为只读 show / display 命令；解析函数均为纯函数，便于离线测试。
不同厂商/版本的命令输出存在差异，解析器会尽量兼容多种常见格式，无法识别的项保持为空而不抛异常。
"""
from __future__ import annotations

import re
from typing import Any

from ..config import Device
from ..connectors import CommandFailed, NetworkConnection
from ..vendors import (
    OS_CISCO, OS_H3C, OS_HUAWEI, OS_RUIJIE, OS_SANGFOR, normalize_os, os_label, vendor_commands,
)
from . import huawei as hw
from .hardware import hardware_enabled
from .net_hardware import collect_network_hardware


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------

def _num(value: Any) -> float | int | None:
    if value is None:
        return None
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    return int(f) if f.is_integer() else round(f, 1)


def _uptime_from_text(text: str) -> dict[str, Any]:
    """解析各类 uptime 文本（英文单位 / d h:m:s 格式）。"""
    out: dict[str, Any] = {"uptime_text": None, "uptime_seconds": None, "uptime_days": None}
    if not text:
        return out
    secs = hw._parse_uptime_seconds(text)
    if secs is None:
        m = re.search(r"(\d+)\s*days?[,\s]+(\d{1,2}):(\d{2})(?::(\d{2}))?", text, re.I)
        if m:
            d, h, mi, s = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4) or 0)
            secs = d * 86400 + h * 3600 + mi * 60 + s
    if secs is None:
        m = re.fullmatch(r"\s*(\d+):(\d{1,2}):(\d{2}):(\d{2})\s*", text)
        if m:  # 锐捷常见 天:时:分:秒
            d, h, mi, s = (int(m.group(i)) for i in range(1, 5))
            secs = d * 86400 + h * 3600 + mi * 60 + s
    if secs is not None:
        out["uptime_seconds"] = secs
        out["uptime_days"] = round(secs / 86400, 1)
    return out


def _fill_version(result: dict[str, Any], os_name: str) -> dict[str, Any]:
    result.setdefault("model", None)
    result.setdefault("os_version", result.get("vrp_version"))
    result.setdefault("vrp_version", result.get("os_version"))
    result.setdefault("software_version", None)
    result.setdefault("patch", None)
    result.setdefault("uptime_text", None)
    result.setdefault("uptime_seconds", None)
    result.setdefault("uptime_days", None)
    if result.get("uptime_text") and result.get("uptime_seconds") is None:
        parsed = _uptime_from_text(str(result["uptime_text"]))
        result["uptime_seconds"] = parsed["uptime_seconds"]
        result["uptime_days"] = parsed["uptime_days"]
    result["os"] = os_name
    result["vendor_label"] = os_label(os_name)
    return result


# ---------------------------------------------------------------------------
# 版本 / 运行时长
# ---------------------------------------------------------------------------

def parse_version(text: str, os_name: str = OS_HUAWEI) -> dict[str, Any]:
    os_name = normalize_os(os_name) or os_name
    text = text or ""
    result: dict[str, Any] = {"model": None, "os_version": None, "vrp_version": None,
                              "software_version": None, "patch": None,
                              "uptime_text": None, "uptime_seconds": None, "uptime_days": None}
    if os_name == OS_HUAWEI:
        h = hw.parse_huawei_version(text)
        h["os_version"] = h.get("vrp_version")
        return _fill_version(h, os_name)

    if os_name == OS_H3C:
        # H3C Comware 7: H3C Comware Software, Version 7.1.070, Release 6338P02
        # H3C Comware 5: Comware Software, Version 5.20.99, Release 2221P01
        m = re.search(r"Comware\s+Software,\s*Version\s+([^\s,]+)(?:,\s*Release\s+([^\s,\r\n]+))?", text, re.I)
        if m:
            result["os_version"] = m.group(1)
            if m.group(2):
                result["patch"] = m.group(2)
                result["software_version"] = f"Release {m.group(2)}"
        else:
            m = re.search(r"Version\s+([0-9][^\s(]*)\s*\(([^)]+)\)", text)
            if m:
                result["os_version"] = m.group(1)
                result["software_version"] = m.group(2).strip()
        # uptime 行：H3C S5130S-28P-EI uptime is 0 weeks, 2 days, 1 hour, 20 minutes
        m = re.search(r"(?mi)^\s*(?:H3C|HP|Hewlett[- ]Packard|Comware)?\s*([A-Za-z][A-Za-z0-9-]*)\b[^\n]*?\buptime is\s+(.+?)\s*$", text)
        if m:
            result["model"] = m.group(1)
            result["uptime_text"] = m.group(2).strip()
        else:
            m = re.search(r"(?mi)^\s*(?:H3C|HP)\s+([A-Za-z0-9][A-Za-z0-9-]+)\b", text)
            if m:
                result["model"] = m.group(1)
            m = re.search(r"uptime is\s+(.+?)\s*$", text, re.I | re.M)
            if m:
                result["uptime_text"] = m.group(1).strip()
        if result["model"] and result["model"].upper() in ("H3C", "HP", "COMWARE"):
            result["model"] = None
        return _fill_version(result, os_name)

    if os_name == OS_CISCO:
        # Cisco IOS / IOS-XE show version
        m = re.search(r"(?mi)^\s*cisco\s+(\S+)\s+\([^)]*\)\s+processor", text)
        if not m:
            m = re.search(r"(?mi)^\s*[Cc]isco\s+([A-Za-z0-9][A-Za-z0-9-]*)\s+\([^)]*\)\s+(?:processor|with)", text)
        if not m:
            m = re.search(r"(?mi)^\s*[Mm]odel\s+[Nn]umber\s*:\s*(\S+)", text)
        if not m:
            m = re.search(r"(?mi)^\s*[Cc]isco\s+([A-Za-z0-9][A-Za-z0-9-]*)\b", text)
        if m:
            result["model"] = m.group(1)
        m = re.search(r"Cisco\s+IOS\s+XE\s+Software,\s*Version\s+([^\s,]+)", text, re.I)
        if not m:
            m = re.search(r"Cisco\s+IOS(?:\s+[A-Za-z]+)?\s+Software[^\n]*?,\s*Version\s+([^\s,]+)(?:,\s*(RELEASE[^\r\n]*))?", text, re.I)
        if m:
            result["os_version"] = m.group(1)
            if m.lastindex and m.lastindex >= 2 and m.group(2):
                result["software_version"] = m.group(2).strip()
        else:
            m = re.search(r"Cisco\s+NX-OS.*?,\s*Version\s+([^\s,]+)", text, re.I)
            if m:
                result["os_version"] = m.group(1)
        m = re.search(r"(?mi)uptime is\s+(.+?)\s*$", text)
        if m:
            result["uptime_text"] = m.group(1).strip()
        return _fill_version(result, os_name)

    if os_name == OS_RUIJIE:
        # 锐捷 RGOS show version 不同版本字段名略有差异
        m = re.search(r"System software version\s*[:：]\s*(.+?)\s*$", text, re.I | re.M)
        if m:
            raw_ver = m.group(1).strip()
            mv = re.search(r"RGOS\s+([^\s,]+)", raw_ver, re.I)
            result["os_version"] = mv.group(1) if mv else raw_ver.split()[0]
            if mv and raw_ver[mv.end():].strip():
                result["software_version"] = raw_ver[mv.end():].strip()
        if not result["os_version"]:
            m = re.search(r"RGOS\s+([0-9][^\s,]*)", text, re.I)
            if m:
                result["os_version"] = m.group(1)
        if not result["os_version"]:
            m = re.search(r"(?:Software|System)\s+[Vv]ersion\s*[:：]\s*([^\s,]+)", text)
            if m:
                result["os_version"] = m.group(1)
        m = re.search(r"System uptime\s*[:：]\s*(.+?)\s*$", text, re.I | re.M)
        if m:
            result["uptime_text"] = m.group(1).strip()
        else:
            m = re.search(r"uptime is\s+(.+?)\s*$", text, re.I | re.M)
            if m:
                result["uptime_text"] = m.group(1).strip()
        m = re.search(r"(?mi)^\s*System description\s*[:：]\s*(.+?)\s*$", text)
        if m:
            desc = m.group(1)
            mm = re.search(r"\b(RG-[A-Za-z0-9-]+|[A-Z]{1,4}\d+[A-Za-z0-9-]*)\b", desc)
            if mm:
                result["model"] = mm.group(1)
        if not result["model"]:
            m = re.search(r"(?mi)^\s*(?:Product model|Device model|Model)\s*[:：]\s*(\S+)", text)
            if m:
                result["model"] = m.group(1)
        if not result["model"]:
            m = re.search(r"(?mi)^\s*Ruijie\s+([A-Za-z0-9][A-Za-z0-9-]+)\b", text)
            if m:
                result["model"] = m.group(1)
        # 没有 uptime 行时按启动时间估算（若存在）
        if result["uptime_seconds"] is None and result["uptime_text"]:
            pass  # 由 _fill_version 统一解析
        return _fill_version(result, os_name)

    # 深信服、绿盟、安恒、山石、天融信、启明星辰、迪普等：尽力解析常见字段名，识别不到则留空
    model_patterns = (
        r"(?mi)^\s*(?:Hardware\s+Model|Hardware\s+Type|Product\s+Model|Device\s+Model|Model(?:\s+Name)?|"
        r"Product(?:\s+Name)?|System\s+(?:Type|Model)|Device\s+Type|Platform(?:\s+Model)?|"
        r"Equipment\s+(?:Model|Type))\s*[:：=]\s*(.+?)\s*$",
        r"(?mi)^\s*(?:Hillstone|StoneOS|DPtech|Topsec|NSFOCUS|Venustech|DBAPPSecurity|"
        r"绿盟|安恒|山石|天融信|启明星辰|启明|迪普)\s+(?:Networks?\s+)?(?:Technologies?\s+)?"
        r"(?:StoneOS\s+|ConPlat\s+|TopOS\s+|TianQing\s+)?([A-Za-z]{1,8}[-_]?[A-Za-z0-9][A-Za-z0-9-]{2,})\b",
    )
    for pat in model_patterns:
        m = re.search(pat, text)
        if not m:
            continue
        cand = m.group(1).strip().rstrip(",;")
        if cand and cand.lower() not in ("networks", "network", "technologies", "technology", "software",
                                         "version", "stoneos", "conplat", "topos", "security", "system"):
            result["model"] = cand
            break
    for pat in (
        r"(?:StoneOS|ConPlat|TopOS|TianQing)?\s*(?:Software|System|Firmware|OS)\s+Version\s*[:：]?\s*([A-Za-z0-9][^\s,;]*)",
        r"(?mi)^\s*(?:Software\s+|System\s+|Firmware\s+)?Version\s*[:：]?\s*([0-9][^\s,;()]*)",
        r"\bVersion\s*[:：]?\s*([0-9][^\s,;()]*)",
    ):
        m = re.search(pat, text, re.I)
        if m:
            result["os_version"] = m.group(1).strip()
            break
    m = re.search(r"(?i)\b(Release|Build)\s*[:：]?\s*([A-Za-z0-9._-]+)", text)
    if m:
        result["software_version"] = f"{m.group(1).capitalize()} {m.group(2)}"
    m = re.search(
        r"(?mi)^\s*(?:System\s+|Device\s+)?(?:uptime\s+is|uptime|up\s*time|running\s*time|run\s*time)\s*[:：]?\s*(.+?)\s*$",
        text,
    )
    if m:
        result["uptime_text"] = m.group(1).strip()
    else:
        m = re.search(r"uptime\s+is\s+(.+?)\s*$", text, re.I | re.M)
        if m:
            result["uptime_text"] = m.group(1).strip()
    return _fill_version(result, os_name)


# ---------------------------------------------------------------------------
# CPU / 内存
# ---------------------------------------------------------------------------

def parse_cpu(text: str, os_name: str = OS_HUAWEI) -> dict[str, Any]:
    text = text or ""
    result = hw.parse_huawei_cpu(text)
    if result.get("current_percent") is None:
        # H3C Comware: 4% in last 5 seconds / 5% in last 1 minute / 5% in last 5 minutes
        m = re.search(
            r"(\d+(?:\.\d+)?)\s*%\s+in last 5 seconds.*?(\d+(?:\.\d+)?)\s*%\s+in last 1 minute.*?(\d+(?:\.\d+)?)\s*%\s+in last 5 minutes",
            text, re.I | re.S,
        )
        if m:
            result["five_sec_percent"] = _num(m.group(1))
            result["one_min_percent"] = _num(m.group(2))
            result["five_min_percent"] = _num(m.group(3))
            result["current_percent"] = _num(m.group(1))
    if result.get("current_percent") is None:
        for pat in (
            r"CPU\s+(?:usage|utilization)\s*(?:is)?\s*[:：=]\s*(\d+(?:\.\d+)?)\s*%",
            r"CPU\s+(?:usage|utilization)\s+(?:ratio|rate)\s*[:：=]?\s*(\d+(?:\.\d+)?)\s*%",
            r"CPU\s+(?:usage|utilization)\s*[:：=]?\s*(\d+(?:\.\d+)?)\s*%",
            r"CPU\s+load\s*[:：=]?\s*(\d+(?:\.\d+)?)\s*%",
            r"(\d+(?:\.\d+)?)\s*%\s*CPU\s+utilization",
            r"(?mi)^\s*(?:CPU|Processor)[^\n:：%]{0,24}?[:：=]\s*(\d+(?:\.\d+)?)\s*%",
        ):
            m = re.search(pat, text, re.I)
            if m:
                result["current_percent"] = _num(m.group(1))
                break
    if result.get("current_percent") is not None and result.get("five_sec_percent") is None:
        result["five_sec_percent"] = result["current_percent"]
    if result.get("current_percent") is None and os_name == OS_H3C:
        m = re.search(r"(\d+(?:\.\d+)?)\s*%\s+in last 5 seconds", text, re.I)
        if m:
            result["current_percent"] = _num(m.group(1))
    return result


def parse_memory(text: str, os_name: str = OS_HUAWEI) -> dict[str, Any]:
    text = text or ""
    result = hw.parse_huawei_memory(text)
    if result.get("usage_percent") is None:
        for pat in (
            r"(?:Memory|Mem)\s+(?:usage|utilization|used\s+rate|using\s+percentage)\s*(?:is)?\s*[:：=]?\s*(\d+(?:\.\d+)?)\s*%",
            r"(?:Memory|Mem)\s+(?:usage|utilization)\s+(?:ratio|rate)\s*[:：=]?\s*(\d+(?:\.\d+)?)\s*%",
            r"Used\s+Rate\s*[:：=]\s*(\d+(?:\.\d+)?)\s*%",
            r"Memory\s+utilization\s*[:：=]?\s*(\d+(?:\.\d+)?)\s*%",
            r"(\d+(?:\.\d+)?)\s*%\s*(?:of\s+)?memory\s+(?:in\s+use|used|utilization)",
        ):
            m = re.search(pat, text, re.I)
            if m:
                result["usage_percent"] = _num(m.group(1))
                break
    if result.get("usage_percent") is None:
        # 思科: Processor Pool Total: 1048576 Used: 524288 Free: 524288；通用: Memory Total/Used
        m = re.search(r"Processor.*?Total\s*[:：=]?\s*(\d+)\D+Used\s*[:：=]?\s*(\d+)", text, re.I)
        if not m:
            m = re.search(r"(?:Memory|Mem)\s+Total\s*[:：=]?\s*(\d+)\s*(?:MB|KB|bytes)?\D{0,40}?Used\s*[:：=]?\s*(\d+)", text, re.I)
        if m and int(m.group(1)) > 0:
            result["usage_percent"] = round(int(m.group(2)) * 100.0 / int(m.group(1)), 1)
    if result.get("usage_percent") is None:
        # H3C: Total Used Free 表格（KB 或 bytes，单位无关）
        lines = text.splitlines()
        for idx, line in enumerate(lines):
            if re.search(r"\bTotal\b.*\bUsed\b.*\bFree\b", line, re.I) and "total(b)" not in line.lower():
                for nxt in lines[idx + 1: idx + 6]:
                    if nxt.strip().lower().startswith("processor"):
                        break
                    nums = re.findall(r"\d+", nxt)
                    if len(nums) >= 3:
                        total, used = int(nums[0]), int(nums[1])
                        if total > 0 and used <= total:
                            result["usage_percent"] = round(used * 100.0 / total, 1)
                            if len(nums) >= 3:
                                result["total_bytes"] = total
                                result["used_bytes"] = used
                        break
                if result.get("usage_percent") is not None:
                    break
    return result


# ---------------------------------------------------------------------------
# 接口
# ---------------------------------------------------------------------------

def _finish_interfaces(interfaces: list[dict[str, Any]]) -> dict[str, Any]:
    summary = {
        "total": len(interfaces),
        "up": sum(1 for i in interfaces if i["up"]),
        "down": sum(1 for i in interfaces if not i["up"] and not i["admin_down"]),
        "admin_down": sum(1 for i in interfaces if i["admin_down"]),
        "with_errors": sum(1 for i in interfaces if i["in_errors"] > 0 or i["out_errors"] > 0),
    }
    return {"interfaces": interfaces, "summary": summary}


def _mk_interface(name: str, phy: str, protocol: str, admin_down: bool, phy_up: bool, protocol_up: bool,
                  up: bool, in_uti: float | None = None, out_uti: float | None = None,
                  in_err: int = 0, out_err: int = 0) -> dict[str, Any]:
    return {
        "name": name, "phy": phy, "protocol": protocol, "admin_down": admin_down,
        "phy_up": phy_up, "protocol_up": protocol_up, "up": up and not admin_down,
        "in_utilization": in_uti, "out_utilization": out_uti,
        "in_errors": in_err, "out_errors": out_err,
    }


def _parse_h3c_brief(text: str) -> list[dict[str, Any]]:
    """H3C Comware display interface brief:
    Interface            Link Speed   Duplex Type PVID Description
    GE1/0/1              UP   1G(a)   F(a)   A    1    ...
    GE1/0/2              DOWN auto    A      A    1
    GE1/0/3              ADM  auto    A      A    1
    """
    interfaces: list[dict[str, Any]] = []
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.lower().startswith("interface") or "----" in s:
            continue
        toks = s.split()
        if len(toks) < 2:
            continue
        name, link = toks[0], toks[1]
        if not re.match(r"^[A-Za-z][A-Za-z0-9/_.:-]*$", name):
            continue
        low = link.lower()
        if not any(k in low for k in ("up", "down", "adm", "stby", "inactive")):
            continue
        admin_down = ("adm" in low) or low.startswith("*down")
        phy_up = low.startswith("up") and not admin_down
        up = phy_up
        protocol = "up" if up else "down"
        interfaces.append(_mk_interface(name, link, protocol, admin_down, phy_up, up, up))
    return interfaces


def _parse_cisco_brief(text: str) -> list[dict[str, Any]]:
    """思科/锐捷 show ip interface brief:
    Interface              IP-Address      OK? Method Status                Protocol
    GigabitEthernet1/0/1   192.0.2.1       YES manual up                    up
    GigabitEthernet1/0/2   unassigned      YES unset  administratively down down
    """
    interfaces: list[dict[str, Any]] = []
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.lower().startswith("interface") or s.startswith("%"):
            continue
        toks = s.split()
        if len(toks) < 6:
            continue
        low = s.lower()
        if "administratively down" in low:
            admin_down, status, proto = True, "administratively down", toks[-1].lower()
            if proto not in ("up", "down"):
                continue
        else:
            status, proto = toks[-2].lower(), toks[-1].lower()
            if status not in ("up", "down", "deleted", "notconnect") or proto not in ("up", "down"):
                continue
            admin_down = status == "deleted"
        try:
            ok_idx = next(i for i, t in enumerate(toks) if t.upper() in ("YES", "NO"))
        except StopIteration:
            continue
        if ok_idx < 2:
            continue
        name = " ".join(toks[: ok_idx - 1]).strip()
        if not name or not re.match(r"^[A-Za-z]", name):
            continue
        phy_up = status == "up"
        proto_up = proto == "up"
        up = phy_up and proto_up and not admin_down
        interfaces.append(_mk_interface(name, status, proto, admin_down, phy_up, proto_up, up))
    return interfaces


def _parse_generic_interfaces(text: str) -> list[dict[str, Any]]:
    """兼容 show interface / display interface 的概要格式：
    GigabitEthernet0/1 is up, line protocol is up
    Ten-GigabitEthernet1/0/1 is administratively down, line protocol is down
    以及两列表格 Interface / Status。
    """
    interfaces: list[dict[str, Any]] = []
    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        m = re.match(
            r"^([A-Za-z][A-Za-z0-9/_.:-]*(?:\s+\d+(?:/\d+)*)?)\s+is\s+(up|down|administratively\s+down)"
            r"(?:,\s*line protocol is\s+(up|down))?",
            s, re.I,
        )
        if m:
            name = m.group(1).strip()
            status = re.sub(r"\s+", " ", m.group(2).lower())
            proto = (m.group(3) or ("up" if status == "up" else "down")).lower()
            admin_down = "administratively" in status
            phy_up = status == "up"
            proto_up = proto == "up"
            interfaces.append(_mk_interface(name, status, proto, admin_down, phy_up, proto_up, phy_up and proto_up))
            continue
        # 表格：接口名 + 可选 IP/unassigned + 状态（绿盟/山石/天融信/迪普等常见 show interface 格式）
        m = re.match(
            r"^([A-Za-z][A-Za-z0-9/_.:-]*(?:\s+\d+(?:/\d+)*)?)\s+"
            r"(?:(?:\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?|unassigned|dhcp|none)\s+)?"
            r"(up\(s\)|down\(s\)|up|down|administratively\s+down|adm(?:in)?\s*down|inactive|disabled|stby|standby)\b",
            s, re.I,
        )
        if m:
            name = m.group(1).strip()
            st = re.sub(r"\s+", " ", m.group(2).lower())
            admin_down = "admin" in st or st.startswith("adm")
            phy_up = st.startswith("up") and not admin_down
            proto = "up" if phy_up else "down"
            interfaces.append(_mk_interface(name, st, proto, admin_down, phy_up, phy_up, phy_up))
            continue
        # 表格：接口名 + 状态（不含 IP / 速率等数字列）
        toks = s.split()
        if 2 <= len(toks) <= 4 and re.match(r"^[A-Za-z][A-Za-z0-9/_.:-]*$", toks[0]):
            st = toks[1].lower()
            if st in ("up", "down", "up(s)", "adm", "adm(s)", "*down"):
                admin_down = st.startswith("adm") or st == "*down"
                phy_up = st.startswith("up") and not admin_down
                interfaces.append(_mk_interface(toks[0], st, "up" if phy_up else "down", admin_down, phy_up, phy_up, phy_up))
    return interfaces


def parse_interfaces(text: str, os_name: str = OS_HUAWEI) -> dict[str, Any]:
    os_name = normalize_os(os_name) or os_name
    text = text or ""
    if os_name == OS_HUAWEI:
        info = hw.parse_huawei_interfaces(text)
        if info["interfaces"]:
            return info
    parsers: list[Any]
    if os_name == OS_H3C:
        parsers = [hw.parse_huawei_interfaces, _parse_h3c_brief, _parse_cisco_brief, _parse_generic_interfaces]
    elif os_name == OS_CISCO:
        parsers = [_parse_cisco_brief, hw.parse_huawei_interfaces, _parse_h3c_brief, _parse_generic_interfaces]
    elif os_name == OS_RUIJIE:
        parsers = [_parse_cisco_brief, hw.parse_huawei_interfaces, _parse_h3c_brief, _parse_generic_interfaces]
    else:  # 深信服等：多种风格都尝试
        parsers = [hw.parse_huawei_interfaces, _parse_cisco_brief, _parse_h3c_brief, _parse_generic_interfaces]
    for parser in parsers:
        try:
            res = parser(text)
        except Exception:  # noqa: BLE001
            continue
        if isinstance(res, dict):
            if res.get("interfaces"):
                return res
        elif res:
            return _finish_interfaces(res)
    return _finish_interfaces([])


# ---------------------------------------------------------------------------
# 路由 / NTP
# ---------------------------------------------------------------------------

def parse_routing(text: str, os_name: str = OS_HUAWEI) -> dict[str, Any]:
    text = text or ""
    result = hw.parse_huawei_routing_stats(text)
    if result.get("total") is None:
        # 常见键值格式：Total routes: 30 / Active routes: 25
        m = re.search(r"(?mi)^\s*(?:Total|Summary)\s+(?:routes?|prefixes)\s*[:：]\s*(\d+)", text)
        if m:
            result["total"] = int(m.group(1))
        m = re.search(r"(?mi)^\s*Active\s+(?:routes?|prefixes)\s*[:：]\s*(\d+)", text)
        if m:
            result["active"] = int(m.group(1))
        m = re.search(r"(?mi)^\s*(?:Total|Summary)\s+prefixes\s*[:：]\s*(\d+)", text)
        if m and "total" not in result:
            result["total"] = int(m.group(1))
    if result.get("total") is None:
        # 思科/锐捷 show ip route summary：
        # Route Source    Networks    Subnets     Overhead    Memory (bytes)
        # Total           10          2           0           1234
        m = re.search(r"(?mi)^\s*Total\s+(\d+)\s+(\d+)(?:\s+\d+){1,3}\s*$", text)
        if m:
            result["total"] = int(m.group(1)) + int(m.group(2))
            result["active"] = result["total"]
    if result.get("total") is None:
        # show ip route summary 简版：Total routes 10, ...
        m = re.search(r"(?i)Total\s+(?:routes?|route\s+entries|prefixes|entries)\s*[:：]?\s*(\d+)", text)
        if not m:
            m = re.search(r"(?mi)^\s*Total\s*[:：]\s*(\d+)\s*$", text)
        if m:
            result["total"] = int(m.group(1))
    if result.get("total") is not None and result.get("active") is None:
        result["active"] = result["total"]
    if result.get("active") is not None and result.get("total") is None:
        result["total"] = result["active"]
    return result


def parse_ntp(text: str, os_name: str = OS_HUAWEI) -> dict[str, Any]:
    text = text or ""
    low = text.lower()
    result = hw.parse_huawei_ntp(text)
    if result.get("synchronized") is None:
        if re.search(r"not enabled|not configured|disabled|no ntp|ntp is not", low):
            result.update({"enabled": False, "synchronized": False, "status": "未启用"})
        elif re.search(r"unsynchronized|not synchronized|clock is not sync", low):
            result.update({"enabled": True, "synchronized": False, "status": "unsynchronized"})
        elif re.search(r"ntp\s+synchronized\s*[:：=]?\s*(yes|true|1)\b", low):
            result.update({"enabled": True, "synchronized": True, "status": "synchronized"})
        elif re.search(r"ntp\s+synchronized\s*[:：=]?\s*(no|false|0)\b", low):
            result.update({"enabled": True, "synchronized": False, "status": "unsynchronized"})
        elif re.search(r"clock is synchronized|clock status:\s*synchronized|ntp status\s*[:：]?\s*synchronized|synchronized\s*[-,]", low):
            result.update({"enabled": True, "synchronized": True, "status": "synchronized"})
        elif re.search(r"clock is synchronized", low):
            result.update({"enabled": True, "synchronized": True, "status": "synchronized"})
    if result.get("stratum") is None:
        m = re.search(r"stratum\s*[:：]?\s*(\d+)", text, re.I)
        if m:
            result["stratum"] = int(m.group(1))
    if result.get("reference") is None:
        m = re.search(r"reference\s+(?:clock\s+ID\s+)?(?:is\s+|[:：]\s*)?([0-9A-Fa-f.]+)", text, re.I)
        if m:
            result["reference"] = m.group(1)
    return result


# ---------------------------------------------------------------------------
# 基础配置解析
# ---------------------------------------------------------------------------

def _parse_generic_config(text: str) -> dict[str, Any]:
    """解析思科 IOS / 锐捷 RGOS / 深信服等厂商的 running-config 关键安全项。"""
    sysname = None
    ssh_enabled = False
    telnet_enabled = False
    ssh_port = None
    ntp_servers: list[str] = []
    loghosts: list[str] = []
    snmp_configured = False
    snmp_versions: set[str] = set()
    local_users: set[str] = set()
    in_vty = False

    for raw in (text or "").splitlines():
        line = raw.rstrip()
        s = line.strip()
        if not s or s.startswith("!"):
            if s.startswith("!"):
                in_vty = False
            continue
        is_sub = bool(line[:1].isspace())
        if not is_sub:
            in_vty = False

        if re.match(r"^(?:line\s+vty|user-interface\s+vty)\b", s):
            in_vty = True
            continue
        if re.match(r"^transport\s+input\s+(.+)$", s, re.I):
            modes = [x.strip().lower() for x in re.split(r"[\s,]+", s.split(None, 2)[2]) if x.strip()]
            if any(x in modes for x in ("ssh", "all")):
                ssh_enabled = True
            if any(x in modes for x in ("telnet", "all")):
                telnet_enabled = True
            continue
        if is_sub and in_vty and re.match(r"^(?:protocol|transport)\s+(?:inbound|input)\b", s, re.I):
            low = s.lower()
            if "ssh" in low or "all" in low:
                ssh_enabled = True
            if "telnet" in low or "all" in low:
                telnet_enabled = True
            continue

        m = re.match(r"^(?:sysname|hostname|system\s+name)\s+(\S+)", s, re.I)
        if m:
            if sysname is None:
                sysname = m.group(1)
            continue
        m = re.match(r"^(?:ip\s+ssh\s+port|ssh\s+server\s+port|ssh\s+port)\s+(\d+)", s, re.I)
        if m:
            ssh_port = m.group(1)
            continue
        if re.match(r"^(?:ip\s+ssh\b|ssh\s+server\s+enable|ssh\s+service\s+enable|ssh-service\s+enable|"
                    r"stelnet\s+(?:ipv4\s+|ipv6\s+)?server\s+enable|"
                    r"ssh-server\s+enable|ssh\s+enable|service\s+ssh\s+enable|enable\s+service\s+ssh-server)\b", s, re.I):
            ssh_enabled = True
            continue
        if re.match(r"^(?:telnet\s+server\s+enable|telnet-server\s+enable|telnet\s+enable|service\s+telnet\s+enable|"
                    r"enable\s+service\s+telnet-server)\b", s, re.I):
            telnet_enabled = True
            continue
        m = re.match(r"^ntp\s+(?:server|peer|host)\s+(?:vrf\s+\S+\s+|ipv6\s+|source\s+\S+\s+)?(\S+)", s, re.I)
        if m:
            ntp_servers.append(m.group(1))
            continue
        m = re.match(r"^ntp-service\s+(?:ipv6\s+)?(?:unicast-server|unicast-peer|server)\s+(?:\S+\s+)?(\S+)", s, re.I)
        if m:
            ntp_servers.append(m.group(1))
            continue
        m = re.match(r"^(?:logging\s+host|logging\s+server|loghost|info-center\s+loghost)\s+(?:vrf\s+\S+\s+)?(?:ipv6\s+)?(\S+)", s, re.I)
        if not m:
            m = re.match(r"^logging\s+(?:vrf\s+\S+\s+)?(\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]{2,})\b", s)
        if m:
            loghosts.append(m.group(1))
            continue
        if re.match(r"^snmp-(?:server|agent)\b", s, re.I):
            snmp_configured = True
            if re.match(r"^snmp-server\s+community\b", s, re.I):
                snmp_versions.add("v2c")
            if re.match(r"^snmp-server\s+(?:user|group)\b", s, re.I):
                snmp_versions.add("v3")
            ms = re.match(r"^snmp-agent\s+sys-info\s+version\s+(.+)$", s, re.I)
            if ms:
                snmp_versions.update(v.lower() for v in re.findall(r"v[123][a-z]?", ms.group(1), re.I))
            if re.match(r"^snmp-agent\s+usm-user\b", s, re.I):
                snmp_versions.add("v3")
            if re.match(r"^snmp-server\s+host\b", s, re.I):
                snmp_versions.add("v3" if " version 3" in s.lower() else "v2c")
            continue
        m = re.match(r"^(?:username|local-user|manager-user)\s+(\S+)", s, re.I)
        if m:
            local_users.add(m.group(1))
            continue
        m = re.match(r"^user\s+(\S+)\s+(?:password|privilege|role|level)\b", s, re.I)
        if m:
            local_users.add(m.group(1))
    return {
        "sysname": sysname,
        "ssh_enabled": ssh_enabled,
        "ssh_port": ssh_port,
        "telnet_enabled": telnet_enabled,
        "ntp_servers": sorted(set(ntp_servers)),
        "loghosts": sorted(set(loghosts)),
        "snmp_configured": snmp_configured,
        "snmp_versions": sorted(snmp_versions),
        "local_user_count": len(local_users),
    }


def parse_config(text: str, os_name: str = OS_HUAWEI) -> dict[str, Any]:
    os_name = normalize_os(os_name) or os_name
    text = text or ""
    if os_name in (OS_HUAWEI, OS_H3C):
        return hw.parse_huawei_config(text)
    return _parse_generic_config(text)


# ---------------------------------------------------------------------------
# 采集流程
# ---------------------------------------------------------------------------

def _looks_like_error(out: str) -> bool:
    if not out or not out.strip():
        return True
    head = "\n".join([ln for ln in out.splitlines() if ln.strip()][:6]).lower()
    markers = (
        "unrecognized command", "unknown command", "invalid input", "invalid command", "invalid parameter",
        "ambiguous command", "incomplete command", "wrong parameter", "too many parameters", "not enough parameters",
        "command not found", "command is not found", "not supported", "syntax error", "permission denied",
        "authorization failed", "% invalid", "% unrecognized", "% incomplete", "% ambiguous", "% error",
        "error: ", "error:", "failed to execute", "not allowed",
    )
    return any(m in head for m in markers)


def collect_network(device: Device, conn: NetworkConnection, settings: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str], list[str]]:
    raw: dict[str, str] = {}
    errors: list[str] = []
    cmd_timeout = int(settings.get("command_timeout", 30))
    cfg_timeout = int(settings.get("config_timeout", 90))
    os_name = normalize_os(device.os) or device.os
    cmds = vendor_commands(os_name)

    def run_first(label: str, commands: tuple[str, ...], tmo: int) -> str:
        last_reason = "无可用命令"
        for command in commands:
            try:
                out = conn.send(command, timeout=tmo)
            except CommandFailed as exc:
                last_reason = str(exc)
                continue
            if out and not _looks_like_error(out):
                raw[label] = out
                return out
            first = next((ln.strip() for ln in (out or "").splitlines() if ln.strip()), "")
            last_reason = f"设备返回错误或空输出 {first[:120]}"
        errors.append(f"{label}: {last_reason}")
        raw[label] = f"__ERROR__ {last_reason}"
        return ""

    def first_commands(label: str) -> tuple[str, ...]:
        return tuple(cmds.get(label) or ())

    version_out = run_first("version", first_commands("version") or ("display version", "show version"), cmd_timeout)
    cpu_out = run_first("cpu", first_commands("cpu") or ("display cpu-usage", "show processes cpu"), cmd_timeout)
    mem_out = run_first("memory", first_commands("memory") or ("display memory-usage", "show processes memory"), cmd_timeout)
    intf_out = run_first("interfaces", first_commands("interfaces") or ("display interface brief", "show ip interface brief"), cmd_timeout)
    route_out = run_first("routing", first_commands("routing") or ("display ip routing-table statistics", "show ip route summary"), cmd_timeout)
    ntp_out = run_first("ntp", first_commands("ntp") or ("display ntp-service status", "show ntp status"), cmd_timeout)
    config_out = run_first("config", first_commands("config") or ("display current-configuration", "show running-config"), cfg_timeout)

    metrics: dict[str, Any] = {
        "version": parse_version(version_out, os_name),
        "cpu": parse_cpu(cpu_out, os_name),
        "memory": parse_memory(mem_out, os_name),
        "interface_info": parse_interfaces(intf_out, os_name),
        "routing": parse_routing(route_out, os_name),
        "ntp": parse_ntp(ntp_out, os_name),
    }
    if config_out and not config_out.startswith("__ERROR__"):
        cfg = parse_config(config_out, os_name)
        metrics["config_basic"] = cfg
        if cfg.get("sysname"):
            metrics["version"]["sysname"] = cfg["sysname"]
    # 资产档案 / 硬件清单（只读；不支持的命令只记录说明，不加入主巡检错误列表）
    if hardware_enabled(device, settings):
        try:
            hw, hw_raw = collect_network_hardware(
                device, conn, settings, metrics.get("version") or {}, version_out,
            )
            if hw:
                metrics["hardware"] = hw
                for k, v in hw_raw.items():
                    raw[k] = v
        except Exception as exc:  # noqa: BLE001
            metrics["hardware"] = {
                "kind": "network", "notes": [f"硬件信息采集异常: {type(exc).__name__}: {exc}"],
            }
    return metrics, raw, errors
