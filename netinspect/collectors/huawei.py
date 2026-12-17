"""华为 VRP 设备采集（USG6315E 防火墙 / S5731S-H 交换机），全部为 display 只读命令。"""
from __future__ import annotations

import re
from typing import Any

from ..config import Device
from ..connectors import CommandFailed, HuaweiConnection


# ---------------------------------------------------------------------------
# 纯解析函数
# ---------------------------------------------------------------------------

def _parse_uptime_seconds(text: str) -> int | None:
    if not text:
        return None
    units = {
        "year": 365 * 86400, "years": 365 * 86400,
        "week": 7 * 86400, "weeks": 7 * 86400,
        "day": 86400, "days": 86400,
        "hour": 3600, "hours": 3600,
        "minute": 60, "minutes": 60,
        "second": 1, "seconds": 1,
    }
    total = 0
    found = False
    for num, unit in re.findall(r"(\d+)\s*(year|years|week|weeks|day|days|hour|hours|minute|minutes|second|seconds)", text, re.I):
        total += int(num) * units[unit.lower()]
        found = True
    return total if found else None


def parse_huawei_version(text: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "model": None, "vrp_version": None, "software_version": None,
        "patch": None, "uptime_text": None, "uptime_seconds": None, "uptime_days": None,
    }
    m = re.search(r"(?m)^\s*(?:HUAWEI\s+)?([A-Za-z][A-Za-z0-9-]*)\b[^\n]*?\buptime is\s+(.+?)\s*$", text)
    if m:
        result["model"] = m.group(1)
        result["uptime_text"] = m.group(2).strip()
        secs = _parse_uptime_seconds(m.group(2))
        if secs is not None:
            result["uptime_seconds"] = secs
            result["uptime_days"] = round(secs / 86400, 1)
    m = re.search(r"VRP\s*\(R\)\s*software,\s*Version\s+([^\s(]+)\s*\(([^)]+)\)", text, re.I)
    if m:
        result["vrp_version"] = m.group(1)
        result["software_version"] = m.group(2).strip()
    else:
        m = re.search(r"Version\s+([0-9][^\s(]*)\s*\(([^)]+)\)", text)
        if m:
            result["vrp_version"] = m.group(1)
            result["software_version"] = m.group(2).strip()
    m = re.search(r"(?:PATCH|Patch)\s*(?:Version|version)?\s*[:=]?\s*([A-Za-z0-9._-]+)", text)
    if m:
        result["patch"] = m.group(1)
    if not result["uptime_text"]:
        m2 = re.search(r"uptime is\s+(.+?)\s*$", text, re.M)
        if m2:
            result["uptime_text"] = m2.group(1).strip()
            secs = _parse_uptime_seconds(m2.group(1))
            if secs is not None:
                result["uptime_seconds"] = secs
                result["uptime_days"] = round(secs / 86400, 1)
    return result


def _num(value: str | None) -> float | int | None:
    if value is None:
        return None
    try:
        f = float(value)
    except ValueError:
        return None
    return int(f) if f.is_integer() else round(f, 1)


def parse_huawei_cpu(text: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "current_percent": None, "max_percent": None,
        "five_sec_percent": None, "one_min_percent": None, "five_min_percent": None,
    }
    # S5731: CPU Usage : 4% Max: 59%
    # USG6315E: CPU Usage : 28.2% Max: 62.0%
    usages = re.findall(r"CPU Usage\s*:\s*(\d+(?:\.\d+)?)\s*%(?:\s*Max\s*:\s*(\d+(?:\.\d+)?)\s*%)?", text)
    if usages:
        currents = [float(u[0]) for u in usages]
        result["current_percent"] = _num(str(max(currents)))
        maxes = [float(u[1]) for u in usages if u[1]]
        if maxes:
            result["max_percent"] = _num(str(max(maxes)))
    # S5731: CPU utilization for five seconds: 4%: one minute: 4%: five minutes: 4%
    # USG6315E: CPU utilization for ten seconds: 28.2% : one minute: 23.1% : five minutes: 21.8%
    m = re.search(
        r"CPU utilization for (?:five|ten) seconds:\s*(\d+(?:\.\d+)?)%(?:\s*/\s*\d+(?:\.\d+)?%)?\s*[:;]\s*"
        r"one minute:\s*(\d+(?:\.\d+)?)%\s*[:;]\s*five minutes:\s*(\d+(?:\.\d+)?)%",
        text, re.I,
    )
    if m:
        result["five_sec_percent"] = _num(m.group(1))
        result["one_min_percent"] = _num(m.group(2))
        result["five_min_percent"] = _num(m.group(3))
        if result["current_percent"] is None:
            result["current_percent"] = _num(m.group(1))
    return result


def parse_huawei_memory(text: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "usage_percent": None, "device_usage_percent": None, "dynamic_usage_percent": None,
        "five_sec_percent": None, "one_min_percent": None, "five_min_percent": None,
    }
    # USG6315E 输出先给出管理面利用率，随后给出 slot 设备整机利用率；S5731 仅一条
    pcts = [int(x) for x in re.findall(r"Memory Using Percentage(?: Is)?\s*:\s*(\d+)\s*%", text, re.I)]
    if pcts:
        result["usage_percent"] = pcts[0]
        if len(pcts) > 1:
            result["device_usage_percent"] = pcts[1]
    m = re.search(r"Dynamic Memory Using Percentage(?: Is)?\s*:\s*(\d+)\s*%", text, re.I)
    if m:
        result["dynamic_usage_percent"] = int(m.group(1))
    m = re.search(
        r"Memory utilization\s+for five seconds:\s*(\d+)%(?:/\d+%)?;\s*one minute:\s*(\d+)%;\s*five minutes:\s*(\d+)%",
        text, re.I,
    )
    if m:
        result["five_sec_percent"] = int(m.group(1))
        result["one_min_percent"] = int(m.group(2))
        result["five_min_percent"] = int(m.group(3))
        if result["usage_percent"] is None:
            result["usage_percent"] = int(m.group(1))
    return result


def _pct(value: str) -> float | None:
    if value in ("--", "-", ""):
        return None
    try:
        return float(value.rstrip("%"))
    except ValueError:
        return None


def parse_huawei_interfaces(text: str) -> dict[str, Any]:
    interfaces: list[dict[str, Any]] = []
    line_re = re.compile(
        r"^\s*([A-Za-z][A-Za-z0-9/_.:-]*)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s*$"
    )
    for line in text.splitlines():
        if "Interface" in line and "PHY" in line:
            continue
        if "more" in line.lower() and "----" in line:
            continue
        m = line_re.match(line)
        if not m:
            continue
        name, phy, proto, in_uti, out_uti, in_err, out_err = m.groups()
        if phy.lower() in ("phy", "physical"):
            continue
        admin_down = phy.startswith("*")
        phy_up = phy.lower().startswith("up")
        oper_up = phy_up and not admin_down
        proto_up = proto.lower().startswith("up")
        interfaces.append({
            "name": name,
            "phy": phy,
            "protocol": proto,
            "admin_down": admin_down,
            "phy_up": phy_up,
            "protocol_up": proto_up,
            "up": oper_up and proto_up,
            "in_utilization": _pct(in_uti),
            "out_utilization": _pct(out_uti),
            "in_errors": int(in_err),
            "out_errors": int(out_err),
        })
    summary = {
        "total": len(interfaces),
        "up": sum(1 for i in interfaces if i["up"]),
        "down": sum(1 for i in interfaces if not i["up"] and not i["admin_down"]),
        "admin_down": sum(1 for i in interfaces if i["admin_down"]),
        "with_errors": sum(1 for i in interfaces if i["in_errors"] > 0 or i["out_errors"] > 0),
    }
    return {"interfaces": interfaces, "summary": summary}


def parse_huawei_routing_stats(text: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    # 旧式键值格式（部分 VRP 版本）
    for key, val in re.findall(r"(?mi)^\s*(Total|Active|Added|Deleted|Freed)\s*:\s*(\d+)", text):
        result[key.lower()] = int(val)
    m = re.search(r"(?mi)^\s*Summary Prefixes\s*:\s*(\d+)", text)
    if m:
        result["summary_prefixes"] = int(m.group(1))
    # 真实表格式输出：
    # Proto     total      active      added        deleted      freed
    # Total     27         25          136          109          109
    rows: dict[str, list[int]] = {}
    for m in re.finditer(
        r"(?mi)^\s*(Total|DIRECT|STATIC|RIP|OSPF|IS-IS|BGP|UNR)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$", text
    ):
        rows[m.group(1).lower()] = [int(m.group(i)) for i in range(2, 7)]
    if "total" in rows:
        total, active, added, deleted, freed = rows["total"]
        result.setdefault("total", total)
        result.setdefault("active", active)
        result.setdefault("added", added)
        result.setdefault("deleted", deleted)
        result.setdefault("freed", freed)
    elif "summary_prefixes" in result and "total" not in result:
        result["total"] = result["summary_prefixes"]
        result["active"] = sum(v[1] for k, v in rows.items() if k != "total")
    if rows:
        result["protocols"] = {
            k: {"total": v[0], "active": v[1]} for k, v in rows.items() if k != "total"
        }
    return result


def parse_huawei_ntp(text: str) -> dict[str, Any]:
    result: dict[str, Any] = {"status": None, "synchronized": None, "stratum": None, "reference": None, "enabled": None}
    low = text.lower()
    if "not enabled" in low or "unsynchronized" in low and "clock status" not in low:
        if "not enabled" in low:
            result["enabled"] = False
            result["synchronized"] = False
            result["status"] = "未启用"
    m = re.search(r"clock status:\s*([^\r\n]+)", text, re.I)
    if m:
        status = m.group(1).strip()
        result["status"] = status
        result["enabled"] = True
        result["synchronized"] = status.lower().startswith("synchronized")
    m = re.search(r"clock stratum:\s*(\d+)", text, re.I)
    if m:
        result["stratum"] = int(m.group(1))
    m = re.search(r"reference clock ID:\s*(\S+)", text, re.I)
    if m:
        result["reference"] = m.group(1)
    return result


def parse_huawei_config(text: str) -> dict[str, Any]:
    lines = [ln.rstrip() for ln in text.splitlines()]
    sysname = None
    telnet_cmd = False
    ssh_enabled = False
    telnet_inbound = False
    ntp_servers: list[str] = []
    loghosts: list[str] = []
    snmp_configured = False
    snmp_versions: list[str] = []
    local_users: list[str] = []
    ssh_port: str | None = None
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^sysname\s+(\S+)", s)
        if m and sysname is None:
            sysname = m.group(1)
            continue
        # 交换机: stelnet server enable；USG6315E: stelnet ipv4 server enable / ssh server enable
        if re.match(r"^(?:stelnet\s+(?:ipv4\s+|ipv6\s+)?server\s+enable|ssh\s+server\s+enable)$", s):
            ssh_enabled = True
        elif s == "telnet server enable":
            telnet_cmd = True
        elif re.match(r"^protocol inbound\s+(telnet|all)\b", s):
            telnet_inbound = True
        m = re.match(r"^ssh server port\s+(\d+)", s)
        if m:
            ssh_port = m.group(1)
        m = re.match(r"^ntp-service\s+(?:ipv6\s+)?(?:unicast-server|unicast-peer)\s+(\S+)", s)
        if m:
            ntp_servers.append(m.group(1))
        m = re.match(r"^info-center loghost\s+(?:ipv6\s+)?(\S+)", s)
        if m:
            loghosts.append(m.group(1))
        if s.startswith("snmp-agent"):
            snmp_configured = True
            m = re.match(r"^snmp-agent sys-info version\s+(.+)$", s)
            if m:
                snmp_versions.extend(re.findall(r"v[123][a-z]?", m.group(1)))
        # 交换机本地用户: local-user xxx；USG6315E 本地用户: manager-user xxx
        m = re.match(r"^(?:local-user|manager-user)\s+(\S+)", s)
        if m:
            local_users.append(m.group(1))
    return {
        "sysname": sysname,
        "ssh_enabled": ssh_enabled,
        "ssh_port": ssh_port,
        "telnet_enabled": telnet_cmd or telnet_inbound,
        "ntp_servers": sorted(set(ntp_servers)),
        "loghosts": sorted(set(loghosts)),
        "snmp_configured": snmp_configured,
        "snmp_versions": sorted(set(snmp_versions)),
        "local_user_count": len(set(local_users)),
    }


# ---------------------------------------------------------------------------
# 采集流程
# ---------------------------------------------------------------------------

def collect_huawei(device: Device, conn: HuaweiConnection, settings: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str], list[str]]:
    raw: dict[str, str] = {}
    errors: list[str] = []
    cmd_timeout = int(settings.get("command_timeout", 30))
    cfg_timeout = int(settings.get("config_timeout", 90))

    def run(label: str, command: str, tmo: int) -> str:
        try:
            out = conn.send(command, timeout=tmo)
            raw[label] = out
            low = out.lower()
            if "unrecognized command" in low or "error: " in low[:200].lower():
                first = next((ln.strip() for ln in out.splitlines() if ln.strip()), "")
                errors.append(f"{label}: 设备返回错误 {first[:120]}")
            return out
        except CommandFailed as exc:
            errors.append(f"{label}: {exc}")
            raw[label] = f"__ERROR__ {exc}"
            return ""

    version_out = run("version", "display version", cmd_timeout)
    cpu_out = run("cpu", "display cpu-usage", cmd_timeout)
    mem_out = run("memory", "display memory-usage", cmd_timeout)
    intf_out = run("interfaces", "display interface brief", cmd_timeout)
    route_out = run("routing", "display ip routing-table statistics", cmd_timeout)
    ntp_out = run("ntp", "display ntp-service status", cmd_timeout)
    config_out = run("config", "display current-configuration", cfg_timeout)

    metrics: dict[str, Any] = {
        "version": parse_huawei_version(version_out),
        "cpu": parse_huawei_cpu(cpu_out),
        "memory": parse_huawei_memory(mem_out),
        "interface_info": parse_huawei_interfaces(intf_out),
        "routing": parse_huawei_routing_stats(route_out),
        "ntp": parse_huawei_ntp(ntp_out),
    }
    if config_out and not config_out.startswith("__ERROR__"):
        cfg = parse_huawei_config(config_out)
        metrics["config_basic"] = cfg
        if cfg.get("sysname"):
            metrics["version"]["sysname"] = cfg["sysname"]
    return metrics, raw, errors
