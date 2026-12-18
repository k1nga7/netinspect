"""Zabbix 只读采集（用于汇总 SNMP / Agent 监控数据）。

两种只读接入方式：
1. 配置了 ZABBIX_TOKEN 时调用 Zabbix JSON-RPC API（只调用 get 类只读接口）；
2. 未配置 Token 时，经指定 Zabbix 服务器 SSH 只读查询本机 Zabbix 数据库（仅 SELECT），
   同样按网段白名单与名称排除关键字过滤，只读取纳管内网主机。
"""
from __future__ import annotations

import base64
import ipaddress
import json
import re
import shlex
from datetime import datetime
from typing import Any

import requests

from .config import Device
from .models import Finding
from .monitoring import DEFAULT_ZABBIX_INCLUDE_NETWORKS, discover_zabbix_api, zabbix_api_candidates

SEVERITY_LABEL = {"0": "未分类", "1": "信息", "2": "警告", "3": "一般严重", "4": "严重", "5": "灾难"}
SEVERITY_MAP = {"5": "critical", "4": "critical", "3": "warning", "2": "warning", "1": "info", "0": "info"}
AVAILABLE_LABEL = {"0": "未知", "1": "可用", "2": "不可用"}

# 关键监控项关键字（API 与数据库两条路径共用同一份小写规则；SQL 侧使用 LOWER(...) LIKE '%kw%' 而不是 REGEXP，
# 避免不同 MySQL/MariaDB 版本 / 排序规则下 REGEXP 大小写敏感、ICU/PCRE 行为差异导致 h3cCPUHealthStatus 等被漏读）
_ITEM_KEYWORD_TERMS = (
    "cpu", "mem", "uptime", "temperature", "temp", "health", "fan", "fanspeed", "power", "disk",
    "ifhcinoctets", "ifhcoutoctets", "ifinoctets", "ifoutoctets", "net.if.",
    "ifinerrors", "ifouterrors", "ifoperstatus", "ifadminstatus", "icmpping", "agent.ping",
    "vfs.fs.size", "system.swap", "system.run", "packages",
)
_ITEM_KEYWORDS = re.compile("|".join(re.escape(t) for t in _ITEM_KEYWORD_TERMS), re.I)
_HIGH_PRIORITY = re.compile(r"cpu|mem|temp|uptime|icmpping|agent\.ping|vfs\.fs\.size|health|fan|power|disk", re.I)
_MEASURE_PRIORITY = re.compile(
    r"inlet|outlet|temp(?:erature)?.*(?:read|value)|read.*temp|"
    r"(?:cpu|processor).*(?:usage|util|load)|(?:usage|util|load).*cpu|"
    r"mem(?:ory)?.*(?:usage|util|avail|free|used|total)|"
    r"uptime|icmpping|agent\.ping|vfs\.fs\.size|system\.swap",
    re.I,
)
_ERROR_PRIORITY = re.compile(r"error|operstatus|adminstatus", re.I)
_IF_COUNTER_PRIORITY = re.compile(r"ifhcinoctets|ifhcoutoctets|ifinoctets|ifoutoctets|net\.if\.|ifinerrors|ifouterrors", re.I)


def _item_priority(key: str, name: str = "") -> int:
    """关键指标排序：核心读数/利用率 > 单值健康状态 > 索引传感器/接口计数 > 其他。"""
    text = f"{key} {name}".lower()
    indexed = re.search(r"\[\d+\]", text) is not None
    if _MEASURE_PRIORITY.search(text):
        return 1 if indexed else 0
    if _HIGH_PRIORITY.search(text):
        if re.search(r"\[#", text):
            return 4
        if re.search(r"health|entirety", text):
            return 1 if (not indexed or "[0]" in text) else 3
        if re.search(r"fanspeed|powercost|reading", text):
            return 2
        return 3 if indexed else 2
    if _ERROR_PRIORITY.search(text):
        return 2 if not indexed else 3
    if _IF_COUNTER_PRIORITY.search(text):
        return 2
    return 4


def _configured_networks(zcfg: dict[str, Any]) -> list[str]:
    """读取网段白名单；未配置时使用常用内网网段默认值（仍排除公网与排除关键字主机）。"""
    nets = [str(n).strip() for n in (zcfg.get("include_networks") or []) if str(n).strip()]
    return nets or list(DEFAULT_ZABBIX_INCLUDE_NETWORKS)


def zabbix_filter_note(zcfg: dict[str, Any]) -> str:
    """报告中的扫描范围说明（不含凭据），明确显示生效的网段与排除关键字。"""
    nets = _configured_networks(zcfg)
    kws = [str(k).strip() for k in (zcfg.get("exclude_name_keywords") or []) if str(k).strip()]
    parts = ["扫描范围（内网网段）：" + "、".join(nets)]
    if kws:
        parts.append("排除主机名关键字：" + "、".join(kws))
    parts.append("范围外或命中排除关键字的主机未读取，也未统计其数量")
    return "；".join(parts)


def _keyword_like_condition(dialect: str, key_expr: str, name_expr: str) -> str:
    """生成大小写不敏感的监控项关键字 LIKE 条件（MySQL/MariaDB 与 PostgreSQL 通用思路，避免 REGEXP 差异）。"""
    if dialect == "postgres":
        expr = f"LOWER(COALESCE({key_expr},'') || ' ' || COALESCE({name_expr},''))"
    else:
        expr = f"LOWER(CONCAT({key_expr},' ',{name_expr}))"
    parts = [f"{expr} LIKE '%{term}%'" for term in _ITEM_KEYWORD_TERMS]
    return "(" + " OR ".join(parts) + ")"


class ZabbixError(Exception):
    pass


def _iso(ts: Any) -> str:
    try:
        n = int(float(ts))
        if n <= 0:
            return ""
        return datetime.fromtimestamp(n).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OSError, OverflowError):
        return ""


def _ip_allowed(ip: str, networks: list[ipaddress._BaseNetwork]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def _host_allowed(host: dict[str, Any], networks: list[ipaddress._BaseNetwork], exclude_keywords: list[str]) -> bool:
    names = f"{host.get('name', '')} {host.get('host', '')}".lower()
    for kw in exclude_keywords:
        if kw and kw.lower() in names:
            return False
    for intf in host.get("interfaces", []) or []:
        if _ip_allowed(str(intf.get("ip", "")), networks):
            return True
    return False


class ZabbixClient:
    def __init__(self, url: str, token: str, timeout: int = 20) -> None:
        self.url = url
        self.token = token
        self.timeout = timeout
        self._id = 0
        self.session = requests.Session()
        self.session.headers.update({
            "Content-Type": "application/json-rpc",
            "Authorization": f"Bearer {token}",
        })

    def call(self, method: str, params: dict[str, Any] | None = None) -> Any:
        self._id += 1
        payload = {"jsonrpc": "2.0", "method": method, "params": params or {}, "id": self._id}
        try:
            resp = self.session.post(self.url, json=payload, timeout=self.timeout)
        except requests.RequestException as exc:
            raise ZabbixError(f"无法连接 Zabbix API: {exc}") from exc
        if resp.status_code != 200:
            raise ZabbixError(f"Zabbix API HTTP {resp.status_code}")
        try:
            data = resp.json()
        except ValueError as exc:
            raise ZabbixError("Zabbix API 返回了非 JSON 内容") from exc
        if "error" in data:
            err = data["error"]
            raise ZabbixError(f"Zabbix API 错误: {err.get('message')} {err.get('data')}".strip())
        return data.get("result")


def _build_zabbix_result(
    zcfg: dict[str, Any],
    devices: list[Device],
    raw_hosts: list[dict[str, Any]],
    raw_problems: list[dict[str, Any]],
    raw_items: list[dict[str, Any]],
    *,
    source: str,
    source_label: str,
    excluded_names: list[str] | None = None,
) -> dict[str, Any]:
    """把 API 或数据库查询得到的原始数据归一化为报告使用的汇总结构。"""
    max_items = int(zcfg.get("max_items_per_host", 60))
    allowed: list[dict[str, Any]] = []
    for h in raw_hosts:
        allowed.append({
            "hostid": str(h.get("hostid")),
            "host": h.get("host", ""),
            "name": h.get("name", h.get("host", "")),
            "status": str(h.get("status", "0")),
            "interfaces": h.get("interfaces", []) or [],
        })
    allowed_ids = [h["hostid"] for h in allowed]
    allowed_id_set = set(allowed_ids)
    host_name_by_id = {h["hostid"]: h["name"] for h in allowed}
    now_ts = datetime.now().timestamp()

    # 当前未解决的问题
    problems_by_host: dict[str, list[dict[str, Any]]] = {hid: [] for hid in allowed_ids}
    all_problems: list[dict[str, Any]] = []
    seen_problem_keys: set[tuple[str, str]] = set()
    for p in raw_problems:
        hosts = p.get("hosts") or []
        if not hosts:
            continue
        for ph in hosts:
            hid = str(ph.get("hostid", ""))
            if hid not in allowed_id_set:
                continue
            key = (str(p.get("eventid", "")), hid)
            if key in seen_problem_keys:
                continue
            seen_problem_keys.add(key)
            sev = str(p.get("severity", "0"))
            clock = int(float(p.get("clock", 0) or 0))
            entry = {
                "eventid": p.get("eventid"),
                "name": p.get("name", ""),
                "severity": sev,
                "severity_label": SEVERITY_LABEL.get(sev, sev),
                "clock": clock,
                "since": _iso(clock),
                "duration_sec": max(0, int(now_ts - clock)),
                "acknowledged": str(p.get("acknowledged", "0")) == "1",
            }
            problems_by_host[hid].append(entry)
            all_problems.append({**entry, "hostid": hid, "host_name": host_name_by_id.get(hid, ph.get("name", ""))})

    # 关键监控指标（只取启用条目）
    items_by_host: dict[str, list[dict[str, Any]]] = {hid: [] for hid in allowed_ids}
    for it in raw_items:
        key = f"{it.get('key_', '')} {it.get('name', '')}"
        if not _ITEM_KEYWORDS.search(key):
            continue
        lastclock = str(it.get("lastclock", "0") or "0")
        lastvalue = str(it.get("lastvalue", "") if it.get("lastvalue") is not None else "")
        if lastclock in ("", "0") or lastvalue == "":
            continue
        hid = it.get("hostid")
        if not hid:
            hs = it.get("hosts") or []
            hid = hs[0].get("hostid") if hs else None
        hid = str(hid)
        if hid not in items_by_host:
            continue
        value: Any = lastvalue
        try:
            f = float(lastvalue)
            if f == f and abs(f) != float("inf"):
                if abs(f) < 1e15:
                    value = int(f) if f.is_integer() else round(f, 2)
                else:
                    value = lastvalue
        except (TypeError, ValueError):
            pass
        item_name = str(it.get("name", "") or "")
        item_key = str(it.get("key_", "") or "")
        items_by_host[hid].append({
            "itemid": it.get("itemid"), "name": item_name, "key": item_key,
            "value": value, "raw_value": lastvalue, "units": it.get("units", ""),
            "lastclock": _iso(lastclock), "state": str(it.get("state", "0")),
            "priority": _item_priority(item_key, item_name),
        })
    for hid in allowed_ids:
        items = sorted(items_by_host[hid], key=lambda x: (x["priority"], x["name"].lower(), x["key"].lower()))
        items_by_host[hid] = items[:max_items]

    # 映射到资产清单中的设备
    by_zabbix_name = {d.zabbix_host.casefold(): d for d in devices if d.zabbix_host}
    by_ip = {d.host: d for d in devices}
    host_entries: list[dict[str, Any]] = []
    findings: list[Finding] = []
    attached_by_device: dict[str, dict[str, Any]] = {}
    for h in allowed:
        hid = h["hostid"]
        intfs = h.get("interfaces") or []
        main = next((i for i in intfs if str(i.get("main", "")) == "1"), intfs[0] if intfs else {})
        ip = str(main.get("ip", ""))
        avail = str(main.get("available", "0"))
        status = str(h.get("status", "0"))
        device = by_zabbix_name.get(str(h.get("name", "")).casefold()) or by_ip.get(ip)
        target_id = device.id if device else f"zabbix:{hid}"
        target_name = device.name if device else str(h.get("name", h.get("host", "")))
        region = device.region if device else "HQ"
        problems = sorted(problems_by_host.get(hid, []), key=lambda p: (-int(p["severity"]), -p["clock"]))
        entry = {
            "hostid": hid, "name": h.get("name", ""), "technical_name": h.get("host", ""),
            "ip": ip, "port": main.get("port"), "available": avail,
            "available_label": AVAILABLE_LABEL.get(avail, avail), "enabled": status == "0",
            "target_id": target_id, "target_name": target_name, "mapped": device is not None,
            "problems": problems, "items": items_by_host.get(hid, []),
        }
        host_entries.append(entry)
        if device:
            attached_by_device[device.id] = entry

        # 可用性告警
        if status == "0" and avail == "2":
            findings.append(Finding(
                rule_id=f"zabbix.host.unavailable.{hid}", severity="critical", target_id=target_id,
                target_name=target_name, region=region, category="zabbix",
                title="Zabbix 主机不可用", detail=f"Zabbix 显示主机 {entry['name']} ({ip}) 接口不可用",
                actual="不可用", expected="可用", suggestion="请在 Zabbix 与设备侧核实 SNMP/Agent 可达性及采集状态。", source="zabbix",
            ))
        # 当前问题告警
        for p in problems:
            sev = SEVERITY_MAP.get(p["severity"], "info")
            findings.append(Finding(
                rule_id=f"zabbix.problem.{p['eventid']}", severity=sev, target_id=target_id,
                target_name=target_name, region=region, category="zabbix",
                title=f"Zabbix 告警：{p['name']}",
                detail=f"主机 {entry['name']}，级别 {p['severity_label']}，开始时间 {p['since']}",
                actual=p["severity_label"], expected="无告警", suggestion="请在 Zabbix 或设备侧核实处理并确认是否已恢复。", source="zabbix",
            ))

    excluded = list(excluded_names or [])
    return {
        "status": "ok",
        "url": source_label,
        "source": source,
        "retrieved_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "host_count": len(host_entries),
        "excluded_count": len(excluded),
        "excluded_names": excluded,
        "problem_count": len(all_problems),
        "hosts": host_entries,
        "findings": [f.to_dict() for f in findings],
        "_attached_by_device": attached_by_device,
    }


def collect_zabbix(zcfg: dict[str, Any], token: str, devices: list[Device]) -> dict[str, Any]:
    """通过 Zabbix 只读 API 采集（支持填写管理页面地址并自动识别 api_jsonrpc.php）。"""
    raw_url = str(zcfg.get("url", "")).strip()
    if not raw_url:
        raise ZabbixError("未配置 zabbix.url")
    url = discover_zabbix_api(raw_url, zcfg)
    if not url:
        tried = "、".join(zabbix_api_candidates(raw_url))
        raise ZabbixError(f"无法识别 Zabbix API 地址（已自动尝试：{tried}）。请确认地址可访问，或填写完整的 .../api_jsonrpc.php 地址")
    timeout = int(zcfg.get("timeout", 20))
    client = ZabbixClient(url, token, timeout)
    networks = [ipaddress.ip_network(str(n), strict=False) for n in _configured_networks(zcfg)]
    exclude_keywords = [str(k) for k in zcfg.get("exclude_name_keywords", [])]

    raw_hosts = client.call("host.get", {
        "output": ["hostid", "host", "name", "status"],
        # main 字段用于在多接口主机（如 Agent + SNMP）中选出主接口，之前缺失会退回第一个接口
        "selectInterfaces": ["interfaceid", "ip", "port", "type", "main", "available", "error"],
    }) or []
    allowed: list[dict[str, Any]] = []
    excluded_names: list[str] = []
    for h in raw_hosts:
        if _host_allowed(h, networks, exclude_keywords):
            allowed.append(h)
        else:
            excluded_names.append(h.get("name", h.get("host", "")))
    allowed_ids = [h["hostid"] for h in allowed]

    raw_problems: list[dict[str, Any]] = []
    raw_items: list[dict[str, Any]] = []
    if allowed_ids:
        raw_problems = client.call("problem.get", {
            "output": ["eventid", "objectid", "clock", "name", "acknowledged", "severity", "r_eventid"],
            "selectHosts": ["hostid", "name"],
            "hostids": allowed_ids,
            "sortfield": "eventid",
            "sortorder": "DESC",
        }) or []
        raw_items = client.call("item.get", {
            "output": ["itemid", "hostid", "name", "key_", "lastvalue", "units", "lastclock", "state", "value_type", "status"],
            "hostids": allowed_ids,
            "filter": {"status": 0},
        }) or []

    return _build_zabbix_result(
        zcfg, devices, allowed, raw_problems, raw_items,
        source="api", source_label=url, excluded_names=excluded_names,
    )


def _normalize_db_dialect(value: Any) -> str:
    text = str(value or "").strip().lower()
    if text in ("postgres", "postgresql", "pgsql", "timescaledb"):
        return "postgres"
    if text in ("mysql", "mariadb"):
        return "mysql"
    return "auto"


def _sql_network_ranges(zcfg: dict[str, Any]) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    for item in _configured_networks(zcfg):
        try:
            net = ipaddress.ip_network(str(item).strip(), strict=False)
        except ValueError:
            continue
        if net.version != 4:
            continue
        ranges.append((int(net.network_address), int(net.broadcast_address)))
    return ranges


def _sql_exclude_keywords(zcfg: dict[str, Any]) -> list[str]:
    return [str(k).strip().lower() for k in (zcfg.get("exclude_name_keywords") or []) if str(k).strip()]


def _sql_whitelist(zcfg: dict[str, Any], host_alias: str = "h", intf_alias: str = "i", dialect: str = "mysql") -> str:
    """构造 SQL 白名单条件：只允许配置的内网网段，并排除指定关键字主机。

    - MySQL/MariaDB：INET_ATON(i.ip) BETWEEN start AND end（5.x/8.x/MariaDB 10/11 通用）
    - PostgreSQL：先正则校验 IPv4 字符串（跳过 {#IP} 等宏与 IPv6），再按四段数值计算范围，避免 inet 强转报错
    """
    ranges = _sql_network_ranges(zcfg)
    net_conds: list[str] = []
    if dialect == "postgres":
        for start, end in ranges:
            ip = f"{intf_alias}.ip"
            num = (
                f"(split_part({ip},'.',1)::bigint*16777216 + split_part({ip},'.',2)::bigint*65536"
                f" + split_part({ip},'.',3)::bigint*256 + split_part({ip},'.',4)::bigint)"
            )
            net_conds.append(
                f"(CASE WHEN {ip} ~ '^[0-9]{{1,3}}([.][0-9]{{1,3}}){{3}}$' THEN {num} ELSE -1 END"
                f" BETWEEN {start} AND {end})"
            )
        if not net_conds:
            return "FALSE"
    else:
        for start, end in ranges:
            net_conds.append(f"INET_ATON({intf_alias}.ip) BETWEEN {start} AND {end}")
        if not net_conds:
            return "1=0"
    kw_conds: list[str] = []
    for k in _sql_exclude_keywords(zcfg):
        k_sql = k.replace("'", "''")
        if dialect == "postgres":
            expr = f"LOWER(COALESCE({host_alias}.name,'') || ' ' || COALESCE({host_alias}.host,''))"
        else:
            expr = f"LOWER(CONCAT({host_alias}.name,' ',{host_alias}.host))"
        kw_conds.append(f"{expr} NOT LIKE '%{k_sql}%'")
    cond = "(" + " OR ".join(net_conds) + ")"
    if kw_conds:
        cond += " AND " + " AND ".join(kw_conds)
    return cond


def _mysql_items_last_clocks_sql() -> tuple[str, str]:
    clock = (
        "CASE it.value_type "
        "WHEN 0 THEN (SELECT h.clock FROM history h WHERE h.itemid=it.itemid ORDER BY h.clock DESC LIMIT 1) "
        "WHEN 3 THEN (SELECT hu.clock FROM history_uint hu WHERE hu.itemid=it.itemid ORDER BY hu.clock DESC LIMIT 1) "
        "ELSE NULL END"
    )
    value = (
        "CASE it.value_type "
        "WHEN 0 THEN (SELECT h.value FROM history h WHERE h.itemid=it.itemid ORDER BY h.clock DESC LIMIT 1) "
        "WHEN 3 THEN (SELECT hu.value FROM history_uint hu WHERE hu.itemid=it.itemid ORDER BY hu.clock DESC LIMIT 1) "
        "ELSE NULL END"
    )
    return clock, value


def build_zabbix_db_query(zcfg: dict[str, Any], dialect: str = "mysql") -> str:
    """生成只读 SELECT 查询脚本（仅返回扫描范围内主机的信息、当前问题与关键监控项）。

    - MySQL/MariaDB：输出 TSV（兼容 MySQL 5.5+/5.7/8.x、Percona、MariaDB 10.x/11.x；不依赖 JSON_OBJECT/REGEXP）
    - PostgreSQL/TimescaleDB：输出 JSON 行（json_build_object 自 PG 9.4+/Zabbix 支持的 PG 版本可用；避免 PG json 无 DISTINCT）
    两条路径都不含全局 LIMIT 800，按 hostid/itemid 排序后由 Python 按每主机上限截取并排序。
    """
    dialect = "postgres" if _normalize_db_dialect(dialect) == "postgres" else "mysql"
    wl_join = _sql_whitelist(zcfg, "h", "i", dialect)
    kw_cond = _keyword_like_condition(dialect, "it.key_", "it.name")
    clock_expr, value_expr = _mysql_items_last_clocks_sql()
    if dialect == "postgres":
        hosts_sql = (
            "SELECT '###HOSTS';\n"
            "SELECT json_build_object('hostid',h.hostid,'host',h.host,'name',h.name,'status',h.status,'flags',h.flags,"
            "'iftype',i.type,'main',i.main,'ip',i.ip,'port',i.port,'available',i.available,'error',COALESCE(i.error,''),"
            "'interfaceid',i.interfaceid)\n"
            "FROM hosts h JOIN interface i ON i.hostid=h.hostid\n"
            f"WHERE h.flags=0 AND {wl_join}\n"
            "ORDER BY h.hostid, i.interfaceid;\n"
        )
        problems_sql = (
            "SELECT '###PROBLEMS';\n"
            "SELECT json_build_object('eventid',x.eventid,'hostid',x.hostid,'name',x.name,'severity',x.severity,"
            "'clock',x.clock,'acknowledged',x.acknowledged)\n"
            "FROM (\n"
            "  SELECT DISTINCT p.eventid, h.hostid, p.name, p.severity, p.clock, p.acknowledged\n"
            "  FROM problem p\n"
            "  JOIN functions f ON f.triggerid=p.objectid\n"
            "  JOIN items it ON it.itemid=f.itemid\n"
            "  JOIN hosts h ON h.hostid=it.hostid\n"
            "  WHERE h.flags=0 AND (p.r_eventid IS NULL OR p.r_eventid=0)\n"
            "    AND EXISTS (SELECT 1 FROM interface i WHERE i.hostid=h.hostid AND "
            f"{_sql_whitelist(zcfg, 'h', 'i', 'postgres')})\n"
            ") x\n"
            "ORDER BY x.eventid DESC;\n"
        )
        items_sql = (
            "SELECT '###ITEMS';\n"
            "SELECT json_build_object('hostid',it.hostid,'itemid',it.itemid,'name',it.name,'key_',it.key_,"
            "'units',COALESCE(it.units,''),'value_type',it.value_type,'state',COALESCE(r.state,0),"
            "'error',COALESCE(r.error,''),'lastclock'," + clock_expr + ",'lastvalue'," + value_expr + ")\n"
            "FROM items it\n"
            "JOIN hosts h ON h.hostid=it.hostid\n"
            "LEFT JOIN item_rtdata r ON r.itemid=it.itemid\n"
            "WHERE h.flags=0 AND it.status=0 AND it.value_type IN (0,3)\n"
            f"  AND {kw_cond}\n"
            "  AND EXISTS (SELECT 1 FROM interface i WHERE i.hostid=h.hostid AND "
            f"{_sql_whitelist(zcfg, 'h', 'i', 'postgres')})\n"
            "ORDER BY it.hostid, it.itemid;\n"
        )
        return hosts_sql + problems_sql + items_sql

    # MySQL / MariaDB：TSV 列顺序固定（parse_zabbix_db_output 按列解析；mysql -B 会转义字段内 \t \n \\ 等）
    hosts_sql = (
        "SELECT '###HOSTS';\n"
        "SELECT h.hostid, h.host, h.name, h.status, i.type, i.main, i.ip, i.port, i.available,"
        " COALESCE(i.error,''), i.interfaceid\n"
        "FROM hosts h JOIN interface i ON i.hostid=h.hostid\n"
        f"WHERE h.flags=0 AND {wl_join}\n"
        "ORDER BY h.hostid, i.interfaceid;\n"
    )
    problems_sql = (
        "SELECT '###PROBLEMS';\n"
        "SELECT DISTINCT p.eventid, h.hostid, p.name, p.severity, p.clock, p.acknowledged\n"
        "FROM problem p\n"
        "JOIN functions f ON f.triggerid=p.objectid\n"
        "JOIN items it ON it.itemid=f.itemid\n"
        "JOIN hosts h ON h.hostid=it.hostid\n"
        "WHERE h.flags=0 AND (p.r_eventid IS NULL OR p.r_eventid=0)\n"
        "  AND EXISTS (SELECT 1 FROM interface i WHERE i.hostid=h.hostid AND "
        f"{_sql_whitelist(zcfg, 'h', 'i', 'mysql')})\n"
        "ORDER BY p.eventid DESC;\n"
    )
    items_sql = (
        "SELECT '###ITEMS';\n"
        "SELECT it.hostid, it.itemid, it.name, it.key_, COALESCE(it.units,''), it.value_type,"
        " COALESCE(r.state,0), COALESCE(r.error,''),"
        f" COALESCE(CAST({clock_expr} AS CHAR), ''), COALESCE(CAST({value_expr} AS CHAR), '')\n"
        "FROM items it\n"
        "JOIN hosts h ON h.hostid=it.hostid\n"
        "LEFT JOIN item_rtdata r ON r.itemid=it.itemid\n"
        "WHERE h.flags=0 AND it.status=0 AND it.value_type IN (0,3)\n"
        f"  AND {kw_cond}\n"
        "  AND EXISTS (SELECT 1 FROM interface i WHERE i.hostid=h.hostid AND "
        f"{_sql_whitelist(zcfg, 'h', 'i', 'mysql')})\n"
        "ORDER BY it.hostid, it.itemid;\n"
    )
    return hosts_sql + problems_sql + items_sql


def _unescape_mysql_batch(value: str) -> str:
    """还原 mysql --batch/-B 输出中的字段转义（\\t \\n \\r \\0 \\\\ 等）。"""
    if "\\" not in value:
        return value
    out: list[str] = []
    i = 0
    mapping = {"t": "\t", "n": "\n", "r": "\r", "0": "\0", "\\": "\\"}
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value):
            nxt = value[i + 1]
            if nxt in mapping:
                out.append(mapping[nxt])
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _tsv_fields(line: str, count: int) -> list[str] | None:
    # 注意：按原始 tab 分割后再反转义，字段内的转义 tab（\\t）不会影响分列
    parts = line.split("\t")
    if len(parts) < count:
        return None
    fields = []
    for raw in parts[:count]:
        text = _unescape_mysql_batch(raw)
        if text == "NULL":
            text = ""
        fields.append(text)
    return fields


def parse_zabbix_db_output(output: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """解析 ###HOSTS / ###PROBLEMS / ###ITEMS 分段输出。

    同时支持：
    - PostgreSQL 路径的 JSON 行（每行一个 {...}）
    - MySQL/MariaDB 路径的 TSV 行（不带表头；列顺序由 build_zabbix_db_query 固定）
    """
    raw_hosts: dict[str, dict[str, Any]] = {}
    raw_problems: list[dict[str, Any]] = []
    raw_items: list[dict[str, Any]] = []
    section = ""

    def _add_host(obj: dict[str, Any]) -> None:
        hid = str(obj.get("hostid", "") or "").strip()
        if not hid:
            return
        host = raw_hosts.setdefault(hid, {
            "hostid": hid, "host": str(obj.get("host", "") or ""), "name": str(obj.get("name", "") or ""),
            "status": str(obj.get("status", "0") if obj.get("status") not in (None, "") else "0"), "interfaces": [],
        })
        host["interfaces"].append({
            "interfaceid": str(obj.get("interfaceid", "") or ""),
            "ip": str(obj.get("ip", "") or ""), "port": str(obj.get("port", "") or ""),
            "type": str(obj.get("iftype", obj.get("type", "")) or ""),
            "main": str(obj.get("main", "0") if obj.get("main") not in (None, "") else "0"),
            "available": str(obj.get("available", "0") if obj.get("available") not in (None, "") else "0"),
            "error": str(obj.get("error", "") or ""),
        })

    def _add_problem(obj: dict[str, Any]) -> None:
        hid = str(obj.get("hostid", "") or "").strip()
        host = raw_hosts.get(hid)
        if host is None:
            return
        raw_problems.append({
            "eventid": str(obj.get("eventid", "") or ""), "objectid": str(obj.get("objectid", "") or ""),
            "clock": str(obj.get("clock", "0") or "0"), "name": str(obj.get("name", "") or ""),
            "acknowledged": str(obj.get("acknowledged", "0") if obj.get("acknowledged") not in (None, "") else "0"),
            "severity": str(obj.get("severity", "0") if obj.get("severity") not in (None, "") else "0"),
            "r_eventid": "0", "hosts": [{"hostid": hid, "name": host["name"]}],
        })

    def _add_item(obj: dict[str, Any]) -> None:
        hid = str(obj.get("hostid", "") or "").strip()
        if hid not in raw_hosts:
            return
        clock = obj.get("lastclock")
        value = obj.get("lastvalue")
        if clock is None or value is None or str(clock).strip() == "" or str(value).strip() == "":
            return
        raw_items.append({
            "itemid": str(obj.get("itemid", "") or ""), "hostid": hid, "name": str(obj.get("name", "") or ""),
            "key_": str(obj.get("key_", "") or ""), "lastvalue": str(value), "units": str(obj.get("units", "") or ""),
            "lastclock": str(clock), "state": str(obj.get("state", "0") if obj.get("state") not in (None, "") else "0"),
            "value_type": str(obj.get("value_type", "0") if obj.get("value_type") not in (None, "") else "0"),
            "status": "0",
        })

    for raw_line in output.splitlines():
        line = raw_line.rstrip("\r\n")
        marker = line.strip()
        if marker in ("###HOSTS", "###PROBLEMS", "###ITEMS"):
            section = marker[3:]
            continue
        if not section or not marker:
            continue
        if marker.startswith("{"):
            try:
                obj = json.loads(marker)
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            if section == "HOSTS":
                _add_host(obj)
            elif section == "PROBLEMS":
                _add_problem(obj)
            elif section == "ITEMS":
                _add_item(obj)
            continue
        # MySQL/MariaDB TSV 行
        if section == "HOSTS":
            cols = _tsv_fields(line, 11)
            if cols:
                _add_host({
                    "hostid": cols[0], "host": cols[1], "name": cols[2], "status": cols[3],
                    "iftype": cols[4], "main": cols[5], "ip": cols[6], "port": cols[7],
                    "available": cols[8], "error": cols[9], "interfaceid": cols[10],
                })
        elif section == "PROBLEMS":
            cols = _tsv_fields(line, 6)
            if cols:
                _add_problem({
                    "eventid": cols[0], "hostid": cols[1], "name": cols[2],
                    "severity": cols[3], "clock": cols[4], "acknowledged": cols[5],
                })
        elif section == "ITEMS":
            cols = _tsv_fields(line, 10)
            if cols:
                _add_item({
                    "hostid": cols[0], "itemid": cols[1], "name": cols[2], "key_": cols[3],
                    "units": cols[4], "value_type": cols[5], "state": cols[6], "error": cols[7],
                    "lastclock": cols[8], "lastvalue": cols[9],
                })
    return list(raw_hosts.values()), raw_problems, raw_items


_DB_DIALECT_LABEL = {"mysql": "MySQL/MariaDB", "postgres": "PostgreSQL/TimescaleDB"}


def _conf_read_cmd(key: str) -> str:
    return f"{key}=$(sed -n 's/^[[:space:]]*{key}=//p' \"$CONF\" | tr -d '\\r' | head -n1); "


def _probe_clients_command() -> str:
    return (
        "if command -v mariadb >/dev/null 2>&1 || command -v mysql >/dev/null 2>&1; then echo CLIENT_MYSQL; fi; "
        "if command -v psql >/dev/null 2>&1; then echo CLIENT_POSTGRES; fi; true"
    )


def parse_available_db_clients(output: str) -> list[str]:
    clients: set[str] = set()
    for line in str(output or "").splitlines():
        text = line.strip()
        if text == "CLIENT_MYSQL":
            clients.add("mysql")
        elif text == "CLIENT_POSTGRES":
            clients.add("postgres")
    return [c for c in ("mysql", "postgres") if c in clients]


def select_db_dialects(setting: Any, clients: list[str]) -> list[str]:
    """根据配置的 db_type 与远端可用客户端决定执行顺序；auto 模式两者都有时优先 mysql，失败再尝试 postgres。"""
    mode = _normalize_db_dialect(setting)
    available = [c for c in ("mysql", "postgres") if c in clients]
    if mode in ("mysql", "postgres"):
        if mode not in available:
            client_name = "mysql/mariadb" if mode == "mysql" else "psql"
            raise ZabbixError(
                f"数据库类型已指定为 {_DB_DIALECT_LABEL[mode]}，但在 Zabbix 服务器上未找到 {client_name} 客户端；"
                "请安装对应客户端，或将“数据库类型”改为自动识别/其它类型"
            )
        return [mode]
    if not available:
        raise ZabbixError(
            "在 Zabbix 服务器上未找到 mysql/mariadb 或 psql 客户端，无法使用 SSH 只读数据库方式；"
            "请安装对应数据库客户端或改用 Zabbix API Token 方式"
        )
    return available


def build_remote_db_query_command(zcfg: dict[str, Any], sql: str, dialect: str) -> str:
    """构建远端只读查询 shell 命令（SQL 以 base64 传入 stdin，密码仅通过环境变量传递，不出现在命令行）。"""
    conf_path = str(zcfg.get("db_conf", "/etc/zabbix/zabbix_server.conf"))
    timeout = int(zcfg.get("db_timeout", 45))
    b64 = base64.b64encode(sql.encode("utf-8")).decode("ascii")
    prelude = (
        "set -e; "
        f"CONF={shlex.quote(conf_path)}; "
        + _conf_read_cmd("DBUser") + _conf_read_cmd("DBPassword") + _conf_read_cmd("DBName")
        + _conf_read_cmd("DBHost") + _conf_read_cmd("DBPort")
    )
    if dialect == "postgres":
        return (
            prelude
            + "PSQL_BIN=$(command -v psql); "
            + "set --; "
            + 'if [ -n "$DBHOST" ]; then set -- "$@" -h "$DBHOST"; fi; '
            + 'if [ -n "$DBPORT" ]; then set -- "$@" -p "$DBPORT"; fi; '
            + f"printf '%s' '{b64}' | base64 -d | PGPASSWORD=\"$DBPASS\" PGCONNECT_TIMEOUT=10 PGCLIENTENCODING=UTF8 "
            + "\"$PSQL_BIN\" -X -q -A -t -v ON_ERROR_STOP=1 \"$@\" -U \"$DBUSER\" -d \"${DBNAME:-zabbix}\""
        )
    return (
        prelude
        + "MYSQL_BIN=$(command -v mariadb || command -v mysql); "
        + "set --; "
        + 'if [ -n "$DBHOST" ] && [ "$DBHOST" != "localhost" ]; then set -- "$@" -h "$DBHOST"; fi; '
        + 'if [ -n "$DBPORT" ]; then set -- "$@" -P "$DBPORT"; fi; '
        + f"printf '%s' '{b64}' | base64 -d | MYSQL_PWD=\"$DBPASS\" \"$MYSQL_BIN\" -u \"$DBUSER\" \"$@\" "
        + "-D \"${DBNAME:-zabbix}\" -N -B --default-character-set=utf8mb4 --connect-timeout=10"
    )


def _exec_remote(client: Any, command: str, timeout: int) -> tuple[int, str, str]:
    _stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    code = stdout.channel.recv_exit_status()
    return int(code), out, err


def collect_zabbix_ssh_db(
    zcfg: dict[str, Any],
    ssh_device: Device,
    ssh_password: str,
    ssh_port: int,
    devices: list[Device],
) -> dict[str, Any]:
    """经 Zabbix 服务器 SSH 只读查询本机数据库（仅 SELECT），不修改任何数据。

    支持 MySQL/MariaDB（5.5+/5.7/8.x、MariaDB 10.x/11.x）与 PostgreSQL/TimescaleDB；数据库类型默认自动识别，
    也可通过 zabbix.db_type = auto|mysql|postgres 指定。
    """
    import paramiko

    timeout = int(zcfg.get("db_timeout", 45))
    setting = _normalize_db_dialect(zcfg.get("db_type", "auto"))
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    used_dialect = ""
    out = ""
    errors: list[str] = []
    try:
        client.connect(
            hostname=ssh_device.host, port=ssh_port, username=ssh_device.username, password=ssh_password,
            timeout=min(timeout, 15), banner_timeout=15, auth_timeout=15,
            look_for_keys=False, allow_agent=False,
        )
        probe_code, probe_out, _probe_err = _exec_remote(client, _probe_clients_command(), min(timeout, 15))
        clients = parse_available_db_clients(probe_out)
        if setting != "auto":
            # 指定类型时直接按指定客户端执行；若远端未探测到对应客户端，给出明确错误
            if setting not in clients:
                raise ZabbixError(
                    f"数据库类型已指定为 {_DB_DIALECT_LABEL[setting]}，但在 Zabbix 服务器上未找到 "
                    f"{'mysql/mariadb' if setting == 'mysql' else 'psql'} 客户端；请安装对应客户端或改用自动识别/API Token 方式"
                )
            candidates = [setting]
        else:
            candidates = select_db_dialects(setting, clients)
        for dialect in candidates:
            sql = build_zabbix_db_query(zcfg, dialect=dialect)
            cmd = build_remote_db_query_command(zcfg, sql, dialect)
            try:
                code, out_try, err_try = _exec_remote(client, cmd, timeout)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{_DB_DIALECT_LABEL[dialect]}: {type(exc).__name__}: {exc}")
                continue
            if code == 0:
                out = out_try
                used_dialect = dialect
                break
            errors.append(f"{_DB_DIALECT_LABEL[dialect]}（退出码 {code}）: {err_try.strip()[:260]}")
        if not used_dialect:
            raise ZabbixError("Zabbix 数据库只读查询失败：" + "；".join(errors))
    except ZabbixError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise ZabbixError(f"通过 {ssh_device.name} 只读查询 Zabbix 数据库失败: {type(exc).__name__}: {exc}") from exc
    finally:
        try:
            client.close()
        except Exception:  # noqa: BLE001
            pass

    raw_hosts, raw_problems, raw_items = parse_zabbix_db_output(out)
    if not raw_hosts:
        nets = "、".join(_configured_networks(zcfg))
        raise ZabbixError(
            f"Zabbix 数据库只读查询未返回任何扫描范围内的主机（当前扫描范围（内网网段）：{nets}；"
            "请检查扫描范围、排除关键字与数据库状态）"
        )

    label = (
        f"只读数据库查询（{_DB_DIALECT_LABEL.get(used_dialect, used_dialect)}；"
        f"{ssh_device.username}@{ssh_device.host}，仅 SELECT；原始 Web 地址 {zcfg.get('url', '')}）"
    )
    result = _build_zabbix_result(
        zcfg, devices, raw_hosts, raw_problems, raw_items,
        source="ssh_db", source_label=label, excluded_names=[],
    )
    result["filter_note"] = zabbix_filter_note(zcfg)
    return result
