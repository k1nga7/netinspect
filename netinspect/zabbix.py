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
from .monitoring import discover_zabbix_api, zabbix_api_candidates

SEVERITY_LABEL = {"0": "未分类", "1": "信息", "2": "警告", "3": "一般严重", "4": "严重", "5": "灾难"}
SEVERITY_MAP = {"5": "critical", "4": "critical", "3": "warning", "2": "warning", "1": "info", "0": "info"}
AVAILABLE_LABEL = {"0": "未知", "1": "可用", "2": "不可用"}

_ITEM_KEYWORDS = re.compile(
    r"cpu|mem|uptime|temperature|temp|ifHCInOctets|ifHCOutOctets|ifInOctets|ifOutOctets|"
    r"net\.if\.|ifInErrors|ifOutErrors|ifOperStatus|ifAdminStatus|icmpping|agent\.ping|"
    r"vfs\.fs\.size|system\.swap|system\.run|packages",
    re.I,
)
_HIGH_PRIORITY = re.compile(r"cpu|mem|uptime|temperature|temp|icmpping|agent\.ping|vfs\.fs\.size", re.I)
_SQL_ITEM_REGEX = (
    "cpu|mem|uptime|temperature|temp|ifHCInOctets|ifHCOutOctets|ifInOctets|ifOutOctets|"
    "net.if.|ifInErrors|ifOutErrors|ifOperStatus|ifAdminStatus|icmpping|agent.ping|"
    "vfs.fs.size|system.swap|system.run|packages"
)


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
        items_by_host[hid].append({
            "itemid": it.get("itemid"), "name": it.get("name", ""), "key": it.get("key_", ""),
            "value": value, "raw_value": lastvalue, "units": it.get("units", ""),
            "lastclock": _iso(lastclock), "state": str(it.get("state", "0")),
            "priority": 0 if _HIGH_PRIORITY.search(key) else (1 if re.search(r"error|operstatus|adminstatus", key, re.I) else 2),
        })
    for hid in allowed_ids:
        items = sorted(items_by_host[hid], key=lambda x: (x["priority"], x["name"], x["key"]))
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
    networks = [ipaddress.ip_network(str(n), strict=False) for n in zcfg.get("include_networks", [])]
    exclude_keywords = [str(k) for k in zcfg.get("exclude_name_keywords", [])]

    raw_hosts = client.call("host.get", {
        "output": ["hostid", "host", "name", "status"],
        "selectInterfaces": ["interfaceid", "ip", "port", "type", "available", "error"],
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


def _sql_whitelist(zcfg: dict[str, Any], host_alias: str = "h", intf_alias: str = "i") -> str:
    """构造 SQL 白名单条件：只允许配置的内网网段，并排除指定关键字主机。"""
    networks = [ipaddress.ip_network(str(n), strict=False) for n in zcfg.get("include_networks", [])]
    net_conds: list[str] = []
    for net in networks:
        if net.version != 4:
            continue
        start = int(net.network_address)
        end = int(net.broadcast_address)
        net_conds.append(f"INET_ATON({intf_alias}.ip) BETWEEN {start} AND {end}")
    if not net_conds:
        return "1=0"
    kw_conds: list[str] = []
    for kw in zcfg.get("exclude_name_keywords", []):
        k = str(kw).strip().lower()
        if not k:
            continue
        k_sql = k.replace("'", "''")
        kw_conds.append(f"LOWER(CONCAT({host_alias}.name,' ',{host_alias}.host)) NOT LIKE '%{k_sql}%'")
    cond = "(" + " OR ".join(net_conds) + ")"
    if kw_conds:
        cond += " AND " + " AND ".join(kw_conds)
    return cond


def build_zabbix_db_query(zcfg: dict[str, Any]) -> str:
    """生成只读 SELECT 查询脚本（仅返回白名单主机的信息、当前问题与关键监控项）。"""
    wl_join = _sql_whitelist(zcfg, "h", "i")
    hosts_sql = (
        "SELECT '###HOSTS';\n"
        "SELECT JSON_OBJECT('hostid',h.hostid,'host',h.host,'name',h.name,'status',h.status,'flags',h.flags,"
        "'iftype',i.type,'main',i.main,'ip',i.ip,'port',i.port,'available',i.available,'error',i.error)\n"
        "FROM hosts h JOIN interface i ON i.hostid=h.hostid\n"
        f"WHERE h.flags=0 AND {wl_join}\n"
        "ORDER BY h.hostid, i.interfaceid;\n"
    )
    problems_sql = (
        "SELECT '###PROBLEMS';\n"
        "SELECT DISTINCT JSON_OBJECT('eventid',p.eventid,'hostid',h.hostid,'name',p.name,'severity',p.severity,"
        "'clock',p.clock,'acknowledged',p.acknowledged)\n"
        "FROM problem p\n"
        "JOIN functions f ON f.triggerid=p.objectid\n"
        "JOIN items it ON it.itemid=f.itemid\n"
        "JOIN hosts h ON h.hostid=it.hostid\n"
        "WHERE h.flags=0 AND (p.r_eventid IS NULL OR p.r_eventid=0)\n"
        "  AND EXISTS (SELECT 1 FROM interface i WHERE i.hostid=h.hostid AND "
        f"{_sql_whitelist(zcfg, 'h', 'i')})\n"
        "ORDER BY p.eventid DESC;\n"
    )
    items_sql = (
        "SELECT '###ITEMS';\n"
        "SELECT JSON_OBJECT('hostid',it.hostid,'itemid',it.itemid,'name',it.name,'key_',it.key_,'units',it.units,"
        "'value_type',it.value_type,'state',COALESCE(r.state,0),'error',COALESCE(r.error,''),"
        "'lastclock',CASE it.value_type "
        "WHEN 0 THEN (SELECT h.clock FROM history h WHERE h.itemid=it.itemid ORDER BY h.clock DESC LIMIT 1) "
        "WHEN 3 THEN (SELECT hu.clock FROM history_uint hu WHERE hu.itemid=it.itemid ORDER BY hu.clock DESC LIMIT 1) "
        "ELSE NULL END,"
        "'lastvalue',CASE it.value_type "
        "WHEN 0 THEN (SELECT h.value FROM history h WHERE h.itemid=it.itemid ORDER BY h.clock DESC LIMIT 1) "
        "WHEN 3 THEN (SELECT hu.value FROM history_uint hu WHERE hu.itemid=it.itemid ORDER BY hu.clock DESC LIMIT 1) "
        "ELSE NULL END)\n"
        "FROM items it\n"
        "JOIN hosts h ON h.hostid=it.hostid\n"
        "LEFT JOIN item_rtdata r ON r.itemid=it.itemid\n"
        "WHERE h.flags=0 AND it.status=0 AND it.value_type IN (0,3)\n"
        f"  AND CONCAT(it.key_,' ',it.name) REGEXP '{_SQL_ITEM_REGEX}'\n"
        "  AND EXISTS (SELECT 1 FROM interface i WHERE i.hostid=h.hostid AND "
        f"{_sql_whitelist(zcfg, 'h', 'i')})\n"
        "LIMIT 800;\n"
    )
    return hosts_sql + problems_sql + items_sql


def parse_zabbix_db_output(output: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """解析 ###HOSTS / ###PROBLEMS / ###ITEMS 分段的 JSON 行输出。"""
    raw_hosts: dict[str, dict[str, Any]] = {}
    raw_problems: list[dict[str, Any]] = []
    raw_items: list[dict[str, Any]] = []
    section = ""
    for line in output.splitlines():
        s = line.strip()
        if s.startswith("###"):
            section = s.lstrip("#").strip().upper()
            continue
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if section == "HOSTS":
            hid = str(obj.get("hostid", ""))
            if not hid:
                continue
            host = raw_hosts.setdefault(hid, {
                "hostid": hid, "host": obj.get("host", ""), "name": obj.get("name", ""),
                "status": str(obj.get("status", "0")), "interfaces": [],
            })
            host["interfaces"].append({
                "interfaceid": str(obj.get("interfaceid", "")),
                "ip": obj.get("ip", ""), "port": obj.get("port", ""),
                "type": str(obj.get("iftype", obj.get("type", ""))),
                "main": str(obj.get("main", "0")), "available": str(obj.get("available", "0")),
                "error": obj.get("error", "") or "",
            })
        elif section == "PROBLEMS":
            hid = str(obj.get("hostid", ""))
            host = raw_hosts.get(hid)
            if host is None:
                continue
            raw_problems.append({
                "eventid": str(obj.get("eventid", "")), "objectid": str(obj.get("objectid", "")),
                "clock": str(obj.get("clock", "0")), "name": obj.get("name", ""),
                "acknowledged": str(obj.get("acknowledged", "0")), "severity": str(obj.get("severity", "0")),
                "r_eventid": "0", "hosts": [{"hostid": hid, "name": host["name"]}],
            })
        elif section == "ITEMS":
            hid = str(obj.get("hostid", ""))
            if hid not in raw_hosts:
                continue
            clock = obj.get("lastclock")
            value = obj.get("lastvalue")
            if clock is None or value is None or str(clock) == "" or str(value) == "":
                continue
            raw_items.append({
                "itemid": str(obj.get("itemid", "")), "hostid": hid, "name": obj.get("name", ""),
                "key_": obj.get("key_", ""), "lastvalue": str(value), "units": obj.get("units", "") or "",
                "lastclock": str(clock), "state": str(obj.get("state", "0")),
                "value_type": str(obj.get("value_type", "0")), "status": "0",
            })
    return list(raw_hosts.values()), raw_problems, raw_items


def collect_zabbix_ssh_db(
    zcfg: dict[str, Any],
    ssh_device: Device,
    ssh_password: str,
    ssh_port: int,
    devices: list[Device],
) -> dict[str, Any]:
    """经 Zabbix 服务器 SSH 只读查询本机数据库（仅 SELECT），不修改任何数据。"""
    import paramiko

    sql = build_zabbix_db_query(zcfg)
    conf_path = str(zcfg.get("db_conf", "/etc/zabbix/zabbix_server.conf"))
    timeout = int(zcfg.get("db_timeout", 45))
    b64 = base64.b64encode(sql.encode("utf-8")).decode("ascii")
    remote_cmd = (
        "set -e; "
        f"CONF={shlex.quote(conf_path)}; "
        "DBUSER=$(sed -n 's/^[[:space:]]*DBUser=//p' \"$CONF\" | head -n1); "
        "DBPASS=$(sed -n 's/^[[:space:]]*DBPassword=//p' \"$CONF\" | head -n1); "
        "DBNAME=$(sed -n 's/^[[:space:]]*DBName=//p' \"$CONF\" | head -n1); "
        "MYSQL_BIN=$(command -v mariadb || command -v mysql); "
        f"printf '%s' '{b64}' | base64 -d | MYSQL_PWD=\"$DBPASS\" \"$MYSQL_BIN\" -u \"$DBUSER\" \"${{DBNAME:-zabbix}}\" "
        "-N -B --connect-timeout=10"
    )
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            hostname=ssh_device.host, port=ssh_port, username=ssh_device.username, password=ssh_password,
            timeout=min(timeout, 15), banner_timeout=15, auth_timeout=15,
            look_for_keys=False, allow_agent=False,
        )
        _stdin, stdout, stderr = client.exec_command(remote_cmd, timeout=timeout)
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        code = stdout.channel.recv_exit_status()
    except Exception as exc:  # noqa: BLE001
        raise ZabbixError(f"通过 {ssh_device.name} 只读查询 Zabbix 数据库失败: {type(exc).__name__}: {exc}") from exc
    finally:
        try:
            client.close()
        except Exception:  # noqa: BLE001
            pass
    if code != 0:
        raise ZabbixError(f"Zabbix 数据库只读查询失败（退出码 {code}）: {err.strip()[:300]}")
    raw_hosts, raw_problems, raw_items = parse_zabbix_db_output(out)
    if not raw_hosts:
        raise ZabbixError("Zabbix 数据库只读查询未返回任何白名单主机，请检查白名单配置与数据库状态")

    label = f"只读数据库查询（{ssh_device.username}@{ssh_device.host}，仅 SELECT；原始 Web 地址 {zcfg.get('url', '')}）"
    result = _build_zabbix_result(
        zcfg, devices, raw_hosts, raw_problems, raw_items,
        source="ssh_db", source_label=label, excluded_names=[],
    )
    result["filter_note"] = "仅按内网网段白名单与排除关键字读取；IDC 等非纳管主机未被读取，也未统计其数量"
    return result
