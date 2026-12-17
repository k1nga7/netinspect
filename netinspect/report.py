"""报告生成：中文 HTML、JSON、CSV 以及原始输出文件。"""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import TAGLINE, __version__
from .models import SEVERITY_LABEL, RunResult, TargetResult
from .vendors import VENDOR_META, is_network_os, os_label

_TEMPLATE_DIR = Path(__file__).parent / "templates"


def _fmt(value: Any, suffix: str = "") -> str:
    if value is None or value == "":
        return "—"
    if isinstance(value, bool):
        return "是" if value else "否"
    if isinstance(value, float):
        text = f"{value:.2f}".rstrip("0").rstrip(".")
        return f"{text}{suffix}"
    return f"{value}{suffix}"


def _yesno(value: Any) -> str:
    if value is True:
        return "是"
    if value is False:
        return "否"
    return "未知"


def _card(title: str, items: list[tuple[str, Any]]) -> dict[str, Any]:
    return {"title": title, "items": [[k, _fmt(v)] for k, v in items]}


def _table(title: str, columns: list[str], rows: list[list[Any]], table_id: str = "") -> dict[str, Any]:
    return {"title": title, "columns": columns, "rows": [[_fmt(c) if not isinstance(c, str) else c for c in row] for row in rows], "id": table_id}


def build_target_view(t: TargetResult) -> dict[str, Any]:
    cards: list[dict[str, Any]] = []
    tables: list[dict[str, Any]] = []
    m = t.metrics or {}
    if t.os == "linux" and m:
        s = m.get("system", {})
        cards.append(_card("系统信息", [
            ("主机名", s.get("hostname")), ("操作系统", s.get("os")), ("内核", s.get("kernel")),
            ("架构", s.get("arch")), ("运行时长(天)", s.get("uptime_days")), ("启动时间", s.get("boot_time")),
            ("时区", s.get("timezone")), ("NTP 已同步", _yesno(s.get("ntp_synced"))),
            ("待重启生效更新", _yesno(s.get("reboot_required"))),
        ]))
        c = m.get("cpu", {})
        cards.append(_card("CPU / 负载", [
            ("CPU 使用率(%)", c.get("cpu_usage_percent")), ("用户态(%)", c.get("cpu_user_percent")),
            ("系统态(%)", c.get("cpu_sys_percent")), ("iowait(%)", c.get("cpu_iowait_percent")),
            ("核心数", c.get("cores")), ("负载 1/5/15 分钟", f"{_fmt(c.get('load1'))} / {_fmt(c.get('load5'))} / {_fmt(c.get('load15'))}"),
            ("每核负载", c.get("load_per_core")),
        ]))
        mem = m.get("memory", {})
        cards.append(_card("内存 / Swap", [
            ("总内存(MB)", mem.get("mem_total_mb")), ("已用内存(MB)", mem.get("mem_used_mb")),
            ("内存使用率(%)", mem.get("mem_used_percent")), ("可用内存(MB)", mem.get("mem_available_mb")),
            ("Swap 总量(MB)", mem.get("swap_total_mb")), ("Swap 使用率(%)", mem.get("swap_used_percent")),
        ]))
        net = m.get("network", {})
        ifaces = net.get("interfaces", [])
        up_ifaces = [i for i in ifaces if i.get("name") != "lo" and str(i.get("state", "")).upper() == "UP"]
        gws = ", ".join(f"{g.get('via') or '直连'} ({g.get('dev')})" for g in net.get("default_gateways", [])) or "无"
        cards.append(_card("网络", [
            ("业务网卡 UP 数", len(up_ifaces)), ("默认网关", gws), ("DNS 服务器", ", ".join(net.get("dns_servers", [])) or "无"),
            ("路由条数", net.get("route_count")), ("监听端口数", len(m.get("listening_ports", []))),
        ]))
        sshd = m.get("sshd", {})
        cards.append(_card("SSH 配置", [
            ("端口", sshd.get("port")), ("PermitRootLogin", sshd.get("permit_root_login")),
            ("PasswordAuthentication", sshd.get("password_authentication")),
            ("PubkeyAuthentication", sshd.get("pubkey_authentication")),
            ("MaxAuthTries", sshd.get("max_auth_tries")), ("PermitEmptyPasswords", sshd.get("permit_empty_passwords")),
        ]))
        acc = m.get("accounts", {})
        cards.append(_card("账号与登录安全", [
            ("UID 0 账号", ", ".join(acc.get("uid0_users", [])) or "—"), ("额外 UID 0 账号", ", ".join(acc.get("extra_uid0_users", [])) or "无"),
            ("空密码账号", ", ".join(acc.get("empty_password_users", [])) or "无"), ("sudo 组用户", ", ".join(acc.get("sudo_users", [])) or "无"),
            ("authorized_keys 文件数", len(acc.get("authorized_keys", {}))), ("24h SSH 登录失败次数", acc.get("ssh_failed_24h")),
            ("最近 btmp 失败记录数", acc.get("lastb_recent_count")),
        ]))
        svc = m.get("watched_services", {}) or {}
        docker = m.get("docker") or {}
        svc_items: list[tuple[str, Any]] = [
            ("失败 systemd 单元", ", ".join(m.get("failed_units", [])) or "无"),
        ]
        for k, v in svc.items():
            svc_items.append((f"服务 {k}", v or "unknown"))
        if t.os == "linux" and "docker" in m:
            containers = docker.get("containers", [])
            if docker.get("available"):
                svc_items.append(("Docker 容器(运行/总数)", f"{docker.get('running', 0)} / {len(containers)}"))
            else:
                svc_items.append(("Docker", docker.get("note") or "未安装或不可用"))
        cards.append(_card("服务与容器", svc_items))

        # 磁盘表
        inode_map = {i.get("mount"): i.get("used_percent") for i in m.get("inodes", [])}
        disks = m.get("disks", [])
        if disks:
            tables.append(_table("磁盘使用情况",
                                 ["挂载点", "文件系统", "类型", "容量(GB)", "已用(GB)", "剩余(GB)", "容量使用率(%)", "inode 使用率(%)"],
                                 [[d.get("mount"), d.get("filesystem"), d.get("type"), d.get("size_gb"), d.get("used_gb"), d.get("avail_gb"), d.get("used_percent"), inode_map.get(d.get("mount"))] for d in disks]))
        # 网络接口表
        if ifaces:
            tables.append(_table("网卡", ["网卡", "状态", "IPv4 地址", "MAC"],
                                 [[i.get("name"), i.get("state"), ", ".join(i.get("ipv4", [])) or "—", i.get("mac", "—")] for i in ifaces]))
        # 路由表
        routes = net.get("routes", [])
        if routes:
            tables.append(_table("路由表", ["路由"], [[r] for r in routes]))
        # 监听端口
        ports = m.get("listening_ports", [])
        if ports:
            tables.append(_table("监听端口", ["协议", "监听地址", "端口", "进程"],
                                 [[p.get("proto", "").upper(), p.get("address"), p.get("port"), p.get("process") or "—"] for p in ports]))
        # Docker
        if "docker" in m:
            containers = docker.get("containers", [])
            if containers:
                tables.append(_table("Docker 容器", ["容器名", "镜像", "状态", "详细状态"],
                                     [[c.get("name"), c.get("image"), c.get("state"), c.get("status")] for c in containers]))
        # 证书
        certs = m.get("certificates", [])
        if certs:
            tables.append(_table("TLS 证书", ["端点", "主题", "到期时间(UTC)", "剩余天数"],
                                 [[c.get("endpoint"), c.get("subject"), c.get("not_after"), c.get("days_left")] for c in certs]))
    elif is_network_os(t.os) and m:
        v = m.get("version", {})
        cards.append(_card("系统信息", [
            ("系统名称", v.get("sysname")), ("厂商/系统", os_label(t.os)), ("型号", v.get("model") or t.model),
            ("系统版本", v.get("os_version") or v.get("vrp_version")),
            ("软件版本", v.get("software_version")), ("运行时长", v.get("uptime_text")),
            ("运行天数", v.get("uptime_days")), ("补丁", v.get("patch")),
        ]))
        cpu = m.get("cpu", {})
        mem = m.get("memory", {})
        mem_items: list[tuple[str, Any]] = [
            ("CPU 当前利用率(%)", cpu.get("current_percent")), ("CPU 峰值(%)", cpu.get("max_percent")),
            ("CPU 短周期/1 分钟/5 分钟(%)", f"{_fmt(cpu.get('five_sec_percent'))} / {_fmt(cpu.get('one_min_percent'))} / {_fmt(cpu.get('five_min_percent'))}"),
            ("内存利用率(%)", mem.get("usage_percent")),
        ]
        if mem.get("device_usage_percent") is not None:
            mem_items.append(("设备整机内存利用率(%)", mem.get("device_usage_percent")))
        if mem.get("dynamic_usage_percent") is not None:
            mem_items.append(("动态内存利用率(%)", mem.get("dynamic_usage_percent")))
        if mem.get("five_sec_percent") is not None:
            mem_items.append(("内存 5 秒/1 分钟/5 分钟(%)", f"{_fmt(mem.get('five_sec_percent'))} / {_fmt(mem.get('one_min_percent'))} / {_fmt(mem.get('five_min_percent'))}"))
        cards.append(_card("CPU / 内存", mem_items))
        intf_info = m.get("interface_info", {})
        summ = intf_info.get("summary", {})
        cards.append(_card("接口概览", [
            ("接口总数", summ.get("total")), ("UP", summ.get("up")), ("DOWN(链路/物理)", summ.get("down")),
            ("管理性关闭", summ.get("admin_down")), ("含错包接口数", summ.get("with_errors")),
            ("监控接口", ", ".join(t.monitored_interfaces) or "未指定（不判定接口 down）"),
        ]))
        rt = m.get("routing", {})
        ntp = m.get("ntp", {})
        route_items: list[tuple[str, Any]] = [
            ("路由总数", rt.get("total")), ("活跃路由数", rt.get("active")),
        ]
        if rt.get("protocols"):
            route_items.append(("路由协议分布(总数/活跃)", "；".join(
                f"{k}: {v.get('total')}/{v.get('active')}" for k, v in rt["protocols"].items())))
        route_items += [
            ("NTP 状态", ntp.get("status")), ("NTP 已同步", _yesno(ntp.get("synchronized"))),
            ("NTP 层级(stratum)", ntp.get("stratum")), ("参考时钟", ntp.get("reference")),
        ]
        cards.append(_card("路由与 NTP", route_items))
        basic = m.get("config_basic")
        if basic:
            cards.append(_card("基础配置检查", [
                ("SSH 启用", _yesno(basic.get("ssh_enabled"))),
                ("SSH 端口(配置)", basic.get("ssh_port")),
                ("Telnet 启用", _yesno(basic.get("telnet_enabled"))),
                ("NTP 服务器", ", ".join(basic.get("ntp_servers", [])) or "未配置"),
                ("日志服务器", ", ".join(basic.get("loghosts", [])) or "未配置"),
                ("SNMP 已配置", _yesno(basic.get("snmp_configured"))),
                ("SNMP 版本", ", ".join(basic.get("snmp_versions", [])) or "—"),
                ("本地用户数", basic.get("local_user_count")),
            ]))
        snap = t.config_snapshot or {}
        if snap:
            if not snap.get("compared"):
                status = "首次采集，已建立基线" if snap.get("sha256") else (snap.get("note") or "未对比")
            elif snap.get("changed_since_last"):
                st = snap.get("stats", {})
                status = f"有变化（+{st.get('added_lines', 0)} / -{st.get('removed_lines', 0)} 行）"
            else:
                status = "无变化"
            cards.append(_card("配置基线", [
                ("与上次对比", status), ("上次巡检时间", snap.get("previous_created_at")),
                ("配置摘要(SHA256 前 12 位)", snap.get("sha256")),
            ]))
        interfaces = intf_info.get("interfaces", [])
        if interfaces:
            monitored = {x.lower() for x in (t.monitored_interfaces or [])}
            rows = []
            for i in interfaces:
                name = ("★ " + i["name"]) if i["name"].lower() in monitored else i["name"]
                rows.append([name, i.get("phy"), i.get("protocol"),
                             _fmt(i.get("in_utilization"), "%") if i.get("in_utilization") is not None else "—",
                             _fmt(i.get("out_utilization"), "%") if i.get("out_utilization") is not None else "—",
                             i.get("in_errors"), i.get("out_errors")])
            tables.append(_table("接口列表", ["接口", "物理/链路", "协议/状态", "入方向利用率", "出方向利用率", "入错包", "出错包"], rows))
    return {"cards": cards, "tables": tables}


def _write_raw(result: RunResult, raw_root: Path, save_raw: bool) -> None:
    if not save_raw:
        return
    for t in result.targets:
        if not t.raw:
            continue
        d = raw_root / t.id
        d.mkdir(parents=True, exist_ok=True)
        for label, text in t.raw.items():
            safe = label.replace(":", "_").replace("/", "_").replace("\\", "_")
            try:
                (d / f"{safe}.txt").write_text(text if isinstance(text, str) else str(text), encoding="utf-8")
            except OSError:
                pass


def generate_reports(result: RunResult, out_dir: Path, save_raw: bool = True) -> dict[str, str]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    data = result.to_dict(include_raw=save_raw)
    findings = [f.to_dict() for f in result.all_findings]
    for f in findings:
        f["severity_label"] = SEVERITY_LABEL.get(f["severity"], f["severity"])

    views = {}
    for t in result.targets:
        view = build_target_view(t)
        view["findings"] = [f.to_dict() for f in t.findings]
        for f in view["findings"]:
            f["severity_label"] = SEVERITY_LABEL.get(f["severity"], f["severity"])
        view["diff"] = (t.config_snapshot or {}).get("diff", "")
        views[t.id] = view

    env = Environment(loader=FileSystemLoader(str(_TEMPLATE_DIR)), autoescape=select_autoescape(["html", "xml"]))
    template = env.get_template("report.html.j2")
    html = template.render(
        r=data, targets=data["targets"], findings=findings, views=views, z=data.get("zabbix", {}),
        severity_labels=SEVERITY_LABEL, version=__version__, tagline=TAGLINE,
        os_meta={key: str(meta["label"]) for key, meta in VENDOR_META.items()},
    )
    html_path = out_dir / "report.html"
    html_path.write_text(html, encoding="utf-8")

    json_path = out_dir / "summary.json"
    json_path.write_text(json.dumps({**data, "findings": findings}, ensure_ascii=False, indent=2), encoding="utf-8")

    csv_path = out_dir / "findings.csv"
    with csv_path.open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        writer.writerow(["级别", "区域", "对象", "来源", "类别", "规则ID", "标题", "详情", "当前值", "期望值", "建议"])
        for f in findings:
            writer.writerow([
                f["severity_label"], f["region"], f["target_name"], f["source"], f["category"], f["rule_id"],
                f["title"], f["detail"], _fmt(f.get("actual")), _fmt(f.get("expected")), f["suggestion"],
            ])
    _write_raw(result, out_dir / "raw", save_raw)
    return {"html": str(html_path), "json": str(json_path), "csv": str(csv_path), "dir": str(out_dir)}
