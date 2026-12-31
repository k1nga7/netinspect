"""规则判定：根据采集到的指标和阈值生成中文发现项（Finding）。"""
from __future__ import annotations

from typing import Any

from .config import Device
from .models import Finding
from .vendors import os_short, rule_prefix


def _add(findings: list[Finding], device: Device, rule_id: str, severity: str, category: str,
         title: str, detail: str = "", actual: Any = None, expected: Any = None,
         suggestion: str = "") -> None:
    findings.append(Finding(
        rule_id=rule_id, severity=severity, target_id=device.id, target_name=device.name,
        region=device.region, category=category, title=title, detail=detail,
        actual=actual, expected=expected, suggestion=suggestion, source="ssh",
    ))


def connection_finding(device: Device, status: str, error: str) -> Finding:
    if status == "auth_failed":
        suggestion = "请检查资产中填写的密码或会话文件是否正确，或确认 .env 中对应环境变量的密码无误。"
        title = "SSH 认证失败"
    elif status == "unreachable":
        suggestion = "请检查网络连通性、目标端口及防火墙策略。"
        title = "无法连接目标"
    else:
        title = "采集过程发生异常"
        suggestion = "请查看原始输出或手动登录设备核实。"
    return Finding(
        rule_id=f"connection.{status}", severity="critical", target_id=device.id,
        target_name=device.name, region=device.region, category="connection", title=title,
        detail=error, actual=status, expected="ok", suggestion=suggestion, source="connection",
    )


# ---------------------------------------------------------------------------
# Linux
# ---------------------------------------------------------------------------

def check_linux(device: Device, metrics: dict[str, Any], thresholds: dict[str, Any]) -> list[Finding]:
    cfg = thresholds.get("linux", {})
    findings: list[Finding] = []
    sys_m = metrics.get("system", {})
    cpu = metrics.get("cpu", {})
    mem = metrics.get("memory", {})

    # CPU
    usage = cpu.get("cpu_usage_percent")
    if usage is not None:
        if usage >= cfg["cpu_critical"]:
            _add(findings, device, "linux.cpu.high", "critical", "cpu", "CPU 使用率过高",
                 f"当前 CPU 使用率 {usage}%（用户 {cpu.get('cpu_user_percent')}% / 系统 {cpu.get('cpu_sys_percent')}% / iowait {cpu.get('cpu_iowait_percent')}%）",
                 actual=f"{usage}%", expected=f"< {cfg['cpu_warning']}%", suggestion="检查高负载进程（top / ps），确认是否存在异常任务或容量不足。")
        elif usage >= cfg["cpu_warning"]:
            _add(findings, device, "linux.cpu.warn", "warning", "cpu", "CPU 使用率偏高",
                 f"当前 CPU 使用率 {usage}%", actual=f"{usage}%", expected=f"< {cfg['cpu_warning']}%",
                 suggestion="关注高 CPU 进程及业务高峰情况。")
    lpc = cpu.get("load_per_core")
    if lpc is not None:
        if lpc >= cfg["load_per_core_critical"]:
            _add(findings, device, "linux.load.high", "critical", "cpu", "系统负载过高",
                 f"1 分钟负载 {cpu.get('load1')}，{cpu.get('cores')} 核，每核负载 {lpc}",
                 actual=lpc, expected=f"< {cfg['load_per_core_warning']}", suggestion="排查 CPU/IO 瓶颈及阻塞进程。")
        elif lpc >= cfg["load_per_core_warning"]:
            _add(findings, device, "linux.load.warn", "warning", "cpu", "系统负载偏高",
                 f"1 分钟负载 {cpu.get('load1')}，{cpu.get('cores')} 核，每核负载 {lpc}",
                 actual=lpc, expected=f"< {cfg['load_per_core_warning']}", suggestion="关注系统负载趋势。")

    # 内存
    mp = mem.get("mem_used_percent")
    if mp is not None:
        detail = f"已用 {mem.get('mem_used_mb')} MB / 共 {mem.get('mem_total_mb')} MB（{mp}%），可用 {mem.get('mem_available_mb')} MB"
        if mp >= cfg["memory_critical"]:
            _add(findings, device, "linux.memory.high", "critical", "memory", "内存使用率过高", detail,
                 actual=f"{mp}%", expected=f"< {cfg['memory_warning']}%", suggestion="检查内存占用高的进程，确认是否存在泄漏或容量不足。")
        elif mp >= cfg["memory_warning"]:
            _add(findings, device, "linux.memory.warn", "warning", "memory", "内存使用率偏高", detail,
                 actual=f"{mp}%", expected=f"< {cfg['memory_warning']}%", suggestion="关注内存使用趋势及缓存占用。")
    sp = mem.get("swap_used_percent")
    if sp is not None and (mem.get("swap_total_mb") or 0) > 0:
        if sp >= cfg.get("swap_critical", 80):
            _add(findings, device, "linux.swap.high", "critical", "memory", "Swap 使用率过高",
                 f"Swap 已用 {mem.get('swap_used_mb')} MB / {mem.get('swap_total_mb')} MB（{sp}%）",
                 actual=f"{sp}%", expected=f"< {cfg['swap_warning']}%", suggestion="系统可能内存不足发生换页，请检查内存占用。")
        elif sp >= cfg["swap_warning"]:
            _add(findings, device, "linux.swap.warn", "warning", "memory", "Swap 使用率偏高",
                 f"Swap 已用 {mem.get('swap_used_mb')} MB / {mem.get('swap_total_mb')} MB（{sp}%）",
                 actual=f"{sp}%", expected=f"< {cfg['swap_warning']}%", suggestion="检查是否有进程大量占用内存。")

    # 磁盘
    for mnt in metrics.get("disks", []):
        pct = mnt.get("used_percent")
        if pct is None:
            continue
        detail = f"{mnt.get('mount')} ({mnt.get('type')}) 已用 {mnt.get('used_gb')} GB / 共 {mnt.get('size_gb')} GB（{pct}%），剩余 {mnt.get('avail_gb')} GB"
        if pct >= cfg["disk_critical"]:
            _add(findings, device, f"linux.disk.{mnt.get('mount')}", "critical", "disk", "磁盘使用率过高", detail,
                 actual=f"{pct}%", expected=f"< {cfg['disk_warning']}%", suggestion="立即清理日志/缓存/旧文件，或扩容磁盘。")
        elif pct >= cfg["disk_warning"]:
            _add(findings, device, f"linux.disk.{mnt.get('mount')}", "warning", "disk", "磁盘使用率偏高", detail,
                 actual=f"{pct}%", expected=f"< {cfg['disk_warning']}%", suggestion="清理无用文件或规划扩容。")
    for ino in metrics.get("inodes", []):
        pct = ino.get("used_percent")
        if pct is None:
            continue
        if pct >= cfg["inode_critical"]:
            _add(findings, device, f"linux.inode.{ino.get('mount')}", "critical", "disk", "inode 使用率过高",
                 f"{ino.get('mount')} inode 使用率 {pct}%", actual=f"{pct}%", expected=f"< {cfg['inode_warning']}%",
                 suggestion="查找并清理大量小文件（如缓存、会话文件、日志）。")
        elif pct >= cfg["inode_warning"]:
            _add(findings, device, f"linux.inode.{ino.get('mount')}", "warning", "disk", "inode 使用率偏高",
                 f"{ino.get('mount')} inode 使用率 {pct}%", actual=f"{pct}%", expected=f"< {cfg['inode_warning']}%",
                 suggestion="关注小文件数量增长。")

    # 系统状态
    if sys_m.get("reboot_required"):
        _add(findings, device, "linux.reboot_required", "warning", "system", "系统有待重启生效的更新",
             "存在 /var/run/reboot-required 标记文件", actual="需要重启", expected="不需要重启",
             suggestion="安排维护窗口重启服务器以完成内核/系统更新。")
    if sys_m.get("ntp_synced") is False:
        _add(findings, device, "linux.ntp.unsynced", "warning", "ntp", "时间同步未完成",
             f"NTP 已启用: {sys_m.get('ntp_enabled')}，同步状态: 未同步", actual="未同步", expected="已同步",
             suggestion="检查 systemd-timesyncd / chrony 服务及上游 NTP 服务器配置。")
    tz = sys_m.get("timezone")
    if tz and tz not in ("Asia/Shanghai", "Asia/Chongqing", "PRC", "unknown", ""):
        _add(findings, device, "linux.timezone.unexpected", "info", "system", "系统时区不是 Asia/Shanghai",
             f"当前时区: {tz}（NTP 已同步时系统时间本身准确，但日志时间戳会与本地时间不一致）",
             actual=tz, expected="Asia/Shanghai", suggestion="如非业务需要，可执行 timedatectl set-timezone Asia/Shanghai 统一时区。")
    failed_units = metrics.get("failed_units") or []
    if failed_units:
        _add(findings, device, "linux.systemd.failed", "warning", "services", "存在失败的 systemd 服务",
             "失败单元: " + ", ".join(failed_units[:10]) + (" ..." if len(failed_units) > 10 else ""),
             actual=len(failed_units), expected=0, suggestion="执行 systemctl status <unit> 与 journalctl -u <unit> 查看原因。")
    for svc, state in (metrics.get("watched_services") or {}).items():
        if state != "active":
            _add(findings, device, f"linux.service.{svc}", "critical", "services", f"关键服务 {svc} 未运行",
                 f"systemctl is-active {svc} 返回: {state or '无输出'}", actual=state or "unknown", expected="active",
                 suggestion=f"执行 systemctl status {svc} 查看原因并恢复服务。")

    # Docker
    docker = metrics.get("docker") or {}
    bad_containers = []
    exited_containers = []
    for c in docker.get("containers", []):
        status = c.get("status", "").lower()
        if c.get("state") in ("restarting", "dead") or "unhealthy" in status:
            bad_containers.append(f"{c.get('name')}({c.get('status')})")
        elif c.get("state") == "exited":
            exited_containers.append(c.get("name", ""))
    if bad_containers:
        _add(findings, device, "linux.docker.unhealthy", "warning", "docker", "存在异常状态的 Docker 容器",
             "异常容器: " + ", ".join(bad_containers), actual=len(bad_containers), expected=0,
             suggestion="执行 docker ps -a 与 docker logs <容器> 排查。")
    if exited_containers:
        _add(findings, device, "linux.docker.exited", "info", "docker", "存在已停止的 Docker 容器",
             "已停止容器: " + ", ".join(exited_containers[:15]) + (" ..." if len(exited_containers) > 15 else ""),
             actual=len(exited_containers), expected="按需运行", suggestion="确认是否为一次性任务容器；如为常驻服务请启动并检查退出原因。")

    # SSH 配置
    sshd = metrics.get("sshd") or {}
    prl = (sshd.get("permit_root_login") or "").lower()
    pwa = (sshd.get("password_authentication") or "").lower()
    if sshd.get("permit_empty_passwords") == "yes":
        _add(findings, device, "linux.ssh.empty_password", "critical", "ssh", "SSH 允许空密码登录",
             "sshd 配置 PermitEmptyPasswords yes", actual="yes", expected="no",
             suggestion="在 /etc/ssh/sshd_config 中设置 PermitEmptyPasswords no 并重载 sshd。")
    if prl == "yes" and pwa == "yes":
        _add(findings, device, "linux.ssh.root_password_login", "warning", "ssh", "SSH 允许 root 密码登录",
             "PermitRootLogin yes 且 PasswordAuthentication yes", actual="允许", expected="禁止或仅允许密钥",
             suggestion="建议设置 PermitRootLogin prohibit-password，并逐步改用密钥认证。")
    if pwa == "yes":
        _add(findings, device, "linux.ssh.password_auth", "info", "ssh", "SSH 开启了密码认证",
             "PasswordAuthentication yes", actual="开启", expected="如无必要建议关闭",
             suggestion="条件允许时改用 SSH 密钥登录并关闭密码认证。")

    # 账号与登录安全
    acc = metrics.get("accounts") or {}
    extra_uid0 = acc.get("extra_uid0_users") or []
    if extra_uid0:
        _add(findings, device, "linux.account.uid0", "critical", "accounts", "存在 root 之外的 UID 0 账号",
             "UID 0 账号: " + ", ".join(extra_uid0), actual=", ".join(extra_uid0), expected="仅 root",
             suggestion="核实该账号用途，非必要立即禁用或删除。")
    empty_pw = acc.get("empty_password_users") or []
    if empty_pw:
        _add(findings, device, "linux.account.empty_password", "critical", "accounts", "存在空密码账号",
             "空密码账号: " + ", ".join(empty_pw), actual=", ".join(empty_pw), expected="无",
             suggestion="立即为相关账号设置强密码或锁定账号。")
    failed_24h = acc.get("ssh_failed_24h") or 0
    if failed_24h >= cfg["failed_ssh_logins_critical"]:
        _add(findings, device, "linux.ssh.bruteforce", "critical", "accounts", "SSH 登录失败次数异常（疑似暴力破解）",
             f"最近 24 小时 SSH 登录失败 {failed_24h} 次", actual=failed_24h, expected=f"< {cfg['failed_ssh_logins_warning']}",
             suggestion="检查来源 IP，配置 fail2ban / 防火墙限制，并禁用密码登录。")
    elif failed_24h >= cfg["failed_ssh_logins_warning"]:
        _add(findings, device, "linux.ssh.bruteforce", "warning", "accounts", "SSH 登录失败次数较多",
             f"最近 24 小时 SSH 登录失败 {failed_24h} 次", actual=failed_24h, expected=f"< {cfg['failed_ssh_logins_warning']}",
             suggestion="排查失败来源 IP，评估是否需要封禁或限制。")

    # 网络
    net = metrics.get("network") or {}
    ifaces = net.get("interfaces", [])
    biz_up = [i for i in ifaces if i.get("name") != "lo" and i.get("state", "").upper() == "UP"]
    if ifaces and not biz_up:
        _add(findings, device, "linux.network.no_up_interface", "critical", "network", "没有处于 UP 状态的业务网卡",
             "非 lo 网卡均未处于 UP 状态", actual=0, expected=">= 1", suggestion="检查网卡链路及网络配置。")
    if not net.get("default_gateways"):
        _add(findings, device, "linux.network.no_default_route", "warning", "network", "缺少默认路由",
             "ip route 中未发现 default 路由", actual="无", expected="存在默认路由",
             suggestion="检查 /etc/netplan 配置及 ip route。")
    if not net.get("dns_servers"):
        _add(findings, device, "linux.network.no_dns", "warning", "network", "未配置 DNS 服务器",
             "/etc/resolv.conf 中没有 nameserver", actual="无", expected="至少 1 个", suggestion="检查 systemd-resolved / netplan DNS 配置。")

    # 证书
    for cert in metrics.get("certificates", []) or []:
        days = cert.get("days_left")
        if days is None:
            continue
        if days <= cfg["cert_critical_days"]:
            _add(findings, device, f"linux.cert.{cert.get('endpoint')}", "critical", "cert", "TLS 证书即将过期或已过期",
                 f"{cert.get('endpoint')} 证书到期时间 {cert.get('not_after')}，剩余 {days} 天",
                 actual=f"{days} 天", expected=f"> {cfg['cert_warning_days']} 天", suggestion="尽快续签并部署新证书。")
        elif days <= cfg["cert_warning_days"]:
            _add(findings, device, f"linux.cert.{cert.get('endpoint')}", "warning", "cert", "TLS 证书即将过期",
                 f"{cert.get('endpoint')} 证书到期时间 {cert.get('not_after')}，剩余 {days} 天",
                 actual=f"{days} 天", expected=f"> {cfg['cert_warning_days']} 天", suggestion="安排证书续签。")
    return findings


# ---------------------------------------------------------------------------
# 网络设备（华为 / 华三 / 思科 / 锐捷 / 深信服 / 绿盟 / 安恒 / 山石 / 天融信 / 启明星辰 / 迪普）
# ---------------------------------------------------------------------------

_NETWORK_DEFAULT_THRESHOLDS: dict[str, Any] = {
    "cpu_warning": 80, "cpu_critical": 90,
    "memory_warning": 80, "memory_critical": 90,
    "reboot_recent_minutes": 10,
}


def check_huawei(device: Device, metrics: dict[str, Any], thresholds: dict[str, Any]) -> list[Finding]:
    """兼容旧调用：华为 VRP 规则（规则前缀固定为 huawei）。"""
    return _check_network(device, metrics, thresholds, prefix="huawei")


def check_network(device: Device, metrics: dict[str, Any], thresholds: dict[str, Any]) -> list[Finding]:
    """多厂商网络设备规则：规则 ID 使用厂商前缀（huawei / h3c / cisco / ruijie / sangfor /
    nsfocus / dbappsecurity / hillstone / topsec / venustech / dptech）。"""
    return _check_network(device, metrics, thresholds, prefix=rule_prefix(device.os))


def _check_network(device: Device, metrics: dict[str, Any], thresholds: dict[str, Any], prefix: str = "huawei") -> list[Finding]:
    cfg = dict(_NETWORK_DEFAULT_THRESHOLDS)
    cfg.update(thresholds.get("huawei", {}) or {})  # 兼容旧配置：huawei 段也作为各网络设备默认阈值
    cfg.update(thresholds.get(prefix, {}) or {})
    label = os_short(device.os)
    findings: list[Finding] = []
    cpu = metrics.get("cpu") or {}
    mem = metrics.get("memory") or {}
    ver = metrics.get("version") or {}

    cpu_val = cpu.get("current_percent")
    if cpu_val is not None:
        extra = []
        if cpu.get("five_min_percent") is not None:
            extra.append(f"5 分钟 {cpu['five_min_percent']}%")
        if cpu.get("max_percent") is not None:
            extra.append(f"峰值 {cpu['max_percent']}%")
        detail = f"当前 CPU 利用率 {cpu_val}%" + ("（" + "，".join(extra) + "）" if extra else "")
        if cpu_val >= cfg["cpu_critical"]:
            _add(findings, device, f"{prefix}.cpu.high", "critical", "cpu", "CPU 利用率过高", detail,
                 actual=f"{cpu_val}%", expected=f"< {cfg['cpu_warning']}%", suggestion="检查业务流量、异常会话或安全策略日志，必要时排查高占用进程。")
        elif cpu_val >= cfg["cpu_warning"]:
            _add(findings, device, f"{prefix}.cpu.warn", "warning", "cpu", "CPU 利用率偏高", detail,
                 actual=f"{cpu_val}%", expected=f"< {cfg['cpu_warning']}%", suggestion="持续观察 CPU 趋势，结合流量和会话数排查。")

    mem_val = mem.get("usage_percent")
    mem_vals = [v for v in (mem.get("usage_percent"), mem.get("device_usage_percent"), mem.get("dynamic_usage_percent")) if v is not None]
    if mem_vals:
        mem_val = max(mem_vals)
        detail = f"内存利用率 {mem_val}%"
        extra_mem = []
        if mem.get("device_usage_percent") is not None:
            extra_mem.append(f"设备整机 {mem['device_usage_percent']}%")
        if mem.get("dynamic_usage_percent") is not None:
            extra_mem.append(f"动态内存 {mem['dynamic_usage_percent']}%")
        if extra_mem:
            detail += "（管理面 " + f"{mem.get('usage_percent')}%，" + "，".join(extra_mem) + "）"
        if mem_val >= cfg["memory_critical"]:
            _add(findings, device, f"{prefix}.memory.high", "critical", "memory", "内存利用率过高", detail,
                 actual=f"{mem_val}%", expected=f"< {cfg['memory_warning']}%", suggestion="检查会话表、ARP/路由表项及内存占用，必要时重启空闲服务或升级扩容。")
        elif mem_val >= cfg["memory_warning"]:
            _add(findings, device, f"{prefix}.memory.warn", "warning", "memory", "内存利用率偏高", detail,
                 actual=f"{mem_val}%", expected=f"< {cfg['memory_warning']}%", suggestion="关注内存趋势，排查异常表项增长。")

    uptime_sec = ver.get("uptime_seconds")
    if uptime_sec is not None and 0 <= uptime_sec < cfg.get("reboot_recent_minutes", 10) * 60:
        _add(findings, device, f"{prefix}.uptime.recent_reboot", "warning", "system", "设备近期发生过重启",
             f"设备 uptime 仅 {uptime_sec} 秒", actual=ver.get("uptime_text"), expected=f"> {cfg.get('reboot_recent_minutes', 10)} 分钟",
             suggestion="确认是否为计划内重启；如非计划内，请检查掉电、死机日志及告警。")

    # 接口
    intf_info = metrics.get("interface_info") or {}
    interfaces = intf_info.get("interfaces", [])
    by_name = {i["name"].lower(): i for i in interfaces}
    monitored = device.monitored_interfaces or []
    for name in monitored:
        intf = by_name.get(name.lower())
        if not intf:
            _add(findings, device, f"{prefix}.interface.{name}.missing", "warning", "interfaces", f"未找到监控接口 {name}",
                 "接口摘要输出中没有该接口", actual="不存在", expected="存在", suggestion="核对资产清单 monitored_interfaces 中的接口名。")
            continue
        if intf.get("admin_down"):
            _add(findings, device, f"{prefix}.interface.{name}.down", "critical", "interfaces", f"监控接口 {name} 被管理性关闭",
                 f"物理/链路状态={intf.get('phy')}，协议={intf.get('protocol')}",
                 actual="管理性关闭", expected="up/up", suggestion="确认该接口是否应启用；如需要请在设备上启用该接口（如 undo shutdown / no shutdown）。")
        elif not intf.get("up"):
            _add(findings, device, f"{prefix}.interface.{name}.down", "critical", "interfaces", f"监控接口 {name} 状态异常",
                 f"物理/链路状态={intf.get('phy')}，协议={intf.get('protocol')}", actual=f"{intf.get('phy')}/{intf.get('protocol')}", expected="up/up",
                 suggestion="检查对端设备、光模块/线缆及接口配置。")
        if intf.get("in_errors", 0) > 0 or intf.get("out_errors", 0) > 0:
            _add(findings, device, f"{prefix}.interface.{name}.errors", "warning", "interfaces", f"监控接口 {name} 存在错包",
                 f"inErrors={intf.get('in_errors')} outErrors={intf.get('out_errors')}", actual=intf.get("in_errors", 0) + intf.get("out_errors", 0),
                 expected=0, suggestion="检查线缆、光模块、双工/速率协商；若为累计计数且不再增长可忽略。")
    if not monitored:
        err_ifaces = [i for i in interfaces if i.get("up") and (i.get("in_errors", 0) > 0 or i.get("out_errors", 0) > 0)]
        if err_ifaces:
            detail = ", ".join(f"{i['name']}(in:{i['in_errors']}/out:{i['out_errors']})" for i in err_ifaces[:10])
            _add(findings, device, f"{prefix}.interfaces.errors", "info", "interfaces", "部分 UP 接口存在累计错包",
                 detail, actual=len(err_ifaces), expected=0, suggestion="确认错包计数是否持续增长；若持续增长请检查物理链路。")

    # 路由
    routing = metrics.get("routing") or {}
    if routing.get("total") is not None and routing.get("active") == 0:
        _add(findings, device, f"{prefix}.routing.empty", "critical", "routing", "路由表没有活跃路由",
             f"路由统计 total={routing.get('total')} active={routing.get('active')}", actual=0, expected="> 0",
             suggestion="检查路由协议邻居、静态路由及接口状态。")

    # NTP
    ntp = metrics.get("ntp") or {}
    if ntp.get("synchronized") is False:
        detail = f"clock status: {ntp.get('status') or '未知'}"
        if ntp.get("enabled") is False:
            detail = "NTP 未启用"
        _add(findings, device, f"{prefix}.ntp.unsynced", "warning", "ntp", "NTP 时间未同步", detail,
             actual=ntp.get("status") or "未同步", expected="synchronized",
             suggestion="检查 NTP 服务器配置、到 NTP 服务器的网络可达性及 NTP 同步状态。")

    # 基础配置
    basic = metrics.get("config_basic")
    if basic:
        if basic.get("telnet_enabled"):
            _add(findings, device, f"{prefix}.config.telnet", "warning", "config", "设备开启了 Telnet 服务",
                 f"{label}设备配置中发现 Telnet 服务启用语句或 VTY 允许 telnet 接入", actual="开启", expected="关闭",
                 suggestion="建议关闭 Telnet，仅使用 SSH 管理设备。")
        if not basic.get("ssh_enabled"):
            _add(findings, device, f"{prefix}.config.ssh", "info", "config", "配置中未发现 SSH 服务启用语句",
                 f"未在{label}设备配置中发现 SSH 服务启用相关语句，请人工核实 SSH 管理方式",
                 actual="未发现", expected="开启", suggestion="确认 SSH 服务处于启用状态，并限制 VTY 来源。")
        if not basic.get("ntp_servers"):
            _add(findings, device, f"{prefix}.config.ntp", "warning", "config", "未配置 NTP 服务器",
                 f"配置中没有发现{label}设备的 NTP 服务器配置", actual="未配置", expected="已配置 NTP 服务器",
                 suggestion="配置统一的内网 NTP 服务器，保证日志和证书时间准确。")
        if not basic.get("loghosts"):
            _add(findings, device, f"{prefix}.config.loghost", "warning", "config", "未配置远程日志服务器",
                 f"配置中没有发现{label}设备的远程日志服务器配置", actual="未配置", expected="已配置日志服务器",
                 suggestion="配置远程日志服务器将日志集中收集，便于审计与故障追溯。")
    return findings
