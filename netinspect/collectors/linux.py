"""Ubuntu 24.04 服务器采集（全部为只读命令）。"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from ..config import Device
from ..connectors import CommandFailed, LinuxConnection
from .hardware import collect_linux_hardware, hardware_enabled

# ---------------------------------------------------------------------------
# 纯解析函数（便于离线单测）
# ---------------------------------------------------------------------------

def _to_float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _to_int(value: Any) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def parse_linux_system(text: str) -> dict[str, Any]:
    kv: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            kv[k.strip()] = v.strip()
    uptime_sec = _to_float(kv.get("UPTIME"))
    ntp_raw = kv.get("NTP", "unknown").lower()
    if ntp_raw in ("yes", "true", "1"):
        ntp_synced: bool | None = True
    elif ntp_raw in ("no", "false", "0"):
        ntp_synced = False
    else:
        ntp_synced = None
    ntp_enabled_raw = kv.get("NTP_ENABLED", "unknown").lower()
    ntp_enabled = True if ntp_enabled_raw in ("yes", "true", "1") else (False if ntp_enabled_raw in ("no", "false", "0") else None)
    return {
        "hostname": kv.get("HOSTNAME", ""),
        "os": kv.get("OS", ""),
        "kernel": kv.get("KERNEL", ""),
        "arch": kv.get("ARCH", ""),
        "uptime_seconds": uptime_sec,
        "uptime_days": round(uptime_sec / 86400, 1) if uptime_sec is not None else None,
        "boot_time": kv.get("BOOTTIME", ""),
        "ntp_synced": ntp_synced,
        "ntp_enabled": ntp_enabled,
        "timezone": kv.get("TIMEZONE", ""),
        "reboot_required": kv.get("REBOOT_REQUIRED", "no").lower() == "yes",
    }


def parse_loadavg(text: str, cores: int | None) -> dict[str, Any]:
    parts = text.split()
    loads = [_to_float(parts[i]) if i < len(parts) else None for i in range(3)]
    running = parts[3] if len(parts) > 3 else ""
    per_core = None
    if loads[0] is not None and cores:
        per_core = round(loads[0] / cores, 2)
    return {"load1": loads[0], "load5": loads[1], "load15": loads[2],
            "running_processes": running, "cores": cores, "load_per_core": per_core}


def parse_vmstat(text: str) -> dict[str, Any]:
    data_lines = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 16 and all(re.fullmatch(r"-?\d+", p) for p in parts[:16]):
            data_lines.append(parts)
    if not data_lines:
        return {}
    parts = data_lines[-1]
    us, sy, idle, wa, st = (int(parts[i]) for i in (12, 13, 14, 15, 16))
    return {
        "cpu_user_percent": us,
        "cpu_sys_percent": sy,
        "cpu_iowait_percent": wa,
        "cpu_steal_percent": st,
        "cpu_usage_percent": max(0, min(100, 100 - idle)),
        "procs_running": int(parts[0]),
        "procs_blocked": int(parts[1]),
    }


def parse_meminfo(text: str) -> dict[str, Any]:
    info: dict[str, int] = {}
    for line in text.splitlines():
        m = re.match(r"^(\w+):\s+(\d+)", line)
        if m:
            info[m.group(1)] = int(m.group(2))  # kB
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", info.get("MemFree", 0))
    swap_total = info.get("SwapTotal", 0)
    swap_free = info.get("SwapFree", 0)
    used_pct = round((total - avail) / total * 100, 1) if total else None
    swap_used_pct = round((swap_total - swap_free) / swap_total * 100, 1) if swap_total else 0.0
    return {
        "mem_total_mb": round(total / 1024, 1),
        "mem_available_mb": round(avail / 1024, 1),
        "mem_used_mb": round((total - avail) / 1024, 1),
        "mem_used_percent": used_pct,
        "swap_total_mb": round(swap_total / 1024, 1),
        "swap_used_mb": round((swap_total - swap_free) / 1024, 1),
        "swap_used_percent": swap_used_pct if swap_total else None,
    }


def parse_df_capacity(text: str) -> list[dict[str, Any]]:
    mounts: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in text.splitlines():
        parts = line.split(None, 6)
        if len(parts) < 7 or parts[0] in ("Filesystem", "文件系统"):
            continue
        fs, fstype, blocks, used, avail, cap, mount = parts
        if not cap.endswith("%"):
            continue
        try:
            pct = float(cap.rstrip("%"))
            size_b = int(blocks)
            used_b = int(used)
            avail_b = int(avail)
        except ValueError:
            continue
        if mount in seen:
            continue
        seen.add(mount)
        mounts.append({
            "filesystem": fs, "type": fstype, "mount": mount,
            "size_gb": round(size_b / 1024**3, 2),
            "used_gb": round(used_b / 1024**3, 2),
            "avail_gb": round(avail_b / 1024**3, 2),
            "used_percent": pct,
        })
    return mounts


def parse_df_inode(text: str) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6 or parts[0] in ("Filesystem", "文件系统"):
            continue
        fs, inodes, iused, ifree, cap, mount = parts
        if not cap.endswith("%"):
            continue
        try:
            pct = float(cap.rstrip("%"))
        except ValueError:
            continue
        if mount in seen:
            continue
        seen.add(mount)
        result.append({"filesystem": fs, "mount": mount, "used_percent": pct})
    return result


def parse_ip_output(text: str) -> dict[str, Any]:
    sections: dict[str, list[str]] = {"ADDR": [], "LINK": [], "ROUTE": [], "DNS": []}
    current = None
    for line in text.splitlines():
        m = re.match(r"^@@(\w+)@@$", line.strip())
        if m:
            current = m.group(1)
            continue
        if current in sections:
            sections[current].append(line)

    interfaces: dict[str, dict[str, Any]] = {}
    for line in sections["ADDR"]:
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[0].split("@")[0]
        ips = [p for p in parts[2:] if re.match(r"^\d+\.\d+\.\d+\.\d+(/\d+)?$", p)]
        interfaces[name] = {"name": name, "state": parts[1], "ipv4": ips}
    for line in sections["LINK"]:
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[0].split("@")[0]
        entry = interfaces.setdefault(name, {"name": name, "state": parts[1], "ipv4": []})
        entry["state"] = parts[1]
        m = re.search(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})", line)
        if m:
            entry["mac"] = m.group(1)
    routes = [ln.strip() for ln in sections["ROUTE"] if ln.strip()]
    gateways: list[dict[str, str]] = []
    for r in routes:
        if not r.startswith("default"):
            continue
        via = re.search(r"\bvia\s+(\S+)", r)
        dev = re.search(r"\bdev\s+(\S+)", r)
        gateways.append({"via": via.group(1) if via else "", "dev": dev.group(1) if dev else ""})
    dns = []
    for line in sections["DNS"]:
        m = re.match(r"^\s*nameserver\s+(\S+)", line)
        if m:
            dns.append(m.group(1))
    return {
        "interfaces": list(interfaces.values()),
        "routes": routes,
        "route_count": len(routes),
        "default_gateways": gateways,
        "dns_servers": dns,
    }


def parse_ss(text: str) -> list[dict[str, Any]]:
    ports: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, str]] = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 6 or parts[0] not in ("tcp", "udp"):
            continue
        proto, _state = parts[0], parts[1]
        local = parts[4]
        if ":" not in local:
            continue
        addr, _, port_s = local.rpartition(":")
        port = _to_int(port_s)
        if port is None:
            continue
        proc = ""
        m = re.search(r'users:\(\("([^"]+)"', line)
        if m:
            proc = m.group(1)
        key = (proto, port, proc)
        if key in seen:
            for existing in ports:
                if (existing["proto"], existing["port"], existing["process"]) == key and addr not in existing["address"].split(", "):
                    existing["address"] += ", " + addr
            continue
        seen.add(key)
        ports.append({"proto": proto, "address": addr, "port": port, "process": proc})
    ports.sort(key=lambda x: (x["proto"], x["port"], x["address"]))
    return ports


def parse_sshd(text: str) -> dict[str, Any]:
    kv: dict[str, Any] = {}
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        k = parts[0].lower()
        v = parts[1].strip()
        if k == "maxauthtries":
            kv[k] = _to_int(v)
        else:
            kv[k] = v
    return {
        "port": kv.get("port"),
        "permit_root_login": kv.get("permitrootlogin"),
        "password_authentication": kv.get("passwordauthentication"),
        "pubkey_authentication": kv.get("pubkeyauthentication"),
        "max_auth_tries": kv.get("maxauthtries"),
        "x11_forwarding": kv.get("x11forwarding"),
        "permit_empty_passwords": kv.get("permitemptypasswords"),
        "kbd_interactive_authentication": kv.get("kbdinteractiveauthentication"),
        "allow_tcp_forwarding": kv.get("allowtcpforwarding"),
        "protocol": kv.get("protocol"),
    }


def parse_accounts(text: str) -> dict[str, Any]:
    sections: dict[str, list[str]] = {}
    current = ""
    for line in text.splitlines():
        m = re.match(r"^@@(\w+)@@\s*$", line.strip())
        if m:
            current = m.group(1)
            sections[current] = []
            continue
        if current and line.strip():
            sections[current].append(line.strip())
    uid0 = sections.get("UID0", [])
    empty_pw = sections.get("NOPW", [])
    sudo_raw = " ".join(sections.get("SUDO", []))
    sudo_users = sorted({u.strip() for u in sudo_raw.split(",") if u.strip()})
    auth_keys: dict[str, int] = {}
    for line in sections.get("AUTHKEYS", []):
        m = re.match(r"^(\d+)\s+(.+)$", line)
        if m:
            auth_keys[m.group(2)] = int(m.group(1))
    failed_24h = 0
    for line in sections.get("JOURNAL_FAIL", []):
        v = _to_int(line.strip())
        if v is not None:
            failed_24h = v
    lastb = [ln for ln in sections.get("LASTB", []) if not ln.startswith("btmp begins")]
    return {
        "uid0_users": uid0,
        "extra_uid0_users": [u for u in uid0 if u != "root"],
        "empty_password_users": empty_pw,
        "sudo_users": sudo_users,
        "authorized_keys": auth_keys,
        "ssh_failed_24h": failed_24h,
        "lastb_recent_count": len(lastb),
    }


def parse_docker_ps(text: str) -> list[dict[str, str]]:
    containers: list[dict[str, str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or "|" not in line:
            continue
        parts = line.split("|", 3)
        if len(parts) != 4:
            continue
        containers.append({"name": parts[0], "image": parts[1], "state": parts[2].lower(), "status": parts[3]})
    return containers


def parse_cert_output(text: str, endpoint: str, now: datetime | None = None) -> dict[str, Any] | None:
    m_date = re.search(r"notAfter\s*=\s*(.+)", text)
    if not m_date:
        return None
    raw = m_date.group(1).strip()
    try:
        not_after = datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    subject_m = re.search(r"subject\s*=\s*(.+)", text)
    now = now or datetime.now(timezone.utc)
    return {
        "endpoint": endpoint,
        "subject": subject_m.group(1).strip() if subject_m else "",
        "not_after": not_after.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "days_left": (not_after - now).days,
    }


# ---------------------------------------------------------------------------
# 采集流程
# ---------------------------------------------------------------------------

def collect_linux(device: Device, conn: LinuxConnection, settings: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str], list[str]]:
    raw: dict[str, str] = {}
    errors: list[str] = []
    timeout = int(settings.get("command_timeout", 30))

    def run(label: str, command: str, tmo: int | None = None) -> str:
        try:
            out = conn.exec(command, timeout=tmo or timeout)
            raw[label] = out
            return out
        except CommandFailed as exc:
            errors.append(f"{label}: {exc}")
            raw[label] = f"__ERROR__ {exc}"
            return ""

    sys_out = run("system", (
        "printf 'HOSTNAME='; hostname; "
        "printf 'OS='; (. /etc/os-release 2>/dev/null && printf '%s\\n' \"$PRETTY_NAME\") || echo unknown; "
        "printf 'KERNEL='; uname -r; printf 'ARCH='; uname -m; "
        "printf 'UPTIME='; cut -d' ' -f1 /proc/uptime; "
        "printf 'BOOTTIME='; uptime -s 2>/dev/null || echo unknown; "
        "printf 'NTP='; timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown; "
        "printf 'NTP_ENABLED='; timedatectl show -p NTP --value 2>/dev/null || echo unknown; "
        "printf 'TIMEZONE='; timedatectl show -p Timezone --value 2>/dev/null || echo unknown; "
        "printf 'REBOOT_REQUIRED='; if [ -f /var/run/reboot-required ]; then echo yes; else echo no; fi"
    ))
    cpu_out = run("cpu", "LC_ALL=C vmstat 1 2 2>/dev/null || true", tmo=15)
    cores_out = run("cores", "nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo")
    load_out = run("loadavg", "cat /proc/loadavg")
    mem_out = run("meminfo", "cat /proc/meminfo")
    df_out = run("df", "LC_ALL=C df -P -T -B1 -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null")
    inode_out = run("df_inode", "LC_ALL=C df -P -i -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null")
    net_out = run("network", (
        "echo '@@ADDR@@'; ip -br -4 addr 2>/dev/null; echo '@@LINK@@'; ip -br link 2>/dev/null; "
        "echo '@@ROUTE@@'; ip -4 route 2>/dev/null; echo '@@DNS@@'; cat /etc/resolv.conf 2>/dev/null"
    ))
    ss_out = run("ports", "LC_ALL=C ss -lntup 2>/dev/null || true")
    sshd_out = run("sshd", (
        "( (sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null) | grep -iE '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|maxauthtries|x11forwarding|permitemptypasswords|kbdinteractiveauthentication|allowtcpforwarding|protocol) ' ) || "
        "grep -hiE '^[[:space:]]*(port|permitrootlogin|passwordauthentication|pubkeyauthentication|maxauthtries|x11forwarding|permitemptypasswords|kbdinteractiveauthentication|allowtcpforwarding|protocol)[[:space:]]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true"
    ))
    accounts_out = run("accounts", (
        "echo '@@UID0@@'; awk -F: '$3==0{print $1}' /etc/passwd; "
        "echo '@@NOPW@@'; awk -F: '($2==\"\"){print $1}' /etc/passwd; "
        "echo '@@SUDO@@'; getent group sudo 2>/dev/null | cut -d: -f4; "
        "echo '@@AUTHKEYS@@'; for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do [ -f \"$f\" ] && echo \"$(grep -cve '^\\s*$' \"$f\" 2>/dev/null) $f\"; done; true; "
        "echo '@@JOURNAL_FAIL@@'; journalctl -u ssh -u sshd --since '24 hours ago' --no-pager 2>/dev/null | grep -ciE 'Failed password|Invalid user' || true; "
        "echo '@@LASTB@@'; LC_ALL=C lastb -n 50 2>/dev/null | head -n 50 || true"
    ), tmo=40)
    failed_units_out = run("failed_units", "systemctl --failed --no-legend --plain 2>/dev/null || true")
    services_out: dict[str, str] = {}
    for svc in device.watch_services:
        if not re.fullmatch(r"[A-Za-z0-9_.@-]+", svc):
            continue
        services_out[svc] = run(f"service:{svc}", f"systemctl is-active {svc} 2>/dev/null || true").strip()
    docker_out = ""
    if device.check_docker:
        docker_out = run("docker", (
            "if command -v docker >/dev/null 2>&1; then echo '__DOCKER_OK__'; "
            "docker ps -a --format '{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}' 2>/dev/null || echo '__DOCKER_ERROR__'; "
            "else echo '__DOCKER_MISSING__'; fi 2>/dev/null || true"
        ))

    cores = _to_int(cores_out.strip())
    metrics: dict[str, Any] = {
        "system": parse_linux_system(sys_out),
        "cpu": {**parse_vmstat(cpu_out), **parse_loadavg(load_out, cores)},
        "memory": parse_meminfo(mem_out),
        "disks": parse_df_capacity(df_out),
        "inodes": parse_df_inode(inode_out),
        "network": parse_ip_output(net_out),
        "listening_ports": parse_ss(ss_out),
        "sshd": parse_sshd(sshd_out),
        "accounts": parse_accounts(accounts_out),
        "failed_units": [ln.split()[0] for ln in failed_units_out.splitlines() if ln.strip()],
        "watched_services": services_out,
    }
    if device.check_docker:
        cs = parse_docker_ps(docker_out)
        if "__DOCKER_MISSING__" in docker_out:
            docker_available, docker_note = False, "未安装 Docker"
        elif not docker_out.strip() or docker_out.startswith("__ERROR__") or "__DOCKER_OK__" not in docker_out:
            docker_available, docker_note = False, "无法检测 Docker 状态"
        elif "__DOCKER_ERROR__" in docker_out:
            docker_available, docker_note = False, "Docker 已安装但守护进程不可用"
        else:
            docker_available, docker_note = True, ""
        metrics["docker"] = {
            "available": docker_available,
            "note": docker_note,
            "containers": cs,
            "running": sum(1 for c in cs if c["state"] == "running"),
        }
    # 资产档案 / 硬件清单（只读；可选命令不可用只记录说明，不影响主巡检错误列表）
    if hardware_enabled(device, settings):
        try:
            hw, hw_raw = collect_linux_hardware(
                device, conn, settings, base_memory=metrics.get("memory"),
                base_interfaces=(metrics.get("network") or {}).get("interfaces"),
            )
            if hw:
                metrics["hardware"] = hw
                for k, v in hw_raw.items():
                    raw[k] = v
        except Exception as exc:  # noqa: BLE001
            metrics["hardware"] = {
                "kind": "linux", "notes": [f"硬件信息采集异常: {type(exc).__name__}: {exc}"],
            }
    certs: list[dict[str, Any]] = []
    for ep in device.cert_endpoints:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+:\d+", ep):
            errors.append(f"证书端点格式不正确: {ep}")
            continue
        host = ep.rsplit(":", 1)[0]
        out = run(f"cert:{ep}", f"timeout 8 openssl s_client -connect {ep} -servername {host} </dev/null 2>/dev/null | openssl x509 -noout -subject -dates 2>/dev/null || true", tmo=15)
        parsed = parse_cert_output(out, ep)
        if parsed:
            certs.append(parsed)
        else:
            errors.append(f"证书端点无法获取证书: {ep}")
    if device.cert_endpoints:
        metrics["certificates"] = certs
    return metrics, raw, errors
