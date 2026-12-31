"""一键读取本机终端会话文件（Xshell / MobaXterm / SecureCRT），并导入为巡检资产。

- 仅读取会话文件中的连接元数据（会话名、主机、端口、用户名、会话文件引用、是否保存密码），
  不在扫描阶段解密或显示密码；密码仍由巡检时的凭据解析器按需从会话文件读取。
- 支持用户勾选要读取的客户端（xshell / moba / scrt），逐条勾选要导入的会话。
"""
from __future__ import annotations

import configparser
import dataclasses
import os
import re
from pathlib import Path
from typing import Any, Iterable

from .overlay import load_overlay, local_path, normalize_device, save_overlay, upsert_device, validate_device
from .scrt import scrt_sessions_dir
from .sessions import (
    _ci_get,
    _moba_bookmarks,
    _moba_parse_ini,
    _moba_registry_passwords,
    _read_text_any,
    _xshell_section,
    _xshell_session_dirs,
)
from .vendors import SUPPORTED_OS, default_vendor, normalize_os

CLIENTS = ("xshell", "moba", "scrt")
CLIENT_LABELS = {"xshell": "Xshell", "moba": "MobaXterm", "scrt": "SecureCRT"}
CLIENT_TAGS = {"xshell": "xshell", "moba": "mobaxterm", "scrt": "securecrt"}
_ID_PREFIX = {"xshell": "xsh", "moba": "moba", "scrt": "scrt"}


# ---------------------------------------------------------------------------
# 会话文件发现与元数据解析
# ---------------------------------------------------------------------------

def _parse_port(value: Any, default: int = 22) -> int:
    text = str(value or "").strip()
    if not text:
        return default
    try:
        port = int(text)
    except (TypeError, ValueError):
        return default
    return port if 1 <= port <= 65535 else default


def _parse_scrt_port(value: Any, default: int = 22) -> int:
    """SecureCRT 的 D: 数值字段通常为 8 位十六进制（如端口 22 写作 00000016）。"""
    text = str(value or "").strip()
    if not text:
        return default
    if re.fullmatch(r"[0-9A-Fa-f]{8}", text) and text.startswith("0000"):
        try:
            port = int(text, 16)
            if 1 <= port <= 65535:
                return port
        except ValueError:
            pass
    return _parse_port(text, default)


def _xshell_dirs(dirs: Iterable[str | Path] | None = None) -> list[Path]:
    if dirs:
        return [Path(d).expanduser() for d in dirs]
    env = os.environ.get("NETINSPECT_XSHELL_SESSIONS_DIR", "").strip()
    if env:
        return [Path(p.strip()).expanduser() for p in env.split(os.pathsep) if p.strip()]
    return _xshell_session_dirs()


def _parse_xshell_meta(path: Path) -> dict[str, Any] | None:
    try:
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        cp.read_string(_read_text_any(path))
    except Exception:  # noqa: BLE001
        return None
    conn = _xshell_section(cp, "CONNECTION")
    if conn is None:
        return {}
    auth = _xshell_section(cp, "CONNECTION:AUTHENTICATION")
    if auth is None:
        auth = conn
    host = _ci_get(conn, "Host").strip()
    if not host:
        return {}
    protocol = _ci_get(conn, "Protocol").strip().lower()
    if protocol and "ssh" not in protocol:
        return {}
    return {
        "name": path.stem,
        "host": host,
        "port": _parse_port(_ci_get(conn, "Port") or "22"),
        "username": _ci_get(auth, "UserName", "Username", "User").strip(),
        "has_password": bool(_ci_get(auth, "Password")),
    }


def _scan_xshell(dirs: Iterable[str | Path] | None = None) -> tuple[list[dict[str, Any]], dict[str, Any], list[str]]:
    sessions: list[dict[str, Any]] = []
    errors: list[str] = []
    bases = _xshell_dirs(dirs)
    default_bases = set()
    try:
        default_bases = {p.resolve() for p in _xshell_session_dirs()}
    except Exception:  # noqa: BLE001
        pass
    existing_bases = []
    for base in bases:
        if not base.is_dir():
            continue
        existing_bases.append(base)
        in_default = False
        try:
            in_default = base.resolve() in default_bases
        except Exception:  # noqa: BLE001
            pass
        for path in sorted(base.rglob("*.xsh")):
            meta = _parse_xshell_meta(path)
            if meta is None:
                errors.append(f"Xshell: 无法解析会话文件 {path}")
                continue
            if not meta:
                continue
            try:
                ref = path.resolve().relative_to(base.resolve()).as_posix() if in_default else str(path.resolve())
            except Exception:  # noqa: BLE001
                ref = str(path.resolve())
            sessions.append({
                "client": "xshell", "client_label": CLIENT_LABELS["xshell"], **meta,
                "session_file": ref, "source_path": str(path.resolve()),
            })
    available = bool(existing_bases)
    status = {
        "available": available,
        "path": os.pathsep.join(str(p) for p in existing_bases),
        "count": len(sessions),
        "message": ("检测到会话目录：" + "；".join(str(p) for p in existing_bases)) if available
                   else "未检测到 Xshell 会话目录（支持 7 及以上版本，默认在“文档”或 APPDATA 的 NetSarang Computer/<版本>/Xshell/Sessions）",
    }
    return sessions, status, errors


def _moba_ini_candidates() -> list[Path]:
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA") or (home / "AppData" / "Roaming"))
    local = Path(os.environ.get("LOCALAPPDATA") or (home / "AppData" / "Local"))
    return [
        home / "Documents" / "MobaXterm" / "MobaXterm.ini",
        appdata / "MobaXterm" / "MobaXterm.ini",
        local / "MobaXterm" / "MobaXterm.ini",
        home / "MobaXterm.ini",
        home / "Documents" / "MobaXterm.ini",
    ]


def _scan_moba(ini_path: str | Path | None = None, use_registry: bool = True) -> tuple[list[dict[str, Any]], dict[str, Any], list[str]]:
    sessions: list[dict[str, Any]] = []
    errors: list[str] = []
    candidate: Path | None = None
    if ini_path:
        candidate = Path(ini_path).expanduser()
    else:
        env = os.environ.get("NETINSPECT_MOBA_INI", "").strip()
        if env:
            candidate = Path(env).expanduser()
        else:
            candidate = next((p for p in _moba_ini_candidates() if p.is_file()), None)
    if candidate is None or not candidate.is_file():
        return [], {"available": False, "path": str(candidate or ""), "count": 0,
                    "message": "未检测到 MobaXterm.ini（默认在“文档/MobaXterm”或 APPDATA/MobaXterm）"}, errors
    try:
        sections = _moba_parse_ini(_read_text_any(candidate))
    except Exception as exc:  # noqa: BLE001
        return [], {"available": False, "path": str(candidate), "count": 0,
                    "message": f"MobaXterm.ini 解析失败：{exc}"}, [f"MobaXterm: {exc}"]
    bookmarks = _moba_bookmarks(sections)
    pwd_keys: set[str] = set()
    for sec_name, items in sections.items():
        if sec_name.lower() == "passwords":
            pwd_keys.update(k.lower() for k, _v in items)
    if use_registry:
        try:
            pwd_keys.update(k.lower() for k in _moba_registry_passwords())
        except Exception:  # noqa: BLE001
            pass
    seen: set[str] = set()
    for b in bookmarks:
        host = str(b.get("host") or "").strip()
        if not host:
            continue
        name = str(b.get("name") or "").strip() or host
        user = str(b.get("username") or "").strip()
        port = _parse_port(b.get("port") or 22)
        lookup_user = user.rsplit(":", 1)[-1] if "@" in user else user
        keys = {f"{lookup_user}@{host}".lower(), host.lower()}
        has_pw = any(k in pwd_keys for k in keys) or any(k.endswith("@" + host.lower()) for k in pwd_keys)
        ref = f"{candidate.resolve()}::{name}"
        if ref.lower() in seen:
            continue
        seen.add(ref.lower())
        sessions.append({
            "client": "moba", "client_label": CLIENT_LABELS["moba"],
            "name": name, "host": host, "port": port, "username": lookup_user,
            "has_password": has_pw, "session_file": ref, "source_path": str(candidate.resolve()),
            "bookmark_keys": sorted(keys),
        })
    status = {"available": True, "path": str(candidate.resolve()), "count": len(sessions),
              "message": f"检测到 MobaXterm 配置：{candidate}"}
    return sessions, status, errors


def _scrt_dir(custom: str | Path | None = None) -> Path:
    if custom:
        return Path(custom).expanduser()
    env = os.environ.get("NETINSPECT_SCRT_SESSIONS_DIR", "").strip()
    if env:
        return Path(env).expanduser()
    return scrt_sessions_dir()


def _parse_scrt_meta(path: Path) -> dict[str, Any] | None:
    try:
        text = _read_text_any(path)
    except OSError:
        return None
    vals: dict[str, str] = {}
    # 注意只允许行内空白 [ \t]*，不能用 \s*（空值时会跨行把下一行内容当成当前值）
    for m in re.finditer(r'^[SDZ]:"([^"]+)"[ \t]*=[ \t]*(.*)$', text, re.M):
        vals[m.group(1).strip().lower()] = m.group(2).strip()
    host = vals.get("hostname", "").strip()
    if not host:
        return None
    proto = vals.get("protocol name", vals.get("protocol", "")).strip()
    if proto and "ssh" not in proto.lower():
        return None
    # SecureCRT 实际把 SSH 端口保存在 D:"[SSH2] Port"（十六进制，如 00000016=22、000008AE=2222）；
    # 兼容少数版本使用 "Port" 键的情况。
    port_raw = (vals.get("[ssh2] port") or vals.get("[ssh1] port") or vals.get("ssh2 port")
                or vals.get("port") or "")
    return {
        "name": path.stem,
        "host": host,
        "port": _parse_scrt_port(port_raw),
        "username": vals.get("username", "").strip(),
        "has_password": bool(vals.get("password v2") or vals.get("password")),
    }


def _scan_scrt(custom_dir: str | Path | None = None) -> tuple[list[dict[str, Any]], dict[str, Any], list[str]]:
    sessions: list[dict[str, Any]] = []
    errors: list[str] = []
    base = _scrt_dir(custom_dir)
    if not base.is_dir():
        return [], {"available": False, "path": str(base), "count": 0,
                    "message": f"未检测到 SecureCRT 会话目录：{base}"}, errors
    default_base: set[Path] = set()
    try:
        default_base = {scrt_sessions_dir().resolve()}
    except Exception:  # noqa: BLE001
        pass
    in_default = False
    try:
        in_default = base.resolve() in default_base
    except Exception:  # noqa: BLE001
        pass
    for path in sorted(base.rglob("*.ini")):
        if any(part.startswith("__") for part in path.relative_to(base).parts):
            continue
        meta = _parse_scrt_meta(path)
        if not meta:
            continue
        try:
            ref = path.resolve().relative_to(base.resolve()).as_posix() if in_default else str(path.resolve())
        except Exception:  # noqa: BLE001
            ref = str(path.resolve())
        sessions.append({
            "client": "scrt", "client_label": CLIENT_LABELS["scrt"], **meta,
            "session_file": ref, "source_path": str(path.resolve()),
        })
    status = {"available": True, "path": str(base.resolve()), "count": len(sessions),
              "message": f"检测到 SecureCRT 会话目录：{base}"}
    return sessions, status, errors


def scan_sessions(
    clients: Iterable[str] | None = None,
    *,
    xshell_dirs: Iterable[str | Path] | None = None,
    moba_ini: str | Path | None = None,
    scrt_dir: str | Path | None = None,
    moba_registry: bool = True,
) -> dict[str, Any]:
    """扫描所选客户端的会话文件，返回元数据列表与各客户端检测状态（不解密密码）。"""
    wanted = [c for c in CLIENTS if c in set(clients or CLIENTS)]
    sessions: list[dict[str, Any]] = []
    status: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    for client in wanted:
        if client == "xshell":
            items, st, errs = _scan_xshell(xshell_dirs)
        elif client == "moba":
            items, st, errs = _scan_moba(moba_ini, use_registry=moba_registry)
        else:
            items, st, errs = _scan_scrt(scrt_dir)
        sessions.extend(items)
        status[client] = {**st, "label": CLIENT_LABELS[client]}
        errors.extend(errs)
    order = {c: i for i, c in enumerate(CLIENTS)}
    sessions.sort(key=lambda s: (order.get(s["client"], 9), s["name"].lower(), s["host"]))
    return {"sessions": sessions, "status": status, "errors": errors}


# ---------------------------------------------------------------------------
# 导入为巡检资产（写入 inventory.local.yaml 覆盖层）
# ---------------------------------------------------------------------------

def infer_session_kind(session: dict[str, Any]) -> tuple[str | None, str | None]:
    """根据会话名称/所在路径关键字推断网络设备类型与角色（返回 (os, role)，无法判断返回 (None, None)）。

    终端会话文件本身不保存设备厂商/操作系统，只保存连接参数；这里按名称/路径中的常见标识推断：
    - 防火墙：FW / Firewall / 防火墙 / USG / NGAF / WAF / IPS / 深信服 AF 等安全设备 ...
    - 交换机：Switch / SW / 交换机 / S5xxx / C9300 / RG-Sxxx ...
    - 路由器：Router / 路由器 / ARxxx ...
    - 厂商标识：huawei/华为、h3c/华三、cisco/思科、ruijie/锐捷、sangfor/深信服、
      nsfocus/绿盟、dbapp/安恒、hillstone/stoneos/山石、topsec/天融信、venustech/启明星辰、dptech/迪普；
      网络设备未标明厂商时按华为 VRP 推断，导入后可在资产管理中修改。
    服务器类会话（Nginx / SVN / Jenkins / LDAP / Zabbix / 代理 / Graylog / 阿里云 等）返回 None，沿用导入时的默认类型。
    """
    name = str(session.get("name") or "")
    ref = str(session.get("session_file") or "")
    src = str(session.get("source_path") or "")
    # 只使用文件名与相对路径片段，避免绝对路径中的用户名/临时目录造成误判
    if src and ref:
        try:
            rel = Path(src).name if os.path.isabs(ref) else ref
        except Exception:  # noqa: BLE001
            rel = ref
    else:
        rel = ref
    text = f"{name} {rel}".lower().replace("\\", "/")

    def has(pattern: str) -> bool:
        return re.search(pattern, text, re.I) is not None

    vendor: str | None = None
    if has(r"sangfor|深信服|ngaf"):
        vendor = "sangfor"
    elif has(r"nsfocus|绿盟"):
        vendor = "nsfocus"
    elif has(r"dbappsecurity|dbapp|安恒"):
        vendor = "dbappsecurity"
    elif has(r"hillstone|stoneos|山石"):
        vendor = "hillstone"
    elif has(r"topsec|天融信"):
        vendor = "topsec"
    elif has(r"venustech|启明星辰|启明"):
        vendor = "venustech"
    elif has(r"dptech|dptechnology|迪普"):
        vendor = "dptech"
    elif has(r"h3c|华三|comware|hp_comware"):
        vendor = "h3c_comware"
    elif has(r"cisco|思科"):
        vendor = "cisco_ios"
    elif has(r"ruijie|锐捷|rgos"):
        vendor = "ruijie_os"
    elif has(r"huawei|华为"):
        vendor = "huawei_vrp"
    if vendor is None:
        if has(r"usg\d|\bs5\d{3}\b|\bs6\d{3}\b|\bs7\d{3}\b|\bar\d{3}\b"):
            vendor = "huawei_vrp"
        elif has(r"\bc9300\b|\bc2960\b|\bc3750\b|\bnexus\b"):
            vendor = "cisco_ios"
        elif has(r"\brg-s\d|\brg-\d"):
            vendor = "ruijie_os"
        elif has(r"\bs5130\b|\bs5500\b|\bs6800\b"):
            vendor = "h3c_comware"
        elif has(r"(?:^|[^a-z0-9])af[-_]?\d|\bngaf\b"):
            vendor = "sangfor"
        elif has(r"\bsg-?\d{3,}\b"):
            vendor = "hillstone"
        elif has(r"\bdpx-?\d"):
            vendor = "dptech"

    role: str | None = None
    if has(r"(?:^|[^a-z0-9])(fw|firewall|waf|ips|ids|ngfw|nips)(?:$|[^a-z0-9])|防火墙|入侵防御|usg\d|ngaf|(?:^|[^a-z0-9])af[-_]?\d"):
        role = "firewall"
    elif has(r"(?:^|[^a-z0-9])(sw|switch)(?:$|[^a-z0-9])|交换机|\bs5\d{3}\b|\brg-s\d|\bc9300\b|\bc2960\b"):
        role = "switch"
    elif has(r"(?:^|[^a-z0-9])router(?:$|[^a-z0-9])|路由器|(?:^|[^a-z0-9])ar\d{3}(?:$|[^a-z0-9])"):
        role = "router"
    elif vendor in ("huawei_vrp", "h3c_comware", "cisco_ios", "ruijie_os", "sangfor", "nsfocus",
                    "dbappsecurity", "hillstone", "topsec", "venustech", "dptech"):
        # 明确写了网络厂商但未写角色：深信服/安全厂商多为防火墙，其余按交换机处理
        role = "firewall" if vendor in ("sangfor", "nsfocus", "dbappsecurity", "hillstone",
                                        "topsec", "venustech", "dptech") else "switch"
    if role is None:
        return None, None
    return (vendor or "huawei_vrp"), role


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(text or "").lower()).strip("-")


def _new_device_id(session: dict[str, Any], used_ids: set[str]) -> str:
    prefix = _ID_PREFIX.get(session.get("client", ""), "sess")
    slug = _slug(session.get("name", "")) or _slug(session.get("host", "")) or "session"
    base = f"{prefix}-{slug}"[:48].rstrip("-")
    candidate = base
    n = 2
    while candidate in used_ids:
        candidate = f"{base[:44]}-{n}"
        n += 1
    used_ids.add(candidate)
    return candidate


def _norm_ref(ref: str) -> str:
    text = str(ref or "").strip()
    if "::" in text:
        base, name = text.rsplit("::", 1)
        return f"{os.path.normcase(os.path.normpath(base))}::{name}"
    return os.path.normcase(os.path.normpath(text)) if text else ""


def apply_session_import(
    inventory_path: str | Path,
    sessions: list[dict[str, Any]],
    *,
    region: str = "HQ",
    os_name: str = "linux",
    role: str = "server",
) -> dict[str, Any]:
    """把选中的会话导入/更新到 inventory.local.yaml 覆盖层。

    - 已存在相同 session_file 的资产：更新其会话文件/用户名/端口（不覆盖名称、区域、类型、密码等）。
    - 已有资产 host/port/username 相同且尚未绑定会话文件：为其绑定会话文件（避免重复资产）。
    - 其他会话：按 客户端前缀 + 会话名 生成资产 id 新建资产。
    """
    from .config import load_inventory

    region = str(region or "").strip().upper() or "HQ"
    normalized_os = normalize_os(os_name) or "linux"
    role = str(role or "").strip() or ("server" if normalized_os == "linux" else "switch")
    inv = load_inventory(inventory_path)
    overlay = load_overlay(local_path(inventory_path))
    devices = {d.id: d for d in inv.devices}
    used_ids: set[str] = set(devices)
    for did in overlay.get("deleted_devices") or []:
        used_ids.add(str(did))
    for item in overlay.get("devices") or []:
        if isinstance(item, dict) and item.get("id"):
            used_ids.add(str(item["id"]))

    by_ref: dict[str, Any] = {}
    for d in devices.values():
        ref = d.session_file or d.scrt_session
        if ref:
            by_ref[_norm_ref(ref)] = d

    created = updated = 0
    imported: list[dict[str, Any]] = []
    skipped: list[str] = []
    for s in sessions:
        host = str(s.get("host") or "").strip()
        name = str(s.get("name") or "").strip() or host
        ref = str(s.get("session_file") or "").strip()
        if not host or not ref:
            skipped.append(f"{name}: 会话缺少主机地址或会话文件路径")
            continue
        port = _parse_port(s.get("port"), 22)
        username = str(s.get("username") or "").strip()
        inferred_os, inferred_role = infer_session_kind(s)
        action = ""
        target = by_ref.get(_norm_ref(ref))
        if target is None:
            for d in devices.values():
                if d.host == host and int(d.port) == port and (not username or not d.username or d.username == username) \
                        and not (d.session_file or d.scrt_session):
                    target = d
                    break
        if target is not None:
            raw = dataclasses.asdict(target)
            raw["session_file"] = ref
            raw["scrt_session"] = ""
            if username and not raw.get("username"):
                raw["username"] = username
            raw["port"] = port
            # 修正旧版导入时被统一记为 linux/22 的自动导入资产（保留人工修改过的非 linux 类型）
            tags = set(str(t) for t in (raw.get("tags") or []))
            if "session-import" in tags and inferred_os and raw.get("os") == "linux":
                raw["os"] = inferred_os
                raw["vendor"] = default_vendor(inferred_os)
                raw["role"] = inferred_role or raw.get("role") or "switch"
            action = "updated"
        else:
            chosen_os = inferred_os or normalized_os
            chosen_role = inferred_role or role
            raw = {
                "id": _new_device_id(s, used_ids),
                "name": name,
                "region": region,
                "os": chosen_os,
                "role": chosen_role,
                "vendor": default_vendor(chosen_os),
                "host": host,
                "port": port,
                "username": username,
                "session_file": ref,
                "enabled": True,
                "tags": [CLIENT_TAGS.get(s.get("client", ""), "session"), "session-import"],
            }
            action = "created"
        dev = normalize_device(raw)
        errs = validate_device(dev)
        if errs:
            skipped.append(f"{name} ({host}): {'；'.join(errs)}")
            continue
        upsert_device(overlay, dev)
        if action == "created":
            created += 1
        else:
            updated += 1
        imported.append({"action": action, "device": dev, "session": s})
        # 同一批次后续会话可复用刚导入的资产
        from .config import Device

        loaded = Device.from_dict(dev, 0)
        devices[loaded.id] = loaded
        by_ref[_norm_ref(ref)] = loaded
    if imported:
        save_overlay(local_path(inventory_path), overlay)
    return {"created": created, "updated": updated, "skipped": skipped, "imported": imported,
            "region": region, "os": normalized_os, "role": role}


def session_display_line(session: dict[str, Any]) -> str:
    pw = "已保存密码" if session.get("has_password") else "未保存密码"
    return (f"[{session.get('client_label')}] {session.get('name')}  "
            f"{session.get('username') or '-'}@{session.get('host')}:{session.get('port')}  {pw}")


__all__ = [
    "CLIENTS", "CLIENT_LABELS", "scan_sessions", "apply_session_import", "session_display_line",
    "infer_session_kind", "SUPPORTED_OS",
]
