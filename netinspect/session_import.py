"""一键读取本机终端会话文件（Xshell 7 / MobaXterm / SecureCRT），并导入为巡检资产。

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
CLIENT_LABELS = {"xshell": "Xshell 7", "moba": "MobaXterm", "scrt": "SecureCRT"}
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
                errors.append(f"Xshell 7: 无法解析会话文件 {path}")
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
                   else "未检测到 Xshell 7 会话目录（默认在“文档”或 APPDATA 的 NetSarang/7/Xshell/Sessions）",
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
    for m in re.finditer(r'^[SD]:"([^"]+)"=(.*)$', text, re.M):
        vals[m.group(1).strip().lower()] = m.group(2).strip()
    host = vals.get("hostname", "").strip()
    if not host:
        return None
    proto = vals.get("protocol name", vals.get("protocol", "")).strip()
    if proto and "ssh" not in proto.lower():
        return None
    return {
        "name": path.stem,
        "host": host,
        "port": _parse_scrt_port(vals.get("port", "")),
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
            action = "updated"
        else:
            raw = {
                "id": _new_device_id(s, used_ids),
                "name": name,
                "region": region,
                "os": normalized_os,
                "role": role,
                "vendor": default_vendor(normalized_os),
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
    "SUPPORTED_OS",
]
