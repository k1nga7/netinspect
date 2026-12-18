"""终端会话凭据读取：SecureCRT / Xshell（支持 7 及以上版本，.xsh/.xts） / MobaXterm (MobaXterm.ini)。

算法来源（MIT）：
- HyperSine/how-does-SecureCRT-encrypt-password（见 scrt.py）
- HyperSine/how-does-Xmanager-encrypt-password（Xshell .xsh）
- HyperSine/how-does-MobaXterm-encrypt-password（MobaXterm.ini / 注册表）

仅在巡检期间于内存中解密，不写入报告、日志或历史库。
"""
from __future__ import annotations

import base64
import codecs
import configparser
import getpass
import hashlib
import os
import re
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any


class SessionError(Exception):
    """会话文件不存在、格式不支持或解密失败。"""


# ---------------------------------------------------------------------------
# 文本读取与通用工具
# ---------------------------------------------------------------------------


def _read_text_any(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith(codecs.BOM_UTF16_LE) or raw.startswith(codecs.BOM_UTF16_BE):
        return raw.decode("utf-16")
    for enc in ("utf-8-sig", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _rc4(key: bytes) -> Any:
    from Crypto.Cipher import ARC4

    return ARC4.new(key)


def _current_username() -> str:
    return os.environ.get("NETINSPECT_XSHELL_USER") or os.environ.get("USERNAME") or os.environ.get("USER") or getpass.getuser()


def _current_sid() -> str:
    override = os.environ.get("NETINSPECT_XSHELL_SID", "").strip()
    if override:
        return override
    if os.name == "nt":
        try:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 0
            out = subprocess.run(
                ["whoami", "/user", "/fo", "csv", "/nh"],
                capture_output=True, text=True, timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                startupinfo=si,
            ).stdout
            m = re.search(r"(S-\d+(?:-\d+)+)", out)
            if m:
                return m.group(1)
        except Exception:  # noqa: BLE001
            pass
    raise SessionError("无法获取当前 Windows 用户 SID，可设置环境变量 NETINSPECT_XSHELL_SID")


# ---------------------------------------------------------------------------
# Xshell（支持 7 及以上版本，.xsh）
# ---------------------------------------------------------------------------


def _xts_decrypt(value: str) -> str:
    """解密 XTS 打包会话 SessionInfo 中的 UN / SI 字段。"""
    key = hashlib.md5(b"!X@s#c$e%l^l&").digest()
    data = base64.b64decode(value.strip())
    if len(data) < 16:
        raise SessionError("XTS 字段长度不足")
    ct, checksum = data[:-16], data[-16:]
    plain = _rc4(key).decrypt(ct)
    if hashlib.md5(plain).digest() != checksum:
        raise SessionError("XTS 字段校验失败")
    return plain.decode("utf-8")


def _maybe_xts(value: str | None) -> str:
    if not value:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        return _xts_decrypt(text)
    except Exception:  # noqa: BLE001
        return text


def _xshell_key(version: float, username: str, sid: str, master_password: str | None) -> tuple[bytes, bool]:
    """返回 (RC4 密钥, 是否带 SHA-256 校验尾)。"""
    if version < 5.1:
        return hashlib.md5(b"!X@s#h$e%l^l&").digest(), False
    if version <= 5.2:
        sid_text = sid or _current_sid()
        return hashlib.sha256(sid_text.encode("utf-8")).digest(), True
    if master_password:
        secret = master_password
    else:
        secret = (username or _current_username()) + (sid or _current_sid())
    return hashlib.sha256(secret.encode("utf-8")).digest(), True


def xshell_decrypt(cipher_b64: str, version: float | str, username: str = "", sid: str = "",
                   master_password: str | None = None) -> str:
    """按公开算法解密 Xshell 会话密码（Base64 密文）。"""
    try:
        ver = float(version)
    except (TypeError, ValueError) as exc:
        raise SessionError(f"Xshell 会话版本号无效: {version}") from exc
    if ver <= 0:
        raise SessionError(f"Xshell 会话版本号无效: {version}")
    try:
        data = base64.b64decode(str(cipher_b64).strip())
    except Exception as exc:  # noqa: BLE001
        raise SessionError("Xshell 会话密码密文不是有效的 Base64") from exc
    key, has_checksum = _xshell_key(ver, username, sid, master_password)
    if has_checksum:
        if len(data) < 32:
            raise SessionError("Xshell 会话密码密文长度不足")
        ct, checksum = data[:-32], data[-32:]
        plain = _rc4(key).decrypt(ct)
        if hashlib.sha256(plain).digest() != checksum:
            raise SessionError("Xshell 会话密码解密校验失败（版本、SID、用户名或主密码不匹配）")
    else:
        plain = _rc4(key).decrypt(data)
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return plain.decode("gb18030")
        except UnicodeDecodeError as exc:
            raise SessionError("Xshell 会话密码解密结果不是有效文本") from exc


def _ci_get(section: Any, *keys: str) -> str:
    """不区分大小写读取 configparser section 的键。"""
    for key in keys:
        try:
            if section is not None and section.get(key) is not None:
                return str(section.get(key)).strip()
        except Exception:  # noqa: BLE001
            continue
    return ""


def _xshell_section(cp: configparser.ConfigParser, wanted: str) -> Any:
    target = wanted.lower()
    for name in cp.sections():
        if name.lower() == target:
            return cp[name]
    return None


def _xshell_session_dirs() -> list[Path]:
    """查找 Xshell 会话目录（支持 7 及以上版本，自动识别 NetSarang Computer/7、8、9... 目录）。"""
    home = Path.home()
    docs = home / "Documents"
    appdata = Path(os.environ.get("APPDATA") or (home / "AppData" / "Roaming"))
    candidates: list[Path] = []
    seen: set[str] = set()

    def add(path: Path) -> None:
        key = str(path).lower()
        if key not in seen:
            seen.add(key)
            candidates.append(path)

    for base in (docs, appdata):
        for root_name in ("NetSarang Computer", "NetSarang"):
            root = base / root_name
            # 部分安装方式不带版本号
            add(root / "Xshell" / "Sessions")
            if not root.is_dir():
                continue
            try:
                children = sorted(root.iterdir(), key=lambda p: int(p.name) if p.name.isdigit() else -1)
            except OSError:
                children = []
            for child in children:
                if child.is_dir() and child.name.isdigit() and int(child.name) >= 7:
                    add(child / "Xshell" / "Sessions")
    return [p for p in candidates if p.is_dir()]


def _require_xshell_path(session_ref: str) -> Path:
    ref = os.path.expandvars(str(session_ref).strip())
    p = Path(ref).expanduser()
    if p.is_file():
        return p
    rel = ref if ref.lower().endswith(".xsh") else ref + ".xsh"
    dirs = _xshell_session_dirs()
    for base in dirs:
        cand = (base / rel).resolve()
        try:
            cand.relative_to(base.resolve())
        except ValueError:
            continue
        if cand.is_file():
            return cand
    if "/" not in rel and "\\" not in rel:
        for base in dirs:
            try:
                matches = sorted(base.rglob(Path(rel).name))
            except OSError:
                matches = []
            if matches:
                return matches[0]
    raise SessionError(f"Xshell 会话文件不存在: {session_ref}")


def read_xshell_session(path: Path) -> dict[str, Any]:
    try:
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        cp.read_string(_read_text_any(path))
    except Exception as exc:  # noqa: BLE001
        raise SessionError(f"Xshell 会话文件解析失败: {exc}") from exc
    info = _xshell_section(cp, "SessionInfo")
    conn = _xshell_section(cp, "CONNECTION")
    auth = _xshell_section(cp, "CONNECTION:AUTHENTICATION")
    if auth is None:
        # Xftp 或部分版本使用 CONNECTION / Connection 段
        auth = conn
    password_b64 = _ci_get(auth, "Password")
    if not password_b64:
        raise SessionError("Xshell 会话未保存密码")
    version = _ci_get(info, "Version") or os.environ.get("NETINSPECT_XSHELL_VERSION", "7.0")
    local_user = os.environ.get("NETINSPECT_XSHELL_USER", "") or _maybe_xts(_ci_get(info, "UN")) or _current_username()
    sid = os.environ.get("NETINSPECT_XSHELL_SID", "") or _maybe_xts(_ci_get(info, "SI"))
    master = (os.environ.get("NETINSPECT_XSHELL_MASTER_PASSWORD")
              or os.environ.get("NETINSPECT_XSHELL_PASSPHRASE") or "").strip() or None
    try:
        ver = float(version)
    except ValueError:
        ver = 7.0
    if ver > 5.2 and not master and not sid:
        sid = _current_sid()
    password = xshell_decrypt(password_b64, version, username=local_user, sid=sid, master_password=master)
    return {
        "password": password,
        "kind": "Xshell",
        "name": path.name,
        "path": str(path),
        "host": _ci_get(conn, "Host"),
        "port": _ci_get(conn, "Port"),
        "username": _ci_get(auth, "UserName", "Username", "User"),
    }


# ---------------------------------------------------------------------------
# MobaXterm (MobaXterm.ini / 注册表)
# ---------------------------------------------------------------------------

_MOBA_BASE_KEY = bytearray(b"0d5e9n1348/U2+67")
_MOBA_ALLOWED = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/"


def _moba_key_from_space(space: bytes) -> bytes:
    s = space
    if not s:
        raise SessionError("MobaXterm 会话密钥为空")
    while len(s) < 20:
        s = s + s
    key = bytearray(_MOBA_BASE_KEY)
    for i in range(len(key)):
        b = s[i]
        if (b not in key) and (b in _MOBA_ALLOWED):
            key[i] = b
    return bytes(key)


def _moba_key_session(sys_host: bytes, sys_user: bytes, conn_host: bytes, conn_user: bytes) -> bytes:
    s1 = sys_user + sys_host
    while len(s1) < 20:
        s1 = s1 + s1
    s2 = conn_user + conn_host
    while len(s2) < 20:
        s2 = s2 + s2
    key = bytearray(_MOBA_BASE_KEY)
    spaces = [s1.upper(), s2.upper(), s1.lower(), s2.lower()]
    for i in range(len(key)):
        b = spaces[(i + 1) % len(spaces)][i]
        if (b not in key) and (b in _MOBA_ALLOWED):
            key[i] = b
    return bytes(key)


def _moba_key_sessionp(sessionp: bytes) -> bytes:
    s = sessionp
    while len(s) < 20:
        s = s + s
    key = bytearray(_MOBA_BASE_KEY)
    spaces = [s.upper(), s.upper(), s.lower(), s.lower()]
    for i in range(len(key)):
        b = spaces[(i + 1) % len(spaces)][i]
        if (b not in key) and (b in _MOBA_ALLOWED):
            key[i] = b
    return bytes(key)


def _moba_decrypt_obfuscated(ciphertext: str, key: bytes) -> bytes:
    ct = bytearray()
    for ch in ciphertext.encode("ascii", errors="ignore"):
        if ch in key:
            ct.append(ch)
    if not ct or len(ct) % 2:
        raise SessionError("MobaXterm 密码密文格式不正确")
    k = key
    pt = bytearray()
    for i in range(0, len(ct), 2):
        low = k.find(ct[i])
        k = k[-1:] + k[:-1]
        high = k.find(ct[i + 1])
        k = k[-1:] + k[:-1]
        if low < 0 or high < 0:
            raise SessionError("MobaXterm 密码密文包含无效字符")
        pt.append(16 * high + low)
    return bytes(pt)


def _moba_decrypt_safe(ciphertext: str, master_password: str) -> bytes:
    from Crypto.Cipher import AES

    try:
        key = hashlib.sha512(master_password.encode("utf-8")).digest()[:32]
        iv = AES.new(key=key, mode=AES.MODE_ECB).encrypt(b"\x00" * 16)
        cipher = AES.new(key=key, iv=iv, mode=AES.MODE_CFB, segment_size=8)
        return cipher.decrypt(base64.b64decode(ciphertext.strip()))
    except Exception as exc:  # noqa: BLE001
        raise SessionError(f"MobaXterm 主密码解密失败: {exc}") from exc


def _printable_password(data: bytes) -> str | None:
    if not data:
        return None
    for enc in ("utf-8", "gb18030", "latin-1"):
        try:
            text = data.decode(enc)
        except UnicodeDecodeError:
            continue
        if text and all(ord(ch) >= 0x20 and ord(ch) != 0x7F for ch in text):
            return text
    return None


def _moba_env_master() -> str:
    return (os.environ.get("NETINSPECT_MOBA_MASTER_PASSWORD")
            or os.environ.get("NETINSPECT_MOBA_PASSPHRASE") or "").strip()


def _moba_sessionp_from_registry() -> str:
    override = os.environ.get("NETINSPECT_MOBA_SESSIONP", "").strip()
    if override:
        return override
    if os.name != "nt":
        return ""
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Mobatek\MobaXterm") as key:
            value, _ = winreg.QueryValueEx(key, "SessionP")
            return str(value or "").strip()
    except OSError:
        return ""


def _moba_sys_names() -> tuple[bytes, bytes]:
    host = (os.environ.get("NETINSPECT_MOBA_SYS_HOST") or socket.gethostname()).encode("utf-8")
    user = (os.environ.get("NETINSPECT_MOBA_SYS_USER") or os.environ.get("USERNAME")
            or getpass.getuser()).encode("utf-8")
    return host, user


def decrypt_moba_password(ciphertext: str, conn_host: str, conn_user: str,
                          sessionp: str = "") -> str:
    """尝试多种 MobaXterm 密钥派生方式解密，返回首个可打印结果。"""
    master = _moba_env_master()
    sys_host, sys_user = _moba_sys_names()
    attempts: list[tuple[str, Any]] = []
    if master:
        attempts.append(("master", lambda: _moba_decrypt_safe(ciphertext, master)))
    sp = sessionp or _moba_sessionp_from_registry()
    if sp:
        try:
            key_sp = _moba_key_sessionp(sp.encode("utf-8"))
            attempts.append(("sessionp", lambda: _moba_decrypt_obfuscated(ciphertext, key_sp)))
        except Exception:  # noqa: BLE001
            pass
    try:
        key_conn = _moba_key_session(
            sys_host, sys_user, conn_host.encode("utf-8"), conn_user.encode("utf-8"))
        attempts.append(("conn", lambda: _moba_decrypt_obfuscated(ciphertext, key_conn)))
    except Exception:  # noqa: BLE001
        pass
    errors: list[str] = []
    for name, fn in attempts:
        try:
            pw = _printable_password(fn())
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{name}:{exc}")
            continue
        if pw:
            return pw
    detail = "；".join(errors)
    raise SessionError("MobaXterm 密码解密失败（可尝试设置 NETINSPECT_MOBA_MASTER_PASSWORD）"
                       + (f"：{detail}" if detail else ""))


def _moba_parse_ini(text: str) -> dict[str, list[tuple[str, str]]]:
    sections: dict[str, list[tuple[str, str]]] = {}
    current: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith((";", "#")):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            sections.setdefault(current, [])
            continue
        if current is None or "=" not in line:
            continue
        key, _, value = line.partition("=")
        sections[current].append((key.strip(), value.strip()))
    return sections


def _moba_ini_path(session_ref: str) -> Path:
    ref = os.path.expandvars(str(session_ref).strip())
    p = Path(ref).expanduser()
    if p.is_file():
        return p
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA") or (home / "AppData" / "Roaming"))
    local = Path(os.environ.get("LOCALAPPDATA") or (home / "AppData" / "Local"))
    lower = p.name.lower()
    candidates: list[Path] = []
    if lower in ("mobaxterm.ini", "mobaxterm", "moba", "moba.ini", ""):
        candidates = [
            home / "Documents" / "MobaXterm" / "MobaXterm.ini",
            appdata / "MobaXterm" / "MobaXterm.ini",
            local / "MobaXterm" / "MobaXterm.ini",
            home / "MobaXterm.ini",
            home / "Documents" / "MobaXterm.ini",
        ]
    else:
        candidates = [Path.cwd() / ref]
    for cand in candidates:
        if cand.is_file():
            return cand
    raise SessionError(f"MobaXterm 配置文件不存在: {session_ref}")


def _moba_bookmarks(sections: dict[str, list[tuple[str, str]]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for sec_name, items in sections.items():
        if not sec_name.lower().startswith("bookmarks"):
            continue
        for key, value in items:
            if key.lower() in ("subrep", "imgnum", "folders", "name"):
                continue
            if "#" not in value or "%" not in value:
                continue
            try:
                body = value.split("#", 2)[2]
                fields = body.split("%")
                proto = fields[0].strip()
                ip = fields[1].strip()
                port = fields[2].strip() if len(fields) > 2 else "22"
                user = fields[3].strip() if len(fields) > 3 else ""
            except Exception:  # noqa: BLE001
                continue
            if proto != "0":
                continue
            out.append({"name": key, "host": ip, "port": port or "22", "username": user})
    return out


def _moba_registry_passwords() -> dict[str, str]:
    """读取 HKCU\\Software\\Mobatek\\MobaXterm\\P 中保存的连接密码密文。"""
    if os.name != "nt":
        return {}
    out: dict[str, str] = {}
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Mobatek\MobaXterm\P") as key:
            i = 0
            while True:
                try:
                    name, value, _typ = winreg.EnumValue(key, i)
                except OSError:
                    break
                i += 1
                if isinstance(value, str) and value:
                    out[str(name).lower()] = value
    except OSError:
        return {}
    return out


def read_mobaxterm_session(path: Path, host: str = "", username: str = "",
                           session_name: str = "") -> dict[str, Any]:
    try:
        sections = _moba_parse_ini(_read_text_any(path))
    except Exception as exc:  # noqa: BLE001
        raise SessionError(f"MobaXterm 配置文件解析失败: {exc}") from exc
    bookmarks = _moba_bookmarks(sections)
    chosen: dict[str, str] | None = None
    if session_name:
        for b in bookmarks:
            if b["name"].lower() == session_name.lower():
                chosen = b
                break
    if chosen is None and host:
        same_host = [b for b in bookmarks if b["host"].lower() == host.lower()]
        if username:
            for b in same_host:
                if b["username"].lower() == username.lower():
                    chosen = b
                    break
        if chosen is None and same_host:
            chosen = same_host[0]
    if chosen is None and not host and not session_name and bookmarks:
        chosen = bookmarks[0]
    if chosen is None:
        raise SessionError(f"MobaXterm 配置中未找到匹配 {host or session_name or '会话'} 的 SSH 书签")

    lookup_user = chosen["username"]
    lookup_host = chosen["host"]
    if "@" in lookup_user:
        lookup_user = lookup_user.rsplit(":", 1)[-1]
    key_candidates = [f"{lookup_user}@{lookup_host}".lower()]
    if lookup_host and lookup_user:
        key_candidates.append(f"{lookup_host}")
    password_cipher: str | None = None
    for sec_name, items in sections.items():
        if sec_name.lower() != "passwords":
            continue
        for k, v in items:
            if k.lower() in key_candidates or k.lower().endswith("@" + lookup_host.lower()):
                if k.lower().split("@")[0].split(":")[-1] == lookup_user.lower() or k.lower() in key_candidates:
                    password_cipher = v
                    break
        if password_cipher:
            break
    if not password_cipher:
        reg = _moba_registry_passwords()
        for k, v in reg.items():
            if k in key_candidates or k == f"{lookup_host.lower()}/{lookup_user.lower()}":
                password_cipher = v
                break
    if not password_cipher:
        raise SessionError(f"MobaXterm 未找到 {lookup_user}@{lookup_host} 的已保存密码")
    password = decrypt_moba_password(password_cipher, lookup_host, lookup_user)
    return {
        "password": password,
        "kind": "MobaXterm",
        "name": chosen["name"],
        "path": str(path),
        "host": chosen["host"],
        "port": chosen["port"],
        "username": chosen["username"],
    }


# ---------------------------------------------------------------------------
# SecureCRT（任意 .ini 文件或会话目录相对路径）
# ---------------------------------------------------------------------------

_SCRT_LINE = re.compile(r'^[SD]:"Password V2"=(.*)$', re.M)


def _read_scrt_password_from_path(path: Path) -> str:
    from .scrt import ScrtError, decrypt_password_v2

    text = _read_text_any(path)
    m = _SCRT_LINE.search(text)
    if not m:
        raise SessionError(f"SecureCRT 会话 {path.name} 未保存 Password V2")
    try:
        return decrypt_password_v2(m.group(1).strip(), os.environ.get("NETINSPECT_SCRT_PASSPHRASE", ""))
    except ScrtError as exc:
        raise SessionError(str(exc)) from exc


# ---------------------------------------------------------------------------
# 统一入口
# ---------------------------------------------------------------------------


def _split_session_ref(session_ref: str) -> tuple[str, str]:
    ref = str(session_ref).strip()
    if "::" in ref:
        base, name = ref.rsplit("::", 1)
        return base.strip(), name.strip()
    return ref, ""


def _classify_file(path: Path) -> str:
    name = path.name.lower()
    if name.endswith(".xsh"):
        return "xshell"
    if name in ("mobaxterm.ini",) or name.endswith(".mxtsessions"):
        return "moba"
    try:
        text = _read_text_any(path)
    except OSError:
        text = ""
    if "[BOOKMARKS" in text.upper() or "[PASSWORDS]" in text.upper():
        return "moba"
    if "[SESSIONINFO]" in text.upper() and "[CONNECTION" in text.upper():
        return "xshell"
    return "scrt"


def read_session_password(session_ref: str, *, host: str = "", username: str = "") -> dict[str, Any]:
    """读取会话文件中的密码，自动识别 SecureCRT / Xshell（7 及以上版本） / MobaXterm。

    session_ref 支持：
    - 绝对/相对文件路径（.xsh / .ini / MobaXterm.ini）
    - SecureCRT 会话相对路径（如 HQ/demo.ini）
    - MobaXterm 会话选择：``路径或 MobaXterm.ini::会话名``
    """
    if not str(session_ref or "").strip():
        raise SessionError("未配置会话文件")
    ref, session_name = _split_session_ref(session_ref)
    ref = os.path.expandvars(ref)
    p = Path(ref).expanduser()
    if p.is_file():
        kind = _classify_file(p)
    elif ref.lower().endswith(".xsh") or (session_name == "" and ref.lower().endswith(".xsh")):
        return read_xshell_session(_require_xshell_path(ref))
    elif Path(ref).name.lower() in ("mobaxterm.ini", "mobaxterm", "moba", "moba.ini") or session_name:
        kind = "moba"
    else:
        # 先尝试 SecureCRT 会话目录中的相对路径
        try:
            from .scrt import ScrtError, get_saved_password, scrt_sessions_dir

            base = scrt_sessions_dir().resolve()
            rel = Path(ref)
            cand = (base / rel).resolve() if not rel.is_absolute() else rel.resolve()
            try:
                cand.relative_to(base)
                inside = True
            except ValueError:
                inside = False
            if inside and cand.is_file():
                try:
                    pw = get_saved_password(ref)
                except ScrtError as exc:
                    raise SessionError(str(exc)) from exc
                return {"password": pw, "kind": "SecureCRT", "name": cand.name,
                        "path": str(cand), "host": host, "port": "", "username": username}
            if not rel.is_absolute() and cand.is_file():
                p = cand
            else:
                raise SessionError(f"会话文件不存在: {session_ref}")
        except SessionError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise SessionError(f"会话文件不存在: {session_ref}") from exc
        kind = _classify_file(p)

    if kind == "xshell":
        return read_xshell_session(p)
    if kind == "moba":
        moba_path = _moba_ini_path(ref)
        return read_mobaxterm_session(moba_path, host=host, username=username, session_name=session_name)
    pw = _read_scrt_password_from_path(p)
    return {"password": pw, "kind": "SecureCRT", "name": p.name,
            "path": str(p), "host": host, "port": "", "username": username}


def get_session_password(session_ref: str, *, host: str = "", username: str = "") -> str:
    return str(read_session_password(session_ref, host=host, username=username)["password"])
