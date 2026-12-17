"""读取本机 SecureCRT 9.x 会话中保存的密码（Password V2）。

算法来源：HyperSine/how-does-SecureCRT-encrypt-password (MIT)。
仅在巡检运行期间于内存中解密使用，不写入报告或日志。
若 SecureCRT 设置了配置口令（Config Passphrase），请通过环境变量
NETINSPECT_SCRT_PASSPHRASE 提供；默认按空口令尝试。
"""
from __future__ import annotations

import os
import re
import struct
from pathlib import Path

from .config import Device


class ScrtError(Exception):
    pass


def scrt_sessions_dir() -> Path:
    appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    return Path(appdata) / "VanDyke" / "Config" / "Sessions"


def _resolve_session_path(session_rel: str) -> Path:
    base = scrt_sessions_dir()
    p = (base / session_rel).resolve()
    try:
        p.relative_to(base.resolve())
    except ValueError as exc:
        raise ScrtError(f"SecureCRT 会话路径越界: {session_rel}") from exc
    return p


def read_session_value(session_rel: str, key: str) -> str | None:
    path = _resolve_session_path(session_rel)
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8", errors="replace")
    m = re.search(r'^[SD]:"' + re.escape(key) + r'"=(.*)$', text, re.M)
    return m.group(1).strip() if m else None


def _bcrypt_hash(password: bytes, salt: bytes) -> bytes:
    from Crypto.Hash import SHA512
    from Crypto.Protocol import KDF

    password = SHA512.new(password).digest()
    salt = SHA512.new(salt).digest()
    digest = KDF._bcrypt_hash(password, 6, salt, b"OxychromaticBlowfishSwatDynamite", False)
    return b"".join(digest[i:i + 4][::-1] for i in range(0, len(digest), 4))


def _bcrypt_pbkdf2(password: bytes, salt: bytes, key_length: int, rounds: int) -> bytes:
    from Crypto.Protocol import KDF

    blocksize = 8 * 4
    out_len = (key_length + blocksize - 1) // blocksize * blocksize
    out = KDF.PBKDF2(password, salt, out_len, rounds, prf=_bcrypt_hash)
    stride_n = (key_length + blocksize - 1) // blocksize
    return bytes(out[sum(a * b for a, b in zip(divmod(i, stride_n), (1, blocksize)))] for i in range(0, key_length))


def decrypt_password_v2(ct_hex: str, passphrase: str = "") -> str:
    from Crypto.Cipher import AES
    from Crypto.Hash import SHA256

    val = ct_hex.strip()
    if val.startswith("03:"):
        val = val[3:]
    try:
        data = bytes.fromhex(val)
    except ValueError as exc:
        raise ScrtError("SecureCRT 密码密文格式不正确") from exc
    if len(data) < 16 + 16 + 4:
        raise ScrtError("SecureCRT 密码密文长度不足")
    salt, data = data[:16], data[16:]
    kdf = _bcrypt_pbkdf2(passphrase.encode("utf-8"), salt, 32 + AES.block_size, 16)
    cipher = AES.new(kdf[:32], AES.MODE_CBC, iv=kdf[32:])
    padded = cipher.decrypt(data)
    plen = struct.unpack("<I", padded[:4])[0]
    if plen > len(padded) - 4 - 32:
        raise ScrtError("SecureCRT 密码解密失败（配置口令可能不匹配）")
    plain = padded[4:4 + plen]
    checksum = padded[4 + plen:4 + plen + 32]
    if SHA256.new(plain).digest() != checksum:
        raise ScrtError("SecureCRT 密码解密校验失败（配置口令可能不匹配）")
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ScrtError("SecureCRT 密码解密结果不是有效文本") from exc


def get_saved_password(session_rel: str) -> str:
    ct = read_session_value(session_rel, "Password V2")
    if not ct:
        raise ScrtError(f"SecureCRT 会话 {session_rel} 未保存 Password V2（可能是旧版 Password 或未保存密码）")
    passphrase = os.environ.get("NETINSPECT_SCRT_PASSPHRASE", "")
    return decrypt_password_v2(ct, passphrase)


def check_device_credentials(device: Device) -> str:
    """返回凭据来源（环境变量 / 本地加密存储 / 会话文件 / 缺失原因）。不返回密码本身。"""
    from .secrets import describe_credentials

    return describe_credentials(device)
