"""本地加密凭据存储。

Windows 默认使用 DPAPI（CryptProtectData / CryptUnprotectData，绑定当前用户），
其他平台回退到 Fernet（密钥文件仅当前用户可读）。
密文形如 ``dpapi:v1:<base64>`` 或 ``fernet:v1:<token>``；仅密文会写入 inventory.local.yaml，
明文密码只在巡检/编辑期间于内存中使用。
"""
from __future__ import annotations

import base64
import ctypes
import os
from pathlib import Path

_DPAPI_PREFIX = "dpapi:v1:"
_FERNET_PREFIX = "fernet:v1:"
_DPAPI_UI_FORBIDDEN = 0x01


class SecretStoreError(Exception):
    """凭据加密/解密失败。"""


def is_encrypted(token: str) -> bool:
    token = str(token or "")
    return token.startswith(_DPAPI_PREFIX) or token.startswith(_FERNET_PREFIX)


def _dpapi(data: bytes, protect: bool) -> bytes:
    if os.name != "nt":
        raise SecretStoreError("当前系统不支持 DPAPI")
    from ctypes import wintypes

    class _DataBlob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    protect_fn = crypt32.CryptProtectData
    protect_fn.argtypes = [
        ctypes.POINTER(_DataBlob), wintypes.LPCWSTR, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DataBlob),
    ]
    protect_fn.restype = wintypes.BOOL
    unprotect_fn = crypt32.CryptUnprotectData
    unprotect_fn.argtypes = [
        ctypes.POINTER(_DataBlob), ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DataBlob),
    ]
    unprotect_fn.restype = wintypes.BOOL
    free_fn = kernel32.LocalFree
    free_fn.argtypes = [ctypes.c_void_p]
    free_fn.restype = ctypes.c_void_p

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    blob_out = _DataBlob()
    if protect:
        ok = protect_fn(ctypes.byref(blob_in), "netinspect", None, None, None,
                        _DPAPI_UI_FORBIDDEN, ctypes.byref(blob_out))
    else:
        ok = unprotect_fn(ctypes.byref(blob_in), None, None, None, None,
                          _DPAPI_UI_FORBIDDEN, ctypes.byref(blob_out))
    if not ok:
        err = ctypes.get_last_error()
        if protect:
            raise SecretStoreError(f"Windows 凭据加密失败（错误码 {err}）")
        raise SecretStoreError(f"Windows 凭据解密失败（错误码 {err}，可能不是同一 Windows 用户保存）")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        if blob_out.pbData:
            free_fn(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def _fernet_key_path() -> Path:
    override = os.environ.get("NETINSPECT_KEY_FILE", "").strip()
    if override:
        return Path(override).expanduser()
    base = os.environ.get("LOCALAPPDATA")
    root = Path(base) if base else Path.home() / ".local" / "share"
    return root / "netinspect" / "secret.key"


def _fernet():
    try:
        from cryptography.fernet import Fernet
    except Exception as exc:  # noqa: BLE001
        raise SecretStoreError("缺少 cryptography 组件，无法使用本地回退加密") from exc
    key_path = _fernet_key_path()
    try:
        if key_path.is_file():
            key = key_path.read_bytes().strip()
        else:
            key_path.parent.mkdir(parents=True, exist_ok=True)
            key = Fernet.generate_key()
            key_path.write_bytes(key)
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass
        return Fernet(key)
    except Exception as exc:  # noqa: BLE001
        raise SecretStoreError(f"读取本地加密密钥失败: {exc}") from exc


def encrypt_secret(plaintext: str) -> str:
    """把明文密码加密为可安全写入 YAML 的字符串。"""
    text = str(plaintext)
    if not text:
        return ""
    raw = text.encode("utf-8")
    if os.name == "nt":
        token = base64.b64encode(_dpapi(raw, True)).decode("ascii")
        return _DPAPI_PREFIX + token
    token = _fernet().encrypt(raw).decode("ascii")
    return _FERNET_PREFIX + token


def decrypt_secret(token: str) -> str:
    """解密 encrypt_secret 生成的密文；空字符串返回空字符串。"""
    token = str(token or "").strip()
    if not token:
        return ""
    try:
        if token.startswith(_DPAPI_PREFIX):
            raw = _dpapi(base64.b64decode(token[len(_DPAPI_PREFIX):]), False)
        elif token.startswith(_FERNET_PREFIX):
            raw = _fernet().decrypt(token[len(_FERNET_PREFIX):].encode("ascii"))
        else:
            raise SecretStoreError("凭据密文格式无法识别")
        return raw.decode("utf-8")
    except SecretStoreError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise SecretStoreError(f"凭据解密失败: {exc}") from exc
