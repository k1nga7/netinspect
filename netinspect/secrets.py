"""凭据解析：环境变量 / .env / 本地加密存储 / 会话文件（Xshell（7 及以上版本）、MobaXterm、SecureCRT）/ 交互输入。"""
from __future__ import annotations

import getpass
import os
import sys
from typing import Any


class SecretError(Exception):
    """缺少凭据且无法交互输入。"""


def session_ref_of(device: Any) -> str:
    """设备的会话文件引用（session_file 优先，兼容旧的 scrt_session 字段）。"""
    return str(getattr(device, "session_file", "") or getattr(device, "scrt_session", "") or "").strip()


def describe_credentials(device: Any) -> str:
    """返回凭据来源描述（环境变量 / 本地加密存储 / 会话文件 / 缺失原因），不返回密码本身。"""
    env_name = str(getattr(device, "password_env", "") or "")
    if env_name and os.environ.get(env_name):
        return "环境变量/.env"
    enc = str(getattr(device, "password_enc", "") or "")
    if enc:
        try:
            from .credstore import decrypt_secret

            if decrypt_secret(enc):
                return "本地加密存储"
        except Exception as exc:  # noqa: BLE001
            return f"缺失(本地加密密码解密失败：{exc})"
    ref = session_ref_of(device)
    if ref:
        try:
            from .sessions import read_session_password

            info = read_session_password(ref, host=str(getattr(device, "host", "") or ""),
                                         username=str(getattr(device, "username", "") or ""))
            kind = info.get("kind") or "会话文件"
            return f"会话文件({kind}):{info.get('name') or ref}"
        except Exception as exc:  # noqa: BLE001
            return f"缺失(会话文件读取失败：{exc})"
    return f"缺失({env_name or '未配置密码或会话文件'})"


# 兼容旧命名
check_device_credentials = describe_credentials


class SecretResolver:
    """按优先级解析登录密码：环境变量 > 本地加密存储 > 会话文件 > 交互输入（不回显、不落盘）。"""

    def __init__(self, allow_prompt: bool = True, use_scrt: bool = True) -> None:
        self.allow_prompt = allow_prompt
        self.use_scrt = use_scrt  # 保留参数名兼容旧调用；控制是否读取会话文件
        self._cache: dict[str, str] = {}

    def get(self, env_name: str, prompt_label: str = "", scrt_session: str = "", *,
            password_enc: str = "", session_file: str = "", host: str = "", username: str = "") -> str:
        env_name = str(env_name or "").strip()
        session_ref = str(session_file or scrt_session or "").strip()
        cache_key = env_name or (f"enc:{password_enc[:24]}:{len(password_enc)}" if password_enc else "") or (f"ses:{session_ref}:{host}:{username}" if session_ref else "")
        if cache_key and cache_key in self._cache:
            return self._cache[cache_key]

        if env_name:
            value = os.environ.get(env_name, "")
            if value:
                self._cache[cache_key] = value
                return value

        errors: list[str] = []
        if password_enc:
            try:
                from .credstore import decrypt_secret

                value = decrypt_secret(password_enc)
                if value:
                    self._cache[cache_key] = value
                    return value
            except Exception as exc:  # noqa: BLE001
                errors.append(f"本地加密密码解密失败：{exc}")

        if self.use_scrt and session_ref:
            try:
                from .sessions import get_session_password

                value = get_session_password(session_ref, host=host, username=username)
                if value:
                    self._cache[cache_key] = value
                    return value
            except Exception as exc:  # noqa: BLE001
                errors.append(f"会话文件读取失败：{exc}")

        detail = ("（" + "；".join(errors) + "）") if errors else ""
        if not self.allow_prompt or not sys.stdin or not sys.stdin.isatty():
            hint = f"环境变量 {env_name}、" if env_name else ""
            raise SecretError(
                f"缺少凭据{detail}。请在资产中填写密码或会话文件，或在 .env 中填写{(' ' + env_name) if env_name else ''}。"
                + (f" 可尝试：{hint}本地加密存储/会话文件。" if env_name else "")
            )
        env_hint = f"{env_name}，" if env_name else ""
        label = prompt_label or env_name or "目标设备"
        suffix = f"；{'；'.join(errors)}" if errors else ""
        value = getpass.getpass(f"请输入 {label} 的密码（{env_hint}{suffix}输入不回显）: ")
        if not value:
            raise SecretError(f"{env_name or label} 未输入密码")
        if cache_key:
            self._cache[cache_key] = value
        return value

    def has(self, env_name: str) -> bool:
        return bool(os.environ.get(env_name, "")) or env_name in self._cache
