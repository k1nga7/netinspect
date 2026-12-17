"""连接器：Linux (Paramiko) 与华为 VRP 设备 (Netmiko)。只执行只读命令。"""
from __future__ import annotations

import socket
from typing import Any

from .config import Device

# 允许的只读命令前缀（防止误发配置类命令）
_ALLOWED_NETWORK_PREFIXES = ("display ", "screen-length ")
_ALLOWED_LINUX_PREFIXES = ("LC_ALL=C", "cat ", "printf ", "echo ", "awk ", "grep ", "head ",
                           "tail ", "ip ", "ss ", "df ", "vmstat ", "nproc", "hostname",
                           "uname", "uptime", "timedatectl", "systemctl", "journalctl",
                           "lastb", "last ", "wc ", "for ", "test ", "stat ", "date",
                           "openssl ", "readlink ", "sleep ", "ps ", "docker ", "getent ",
                           "cut ", "tr ", "sort ", "sed ", "find ", "ls ", "if ", "then ",
                           "fi", "do ", "done", ";", "||", "&&")


class AuthFailed(Exception):
    pass


class ConnectFailed(Exception):
    pass


class CommandFailed(Exception):
    pass


def _check_network_command(command: str) -> None:
    if not command.startswith(_ALLOWED_NETWORK_PREFIXES):
        raise CommandFailed(f"拒绝执行非只读/非 display 命令: {command}")


class LinuxConnection:
    def __init__(self, device: Device, password: str, timeout: int = 15) -> None:
        self.device = device
        self.password = password
        self.timeout = timeout
        self.client: Any = None

    def connect(self) -> None:
        import paramiko

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=self.device.host,
                port=self.device.port,
                username=self.device.username,
                password=self.password,
                timeout=self.timeout,
                banner_timeout=self.timeout,
                auth_timeout=self.timeout,
                look_for_keys=False,
                allow_agent=False,
            )
        except paramiko.AuthenticationException as exc:
            raise AuthFailed("SSH 认证失败（用户名或密码错误）") from exc
        except (socket.timeout, TimeoutError) as exc:
            raise ConnectFailed(f"连接超时（{self.device.host}:{self.device.port}）") from exc
        except Exception as exc:  # noqa: BLE001
            raise ConnectFailed(f"SSH 连接失败: {exc}") from exc
        client.get_transport().set_keepalive(30)
        self.client = client

    def exec(self, command: str, timeout: int | None = None) -> str:
        if self.client is None:
            raise CommandFailed("SSH 未连接")
        try:
            _stdin, stdout, _stderr = self.client.exec_command(command, timeout=timeout or self.timeout)
            out = stdout.read().decode("utf-8", errors="replace")
            return out
        except (socket.timeout, TimeoutError) as exc:
            raise CommandFailed(f"命令执行超时: {command[:60]}") from exc
        except Exception as exc:  # noqa: BLE001
            raise CommandFailed(f"命令执行失败: {exc}") from exc

    def close(self) -> None:
        if self.client is not None:
            try:
                self.client.close()
            except Exception:  # noqa: BLE001
                pass
            self.client = None


class HuaweiConnection:
    def __init__(self, device: Device, password: str, timeout: int = 15) -> None:
        self.device = device
        self.password = password
        self.timeout = timeout
        self.conn: Any = None

    def connect(self) -> None:
        try:
            from netmiko import ConnectHandler, NetmikoAuthenticationException, NetmikoTimeoutException
        except Exception as exc:  # noqa: BLE001
            raise ConnectFailed(f"netmiko 未安装: {exc}") from exc
        params = dict(
            device_type="huawei",
            host=self.device.host,
            port=self.device.port,
            username=self.device.username,
            password=self.password,
            timeout=self.timeout,
            conn_timeout=self.timeout,
            auth_timeout=self.timeout,
            banner_timeout=self.timeout,
            session_timeout=self.timeout * 6,
            fast_cli=False,
        )
        try:
            self.conn = ConnectHandler(**params)
        except NetmikoAuthenticationException as exc:
            raise AuthFailed("SSH 认证失败（用户名或密码错误）") from exc
        except NetmikoTimeoutException as exc:
            raise ConnectFailed(f"连接超时或不可达（{self.device.host}:{self.device.port}）") from exc
        except Exception as exc:  # noqa: BLE001
            msg = str(exc)
            if "authentication" in msg.lower() or "auth" in msg.lower():
                raise AuthFailed(f"SSH 认证失败: {msg}") from exc
            raise ConnectFailed(f"SSH 连接失败: {msg}") from exc
        # 关闭分屏，部分版本登录时已自动下发，失败也没关系
        try:
            self.conn.send_command("screen-length 0 temporary", read_timeout=10)
        except Exception:  # noqa: BLE001
            pass
        # 华为设备提示符常见 <sysname> / [sysname]，设置为不依赖固定提示符的宽松模式
        try:
            self.conn.set_base_prompt()
        except Exception:  # noqa: BLE001
            pass

    def send(self, command: str, timeout: int | None = None) -> str:
        if self.conn is None:
            raise CommandFailed("SSH 未连接")
        _check_network_command(command)
        try:
            out = self.conn.send_command(
                command,
                read_timeout=timeout or self.timeout,
                strip_prompt=False,
                strip_command=False,
            )
            return out or ""
        except Exception as exc:  # noqa: BLE001
            raise CommandFailed(f"命令执行失败: {command} -> {exc}") from exc

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.disconnect()
            except Exception:  # noqa: BLE001
                pass
            self.conn = None
