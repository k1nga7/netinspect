"""连接器：Linux (Paramiko) 与多厂商网络设备 (Netmiko)。只执行只读命令。"""
from __future__ import annotations

import socket
from typing import Any

from .config import Device
from .vendors import netmiko_types

# 允许的只读命令前缀（防止误发配置类命令）：
# - 华为 VRP / 华三 Comware：display ...、screen-length ...
# - 思科 IOS / 锐捷 RGOS / 深信服：show ...、terminal length ...
_ALLOWED_NETWORK_PREFIXES = ("display ", "screen-length ", "show ", "terminal length ", "terminal width ")
_ALLOWED_LINUX_PREFIXES = ("LC_ALL=C", "cat ", "printf ", "echo ", "awk ", "grep ", "head ",
                           "tail ", "ip ", "ss ", "df ", "vmstat ", "nproc", "hostname",
                           "uname", "uptime", "timedatectl", "systemctl", "journalctl",
                           "lastb", "last ", "wc ", "for ", "test ", "stat ", "date",
                           "openssl ", "readlink ", "sleep ", "ps ", "docker ", "getent ",
                           "cut ", "tr ", "sort ", "sed ", "find ", "ls ", "if ", "then ",
                           "fi", "do ", "done", ";", "||", "&&",
                           # 资产档案 / 硬件清单只读采集命令
                           "dmidecode ", "lscpu", "lsblk ", "lspci ", "ethtool ", "nvidia-smi",
                           "ipmitool ", "racadm ", "storcli64 ", "storcli ", "perccli64 ", "perccli ",
                           "ssacli ", "hpssacli ", "hpacucli ", "MegaCli64 ", "megacli ",
                           "arcconf ", "mdadm ", "nvme ", "id ", "command -v ")


class AuthFailed(Exception):
    pass


class ConnectFailed(Exception):
    pass


class CommandFailed(Exception):
    pass


def _check_network_command(command: str) -> None:
    if not command.startswith(_ALLOWED_NETWORK_PREFIXES):
        raise CommandFailed(f"拒绝执行非只读/非 show/display 命令: {command}")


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


# 各厂商关闭分屏的只读命令（按顺序尝试，成功一条即停止）
_PAGING_COMMANDS: dict[str, tuple[str, ...]] = {
    "huawei_vrp": ("screen-length 0 temporary",),
    "h3c_comware": ("screen-length disable", "screen-length 0 temporary"),
    "cisco_ios": ("terminal length 0",),
    "ruijie_os": ("terminal length 0",),
    "sangfor": ("terminal length 0", "screen-length disable", "screen-length 0 temporary"),
    "nsfocus": ("terminal length 0", "screen-length disable", "screen-length 0 temporary"),
    "dbappsecurity": ("terminal length 0", "screen-length disable", "screen-length 0 temporary"),
    "hillstone": ("terminal length 0", "screen-length disable", "screen-length 0 temporary"),
    "topsec": ("terminal length 0", "screen-length disable", "screen-length 0 temporary"),
    "venustech": ("terminal length 0", "screen-length disable", "screen-length 0 temporary"),
    "dptech": ("terminal length 0", "screen-length disable", "screen-length 0 temporary"),
}


class NetworkConnection:
    """多厂商网络设备 SSH 连接（Netmiko），按设备类型自动选择驱动并兼容回退。"""

    def __init__(self, device: Device, password: str, timeout: int = 15) -> None:
        self.device = device
        self.password = password
        self.timeout = timeout
        self.conn: Any = None
        self.device_type: str = ""

    def connect(self) -> None:
        try:
            from netmiko import ConnectHandler, NetmikoAuthenticationException, NetmikoTimeoutException
        except Exception as exc:  # noqa: BLE001
            raise ConnectFailed(f"netmiko 未安装: {exc}") from exc
        candidates = netmiko_types(self.device.os) or ("cisco_ios",)
        last_error = ""
        for device_type in candidates:
            params = dict(
                device_type=device_type,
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
                self.device_type = device_type
                break
            except NetmikoAuthenticationException as exc:
                raise AuthFailed("SSH 认证失败（用户名或密码错误）") from exc
            except NetmikoTimeoutException as exc:
                last_error = f"连接超时或不可达（{self.device.host}:{self.device.port}）"
                self.conn = None
            except Exception as exc:  # noqa: BLE001
                msg = str(exc)
                if "authentication" in msg.lower() or "auth" in msg.lower():
                    raise AuthFailed(f"SSH 认证失败: {msg}") from exc
                last_error = f"SSH 连接失败: {msg}"
                self.conn = None
        if self.conn is None:
            raise ConnectFailed(last_error or f"SSH 连接失败（{self.device.host}:{self.device.port}）")
        # 关闭分屏，部分驱动登录时已自动下发；兼容各类厂商命令，失败也不影响后续采集
        for paging_cmd in _PAGING_COMMANDS.get(self.device.os, ("screen-length 0 temporary", "terminal length 0")):
            try:
                self.conn.send_command(paging_cmd, read_timeout=10)
                break
            except Exception:  # noqa: BLE001
                continue
        # 设备提示符各不相同（<sysname>、[sysname]、hostname#、hostname> 等），设置基础提示符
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


# 兼容旧代码/外部引用名称（华为与多厂商共用同一连接器实现）
HuaweiConnection = NetworkConnection
