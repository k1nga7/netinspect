"""多厂商设备类型定义：OS 归一化、显示名称、Netmiko 驱动与规则前缀。"""
from __future__ import annotations

OS_LINUX = "linux"
OS_HUAWEI = "huawei_vrp"
OS_H3C = "h3c_comware"
OS_CISCO = "cisco_ios"
OS_RUIJIE = "ruijie_os"
OS_SANGFOR = "sangfor"

SUPPORTED_OS = (OS_LINUX, OS_HUAWEI, OS_H3C, OS_CISCO, OS_RUIJIE, OS_SANGFOR)
NETWORK_OS = (OS_HUAWEI, OS_H3C, OS_CISCO, OS_RUIJIE, OS_SANGFOR)

# 接受常见别名（大小写不敏感），统一归一化为上述规范值
OS_ALIASES: dict[str, str] = {
    "linux": OS_LINUX,
    "ubuntu": OS_LINUX,
    "linux_server": OS_LINUX,
    "huawei": OS_HUAWEI,
    "huawei_vrp": OS_HUAWEI,
    "vrp": OS_HUAWEI,
    "h3c": OS_H3C,
    "h3c_comware": OS_H3C,
    "hp_comware": OS_H3C,
    "comware": OS_H3C,
    "华三": OS_H3C,
    "cisco": OS_CISCO,
    "cisco_ios": OS_CISCO,
    "cisco_xe": OS_CISCO,
    "cisco_iosxe": OS_CISCO,
    "ios": OS_CISCO,
    "思科": OS_CISCO,
    "ruijie": OS_RUIJIE,
    "ruijie_os": OS_RUIJIE,
    "rgos": OS_RUIJIE,
    "锐捷": OS_RUIJIE,
    "sangfor": OS_SANGFOR,
    "深信服": OS_SANGFOR,
}

VENDOR_META: dict[str, dict[str, object]] = {
    OS_LINUX: {
        "label": "Linux 服务器",
        "short": "Linux",
        "vendor": "",
        "rule_prefix": "linux",
        "netmiko": (),
        "commands": {},
    },
    OS_HUAWEI: {
        "label": "华为 VRP",
        "short": "华为",
        "vendor": "huawei",
        "rule_prefix": "huawei",
        "netmiko": ("huawei",),
        "commands": {
            "version": ("display version",),
            "cpu": ("display cpu-usage",),
            "memory": ("display memory-usage", "display memory"),
            "interfaces": ("display interface brief",),
            "routing": ("display ip routing-table statistics",),
            "ntp": ("display ntp-service status",),
            "config": ("display current-configuration",),
        },
    },
    OS_H3C: {
        "label": "华三 H3C Comware",
        "short": "华三",
        "vendor": "h3c",
        "rule_prefix": "h3c",
        "netmiko": ("hp_comware",),
        "commands": {
            "version": ("display version",),
            "cpu": ("display cpu-usage",),
            "memory": ("display memory", "display memory-usage"),
            "interfaces": ("display interface brief",),
            "routing": ("display ip routing-table statistics",),
            "ntp": ("display ntp-service status",),
            "config": ("display current-configuration",),
        },
    },
    OS_CISCO: {
        "label": "思科 Cisco IOS",
        "short": "思科",
        "vendor": "cisco",
        "rule_prefix": "cisco",
        "netmiko": ("cisco_ios",),
        "commands": {
            "version": ("show version",),
            "cpu": ("show processes cpu", "show cpu"),
            "memory": ("show processes memory", "show memory statistics", "show memory"),
            "interfaces": ("show ip interface brief",),
            "routing": ("show ip route summary",),
            "ntp": ("show ntp status",),
            "config": ("show running-config",),
        },
    },
    OS_RUIJIE: {
        "label": "锐捷 RGOS",
        "short": "锐捷",
        "vendor": "ruijie",
        "rule_prefix": "ruijie",
        "netmiko": ("ruijie_os", "cisco_ios"),
        "commands": {
            "version": ("show version",),
            "cpu": ("show cpu", "show processes cpu"),
            "memory": ("show memory", "show memory statistics"),
            "interfaces": ("show ip interface brief",),
            "routing": ("show ip route summary", "show ip route"),
            "ntp": ("show ntp status",),
            "config": ("show running-config",),
        },
    },
    OS_SANGFOR: {
        "label": "深信服 Sangfor",
        "short": "深信服",
        "vendor": "sangfor",
        "rule_prefix": "sangfor",
        # 深信服各产品线 CLI 差异较大，依次尝试通用驱动与常见 CLI 风格
        "netmiko": ("cisco_ios", "huawei"),
        "commands": {
            "version": ("show version", "display version"),
            "cpu": ("show cpu", "show system resource", "show resource"),
            "memory": ("show memory", "show system resource", "show resource"),
            "interfaces": ("show interface brief", "show ip interface brief", "show interface", "display interface brief"),
            "routing": ("show ip route summary", "show ip route", "display ip routing-table statistics"),
            "ntp": ("show ntp status", "show ntp-service status"),
            "config": ("show running-config", "show configuration", "display current-configuration"),
        },
    },
}


def normalize_os(value: object) -> str | None:
    """把用户填写的 os 归一化为规范值；未知值返回 None。"""
    key = str(value or "").strip().lower()
    return OS_ALIASES.get(key)


def is_network_os(value: object) -> bool:
    return normalize_os(value) in NETWORK_OS


def os_meta(value: object) -> dict[str, object]:
    return dict(VENDOR_META.get(normalize_os(value) or "", {}))


def os_label(value: object) -> str:
    return str(os_meta(value).get("label") or value or "未知类型")


def os_short(value: object) -> str:
    return str(os_meta(value).get("short") or value or "未知")


def default_vendor(value: object) -> str:
    return str(os_meta(value).get("vendor") or "")


def rule_prefix(value: object) -> str:
    return str(os_meta(value).get("rule_prefix") or "network")


def netmiko_types(value: object) -> tuple[str, ...]:
    return tuple(os_meta(value).get("netmiko") or ())


def vendor_commands(value: object) -> dict[str, tuple[str, ...]]:
    return dict(os_meta(value).get("commands") or {})
