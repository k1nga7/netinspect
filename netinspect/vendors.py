"""多厂商设备类型定义：OS 归一化、显示名称、Netmiko 驱动与规则前缀。"""
from __future__ import annotations

OS_LINUX = "linux"
OS_HUAWEI = "huawei_vrp"
OS_H3C = "h3c_comware"
OS_CISCO = "cisco_ios"
OS_RUIJIE = "ruijie_os"
OS_SANGFOR = "sangfor"
OS_NSFOCUS = "nsfocus"
OS_DBAPP = "dbappsecurity"
OS_HILLSTONE = "hillstone"
OS_TOPSEC = "topsec"
OS_VENUSTECH = "venustech"
OS_DPTECH = "dptech"

SUPPORTED_OS = (
    OS_LINUX, OS_HUAWEI, OS_H3C, OS_CISCO, OS_RUIJIE, OS_SANGFOR,
    OS_NSFOCUS, OS_DBAPP, OS_HILLSTONE, OS_TOPSEC, OS_VENUSTECH, OS_DPTECH,
)
NETWORK_OS = (
    OS_HUAWEI, OS_H3C, OS_CISCO, OS_RUIJIE, OS_SANGFOR,
    OS_NSFOCUS, OS_DBAPP, OS_HILLSTONE, OS_TOPSEC, OS_VENUSTECH, OS_DPTECH,
)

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
    # 绿盟 NSFOCUS
    "nsfocus": OS_NSFOCUS,
    "nsfocus_os": OS_NSFOCUS,
    "nsfocus_security": OS_NSFOCUS,
    "绿盟": OS_NSFOCUS,
    "绿盟科技": OS_NSFOCUS,
    # 安恒 DBAPPSecurity
    "dbappsecurity": OS_DBAPP,
    "dbappsecurity_os": OS_DBAPP,
    "dbapp": OS_DBAPP,
    "dba": OS_DBAPP,
    "安恒": OS_DBAPP,
    "安恒信息": OS_DBAPP,
    # 山石 Hillstone / StoneOS
    "hillstone": OS_HILLSTONE,
    "hillstone_os": OS_HILLSTONE,
    "stoneos": OS_HILLSTONE,
    "山石": OS_HILLSTONE,
    "山石网科": OS_HILLSTONE,
    # 天融信 Topsec
    "topsec": OS_TOPSEC,
    "topsec_os": OS_TOPSEC,
    "topsec_ngfw": OS_TOPSEC,
    "天融信": OS_TOPSEC,
    # 启明星辰 Venustech
    "venustech": OS_VENUSTECH,
    "venustech_os": OS_VENUSTECH,
    "venus": OS_VENUSTECH,
    "启明星辰": OS_VENUSTECH,
    "启明": OS_VENUSTECH,
    # 迪普 DPtech
    "dptech": OS_DPTECH,
    "dptech_os": OS_DPTECH,
    "dptechnology": OS_DPTECH,
    "迪普": OS_DPTECH,
    "迪普科技": OS_DPTECH,
}

# 绿盟 / 安恒 / 山石 / 天融信 / 启明星辰 / 迪普等以 show 风格为主的国产安全设备：
# 命令按顺序尝试，第一项不支持或输出无法识别时自动回退（全部为只读 show / display 命令）
_COMMON_SHOW_COMMANDS: dict[str, tuple[str, ...]] = {
    "version": ("show version", "display version"),
    "cpu": ("show cpu", "show system resource", "show system cpu", "show resource", "show processor", "display cpu-usage"),
    "memory": ("show memory", "show system resource", "show system memory", "show resource", "display memory-usage"),
    "interfaces": ("show interface brief", "show interface status", "show ip interface brief", "show interface",
                   "display interface brief"),
    "routing": ("show ip route summary", "show route summary", "show ip route", "show route",
                "display ip routing-table statistics"),
    "ntp": ("show ntp status", "show ntp", "show system ntp", "show ntp-service status",
            "display ntp-service status"),
    "config": ("show configuration running", "show running-config", "show configuration", "show config",
               "show current-configuration", "display current-configuration"),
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
    OS_NSFOCUS: {
        "label": "绿盟 NSFOCUS",
        "short": "绿盟",
        "vendor": "nsfocus",
        "rule_prefix": "nsfocus",
        "netmiko": ("cisco_ios", "huawei"),
        "commands": _COMMON_SHOW_COMMANDS,
    },
    OS_DBAPP: {
        "label": "安恒 DBAPPSecurity",
        "short": "安恒",
        "vendor": "dbappsecurity",
        "rule_prefix": "dbappsecurity",
        "netmiko": ("cisco_ios", "huawei"),
        "commands": _COMMON_SHOW_COMMANDS,
    },
    OS_HILLSTONE: {
        "label": "山石 Hillstone",
        "short": "山石",
        "vendor": "hillstone",
        "rule_prefix": "hillstone",
        "netmiko": ("cisco_ios", "huawei"),
        "commands": _COMMON_SHOW_COMMANDS,
    },
    OS_TOPSEC: {
        "label": "天融信 Topsec",
        "short": "天融信",
        "vendor": "topsec",
        "rule_prefix": "topsec",
        "netmiko": ("cisco_ios", "huawei"),
        "commands": _COMMON_SHOW_COMMANDS,
    },
    OS_VENUSTECH: {
        "label": "启明星辰 Venustech",
        "short": "启明星辰",
        "vendor": "venustech",
        "rule_prefix": "venustech",
        "netmiko": ("cisco_ios", "huawei"),
        "commands": _COMMON_SHOW_COMMANDS,
    },
    OS_DPTECH: {
        "label": "迪普 DPtech",
        "short": "迪普",
        "vendor": "dptech",
        "rule_prefix": "dptech",
        "netmiko": ("cisco_ios", "huawei"),
        "commands": _COMMON_SHOW_COMMANDS,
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
