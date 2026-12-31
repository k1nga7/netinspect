"""配置加载：.env、inventory.yaml、thresholds.yaml。"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .overlay import load_overlay, local_path, merge_devices, merge_regions, merge_suppressions
from .vendors import SUPPORTED_OS, default_vendor, normalize_os


class ConfigError(Exception):
    """配置错误（缺少字段、格式错误等）。"""


_NETWORK_THRESHOLDS: dict[str, Any] = {
    "cpu_warning": 80, "cpu_critical": 90,
    "memory_warning": 80, "memory_critical": 90,
    "reboot_recent_minutes": 10,
}

DEFAULT_THRESHOLDS: dict[str, Any] = {
    "linux": {
        "cpu_warning": 80, "cpu_critical": 90,
        "load_per_core_warning": 1.5, "load_per_core_critical": 3.0,
        "memory_warning": 80, "memory_critical": 90,
        "swap_warning": 50, "swap_critical": 80,
        "disk_warning": 80, "disk_critical": 90,
        "inode_warning": 80, "inode_critical": 90,
        "failed_ssh_logins_warning": 20, "failed_ssh_logins_critical": 100,
        "cert_warning_days": 30, "cert_critical_days": 7,
    },
    "huawei": dict(_NETWORK_THRESHOLDS),
    "h3c": dict(_NETWORK_THRESHOLDS),
    "cisco": dict(_NETWORK_THRESHOLDS),
    "ruijie": dict(_NETWORK_THRESHOLDS),
    "sangfor": dict(_NETWORK_THRESHOLDS),
    "nsfocus": dict(_NETWORK_THRESHOLDS),
    "dbappsecurity": dict(_NETWORK_THRESHOLDS),
    "hillstone": dict(_NETWORK_THRESHOLDS),
    "topsec": dict(_NETWORK_THRESHOLDS),
    "venustech": dict(_NETWORK_THRESHOLDS),
    "dptech": dict(_NETWORK_THRESHOLDS),
}


def load_dotenv(paths: list[Path]) -> None:
    """把 .env 里的键值加载到 os.environ（不覆盖已存在的环境变量）。"""
    for path in paths:
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8-sig")
        except OSError:
            continue
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            if key and key not in os.environ:
                os.environ[key] = val


@dataclass
class Device:
    id: str
    name: str
    region: str
    os: str  # linux | huawei_vrp | h3c_comware | cisco_ios | ruijie_os | sangfor | nsfocus | dbappsecurity | hillstone | topsec | venustech | dptech
    role: str = "server"
    vendor: str = ""
    model: str = ""
    host: str = ""
    port: int = 22
    username: str = ""
    password_env: str = ""
    scrt_session: str = ""  # 兼容旧字段，等同于 session_file
    password_enc: str = ""  # 本地加密存储的登录密码密文（credstore.encrypt_secret）
    session_file: str = ""  # 会话文件（Xshell（7 及以上版本）.xsh/.xts、MobaXterm.ini 或 SecureCRT .ini）
    enabled: bool = True
    tags: list[str] = field(default_factory=list)
    zabbix_host: str = ""
    monitored_interfaces: list[str] = field(default_factory=list)
    watch_services: list[str] = field(default_factory=list)
    check_docker: bool = False
    cert_endpoints: list[str] = field(default_factory=list)
    # 资产档案 / 硬件信息（手工补录字段；自动采集值在巡检报告的 hardware.asset 中）
    asset_tag: str = ""
    serial: str = ""  # 手工序列号（可空；填写后覆盖自动采集值）
    oob_address: str = ""  # 带外地址 BMC/iDRAC/iLO/IPMI（可空；填写后覆盖自动采集值）
    collect_hardware: bool = True  # 是否采集资产档案/硬件清单（只读）

    @classmethod
    def from_dict(cls, raw: dict[str, Any], idx: int) -> "Device":
        if not isinstance(raw, dict):
            raise ConfigError(f"devices[{idx}] 必须是对象")
        missing = [k for k in ("id", "name", "region", "os", "host") if not raw.get(k)]
        if missing:
            raise ConfigError(f"devices[{idx}] 缺少字段: {', '.join(missing)}")
        os_name = normalize_os(raw["os"])
        if os_name not in SUPPORTED_OS:
            raise ConfigError(
                f"设备 {raw['id']}: os 仅支持 {' / '.join(SUPPORTED_OS)}（兼容别名 h3c / cisco / ruijie / hp_comware 等），"
                f"当前为 {raw['os']}"
            )
        device_id = str(raw["id"]).strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", device_id):
            raise ConfigError(f"设备 id 不合法（只能小写字母/数字/-/_）: {device_id}")
        default_env = "NETINSPECT_" + re.sub(r"[^A-Za-z0-9]+", "_", device_id).upper() + "_PASSWORD"
        raw_collect_hw = raw.get("collect_hardware", True)
        if isinstance(raw_collect_hw, str):
            collect_hardware = raw_collect_hw.strip().lower() not in ("0", "false", "no", "off", "否")
        else:
            collect_hardware = bool(raw_collect_hw)
        return cls(
            id=device_id,
            name=str(raw["name"]),
            region=str(raw["region"]).upper(),
            os=os_name,
            role=str(raw.get("role", "server")),
            vendor=str(raw.get("vendor") or default_vendor(os_name)),
            model=str(raw.get("model", "")),
            host=str(raw["host"]),
            port=int(raw.get("port", 22)),
            username=str(raw.get("username", "")),
            password_env=str(raw.get("password_env") or default_env),
            scrt_session=str(raw.get("scrt_session", "") or ""),
            password_enc=str(raw.get("password_enc", "") or ""),
            session_file=str(raw.get("session_file", "") or "") or str(raw.get("scrt_session", "") or ""),
            enabled=bool(raw.get("enabled", True)),
            tags=[str(x) for x in raw.get("tags", []) or []],
            zabbix_host=str(raw.get("zabbix_host", "") or ""),
            monitored_interfaces=[str(x) for x in raw.get("monitored_interfaces", []) or []],
            watch_services=[str(x) for x in raw.get("watch_services", []) or []],
            check_docker=bool(raw.get("check_docker", False)),
            cert_endpoints=[str(x) for x in raw.get("cert_endpoints", []) or []],
            asset_tag=str(raw.get("asset_tag", "") or ""),
            serial=str(raw.get("serial", "") or ""),
            oob_address=str(raw.get("oob_address", "") or ""),
            collect_hardware=collect_hardware,
        )


@dataclass
class Inventory:
    path: Path
    base_dir: Path
    devices: list[Device]
    settings: dict[str, Any]
    zabbix: dict[str, Any]
    suppressions: list[dict[str, Any]] = field(default_factory=list)
    regions: list[str] = field(default_factory=list)
    monitoring: dict[str, Any] = field(default_factory=dict)

    def report_dir(self) -> Path:
        return _resolve(self.base_dir, self.settings.get("report_dir", "../reports"))

    def data_dir(self) -> Path:
        return _resolve(self.base_dir, self.settings.get("data_dir", "../data"))


def _resolve(base: Path, value: str) -> Path:
    p = Path(value).expanduser()
    return p if p.is_absolute() else (base / p).resolve()


def resolve_zabbix_token(zcfg: dict[str, Any] | None) -> str:
    """解析 Zabbix API Token：环境变量/.env 优先，其次本地加密存储（token_enc）。"""
    zcfg = zcfg or {}
    token_env = str(zcfg.get("token_env") or "ZABBIX_TOKEN").strip() or "ZABBIX_TOKEN"
    token = os.environ.get(token_env, "").strip()
    if token:
        return token
    enc = str(zcfg.get("token_enc") or "").strip()
    if enc:
        try:
            from .credstore import decrypt_secret

            return str(decrypt_secret(enc) or "").strip()
        except Exception:  # noqa: BLE001
            return ""
    return ""


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_inventory(path: str | Path) -> Inventory:
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = (Path.cwd() / p).resolve()
    if not p.is_file():
        raise ConfigError(f"找不到资产清单文件: {p}")
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8-sig")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"资产清单 YAML 解析失败: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("资产清单根节点必须是映射")

    devices_raw = raw.get("devices") or []
    if not isinstance(devices_raw, list) or not devices_raw:
        raise ConfigError("资产清单 devices 不能为空")
    # 图形界面的新增/修改/删除写在 inventory.local.yaml，加载时叠加到基础清单
    overlay = load_overlay(local_path(p))
    devices_raw = merge_devices(devices_raw, overlay)
    devices = [Device.from_dict(d, i) for i, d in enumerate(devices_raw)]
    ids = [d.id for d in devices]
    dup = {x for x in ids if ids.count(x) > 1}
    if dup:
        raise ConfigError(f"设备 id 重复: {', '.join(sorted(dup))}")
    # 禁止把 IDC 生产设备写进清单，避免误操作
    for d in devices:
        blob = f"{d.id} {d.name} {' '.join(d.tags)}".upper()
        if "IDC" in blob:
            raise ConfigError(f"设备 {d.id} 看起来属于 IDC 生产设备，按约定禁止纳入巡检: {d.name}")

    settings = raw.get("settings") or {}
    base_zabbix = raw.get("zabbix") or {}
    if not isinstance(base_zabbix, dict):
        base_zabbix = {}
    local_zabbix = overlay.get("zabbix") if isinstance(overlay.get("zabbix"), dict) else {}
    zabbix = _deep_merge(base_zabbix, local_zabbix)
    base_monitoring = raw.get("monitoring") or {}
    if not isinstance(base_monitoring, dict):
        base_monitoring = {}
    local_monitoring = overlay.get("monitoring") if isinstance(overlay.get("monitoring"), dict) else {}
    monitoring = _deep_merge(base_monitoring, local_monitoring)
    base_suppressions: list[dict[str, Any]] = []
    for i, s in enumerate(raw.get("suppressions") or []):
        if not isinstance(s, dict):
            raise ConfigError(f"suppressions[{i}] 必须是对象")
        if not s.get("rule_id"):
            raise ConfigError(f"suppressions[{i}] 缺少 rule_id")
        base_suppressions.append({
            "target_id": str(s.get("target_id", "*") or "*"),
            "rule_id": str(s.get("rule_id", "*") or "*"),
            "match": str(s.get("match", "") or ""),
            "reason": str(s.get("reason", "") or ""),
        })
    suppressions = merge_suppressions(base_suppressions, overlay)
    declared_regions = [str(x).strip() for x in (raw.get("regions") or []) if str(x).strip()]
    regions = merge_regions(declared_regions, devices, overlay)
    return Inventory(path=p, base_dir=p.parent, devices=devices, settings=settings, zabbix=zabbix,
                     suppressions=suppressions, regions=regions, monitoring=monitoring)


def load_thresholds(path: str | Path | None) -> dict[str, Any]:
    if path is None:
        return DEFAULT_THRESHOLDS
    p = Path(path)
    if not p.is_absolute():
        p = Path.cwd() / p
    if not p.is_file():
        return DEFAULT_THRESHOLDS
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8-sig")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"阈值文件 YAML 解析失败: {exc}") from exc
    return _deep_merge(DEFAULT_THRESHOLDS, raw if isinstance(raw, dict) else {})
