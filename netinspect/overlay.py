"""资产与忽略项的本地覆盖层。

基础清单 config/inventory.yaml 保留注释与安全约定，图形界面的新增/修改/删除
写入同目录的 inventory.local.yaml，加载时叠加，避免破坏基础清单。
"""
from __future__ import annotations

import codecs
import csv
import io
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

import yaml

from .credstore import encrypt_secret, is_encrypted
from .vendors import SUPPORTED_OS, normalize_os

LOCAL_FILENAME = "inventory.local.yaml"
DEVICE_KEYS = [
    "id", "name", "region", "os", "role", "vendor", "model", "host", "port", "username",
    "password_env", "scrt_session", "password_enc", "session_file", "enabled", "tags",
    "zabbix_host", "monitored_interfaces", "watch_services", "check_docker", "cert_endpoints",
    "asset_tag", "serial", "oob_address", "collect_hardware",
]
_OS_VALUES = SUPPORTED_OS
_BOOL_TRUE = {"1", "true", "yes", "y", "on", "是"}
_BOOL_FALSE = {"0", "false", "no", "n", "off", "否"}
_REGION_RE = re.compile(r"^[A-Za-z0-9\u4e00-\u9fff][A-Za-z0-9\u4e00-\u9fff_-]{0,15}$")
_CSV_ALIASES = {
    "ID": "id", "编号": "id", "名称": "name", "区域": "region", "类型": "os", "角色": "role",
    "型号": "model", "型号/系统": "model", "地址": "host", "端口": "port", "用户名": "username",
    "密码": "password", "会话文件": "session_file", "标签": "tags", "启用": "enabled",
    "检查Docker": "check_docker", "检查docker": "check_docker", "zabbix主机": "zabbix_host",
    "资产标签": "asset_tag", "资产编号": "asset_tag", "asset_tag": "asset_tag", "asset tag": "asset_tag",
    "序列号": "serial", "SN": "serial", "sn": "serial", "serial": "serial",
    "带外地址": "oob_address", "OOB地址": "oob_address", "oob_address": "oob_address", "oob": "oob_address",
    "采集硬件": "collect_hardware", "collect_hardware": "collect_hardware",
}


def normalize_region(code: str) -> str:
    return str(code or "").strip().upper()


def validate_region(code: str) -> str | None:
    text = str(code or "").strip()
    if not text:
        return "区域代码不能为空"
    if not _REGION_RE.fullmatch(text):
        return "区域代码只能包含字母、数字、汉字、-、_（最长 16 位），且以字母/数字/汉字开头"
    return None


def merge_regions(declared: list[str], devices: list[Any], overlay: dict[str, Any]) -> list[str]:
    """合并巡检区域：基础声明 + 本地自建区域 + 设备所在区域，减去本地移除记录。"""
    removals = {normalize_region(str(x)) for x in (overlay.get("region_removals") or []) if str(x).strip()}
    ordered: list[str] = []

    def _add(code: str, *, force: bool = False) -> None:
        c = normalize_region(code)
        if not c or c in ordered:
            return
        if not force and c in removals:
            return
        ordered.append(c)

    for code in declared:
        _add(code)
    for code in overlay.get("regions") or []:
        _add(code)
    for dev in devices:
        code = dev.get("region", "") if isinstance(dev, dict) else getattr(dev, "region", "")
        _add(code, force=True)  # 有设备的区域必须可选，避免设备失联
    return ordered


def add_region(overlay: dict[str, Any], code: str) -> str:
    err = validate_region(code)
    if err:
        raise ValueError(err)
    clean = normalize_region(code)
    overlay["region_removals"] = [x for x in overlay.get("region_removals", [])
                                  if normalize_region(str(x)) != clean]
    regions = overlay.setdefault("regions", [])
    if clean not in [normalize_region(str(x)) for x in regions]:
        regions.append(clean)
    return clean


def remove_region(overlay: dict[str, Any], code: str) -> None:
    clean = normalize_region(code)
    if not clean:
        return
    overlay["regions"] = [x for x in overlay.get("regions", []) if normalize_region(str(x)) != clean]
    removals = overlay.setdefault("region_removals", [])
    if clean not in [normalize_region(str(x)) for x in removals]:
        removals.append(clean)


def local_path(inventory_path: str | Path) -> Path:
    p = Path(inventory_path)
    return p.parent / LOCAL_FILENAME


def empty_overlay() -> dict[str, Any]:
    return {
        "version": 1,
        "regions": [],
        "region_removals": [],
        "devices": [],
        "deleted_devices": [],
        "suppressions": [],
        "suppression_removals": [],
        "zabbix": {},
        "monitoring": {},
    }


def load_overlay(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    data = empty_overlay()
    if not p.is_file():
        return data
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8-sig")) or {}
    except (OSError, yaml.YAMLError):
        return data
    if not isinstance(raw, dict):
        return data
    for key in ("regions", "region_removals", "devices", "deleted_devices", "suppressions", "suppression_removals"):
        value = raw.get(key)
        if isinstance(value, list):
            data[key] = value
    if isinstance(raw.get("zabbix"), dict):
        data["zabbix"] = raw["zabbix"]
    if isinstance(raw.get("monitoring"), dict):
        data["monitoring"] = raw["monitoring"]
    return data


def _backup(path: Path) -> None:
    if path.is_file():
        try:
            shutil.copyfile(path, path.with_suffix(path.suffix + ".bak"))
        except OSError:
            pass


def save_overlay(path: str | Path, data: dict[str, Any]) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 1,
        "regions": data.get("regions", []),
        "region_removals": sorted({str(x).strip().upper() for x in data.get("region_removals", []) if str(x).strip()}),
        "devices": data.get("devices", []),
        "deleted_devices": sorted({str(x) for x in data.get("deleted_devices", []) if str(x).strip()}),
        "suppressions": data.get("suppressions", []),
        "suppression_removals": data.get("suppression_removals", []),
    }
    if isinstance(data.get("zabbix"), dict) and data.get("zabbix"):
        payload["zabbix"] = data["zabbix"]
    if isinstance(data.get("monitoring"), dict) and data.get("monitoring"):
        payload["monitoring"] = data["monitoring"]
    text = ("# 由 NetInspect 图形界面自动生成，可手工编辑。\n"
            "# regions 为自定义区域；devices 按 id 覆盖基础清单或新增；deleted_devices 为软删除的基础资产。\n"
            "# password_enc 为加密后的登录密码密文，请勿手工改成明文；zabbix / monitoring 中的 token_enc、password_enc 为加密密文。\n"
            + yaml.safe_dump(payload, allow_unicode=True, sort_keys=False))
    _backup(p)
    fd, tmp = tempfile.mkstemp(prefix=".inventory.", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, p)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    return p


def base_device_ids(inventory_path: str | Path) -> set[str]:
    p = Path(inventory_path)
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8-sig")) or {}
    except (OSError, yaml.YAMLError):
        return set()
    return {str(d.get("id")) for d in raw.get("devices") or [] if isinstance(d, dict) and d.get("id")}


def base_suppressions(inventory_path: str | Path) -> list[dict[str, Any]]:
    p = Path(inventory_path)
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8-sig")) or {}
    except (OSError, yaml.YAMLError):
        return []
    out = []
    for s in raw.get("suppressions") or []:
        if isinstance(s, dict) and s.get("rule_id"):
            out.append({
                "target_id": str(s.get("target_id", "*") or "*"),
                "rule_id": str(s.get("rule_id", "*") or "*"),
                "match": str(s.get("match", "") or ""),
                "reason": str(s.get("reason", "") or ""),
            })
    return out


def _norm_supp(s: dict[str, Any]) -> dict[str, str]:
    return {
        "target_id": str(s.get("target_id", "*") or "*"),
        "rule_id": str(s.get("rule_id", "*") or "*"),
        "match": str(s.get("match", "") or ""),
        "reason": str(s.get("reason", "") or ""),
    }


def merge_devices(base: list[dict[str, Any]], overlay: dict[str, Any]) -> list[dict[str, Any]]:
    overrides = [d for d in overlay.get("devices") or [] if isinstance(d, dict) and d.get("id")]
    deleted = {str(x) for x in overlay.get("deleted_devices") or []}
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    by_id = {str(d["id"]): d for d in overrides}
    for raw in base:
        if not isinstance(raw, dict) or not raw.get("id"):
            continue
        did = str(raw["id"])
        merged = dict(raw)
        if did in by_id:
            merged.update({k: v for k, v in by_id[did].items() if k in DEVICE_KEYS})
        if did in deleted:
            continue
        result.append(merged)
        seen.add(did)
    for raw in overrides:
        did = str(raw["id"])
        if did in seen or did in deleted:
            continue
        result.append(dict(raw))
        seen.add(did)
    return result


def merge_suppressions(base: list[dict[str, Any]], overlay: dict[str, Any]) -> list[dict[str, Any]]:
    merged = [_norm_supp(s) for s in base if isinstance(s, dict)]
    merged += [_norm_supp(s) for s in overlay.get("suppressions") or [] if isinstance(s, dict)]
    removals = {(_norm_supp(s)["target_id"], _norm_supp(s)["rule_id"], _norm_supp(s)["match"].lower())
                for s in overlay.get("suppression_removals") or [] if isinstance(s, dict)}
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for s in merged:
        key = (s["target_id"], s["rule_id"], s["match"].lower())
        if key in removals or key in seen:
            continue
        seen.add(key)
        out.append(s)
    return out


def upsert_device(overlay: dict[str, Any], device: dict[str, Any]) -> None:
    clean = {k: v for k, v in device.items() if k in DEVICE_KEYS and v is not None}
    did = str(clean.get("id", "")).strip()
    if not did:
        raise ValueError("设备 id 不能为空")
    for item in overlay.setdefault("devices", []):
        if isinstance(item, dict) and str(item.get("id")) == did:
            item.update(clean)
            break
    else:
        overlay["devices"].append(clean)
    overlay["deleted_devices"] = [x for x in overlay.get("deleted_devices", []) if str(x) != did]


def delete_device(overlay: dict[str, Any], device_id: str, is_base: bool) -> None:
    # 基础设备保留本地覆盖字段，恢复后仍保留启用状态/端口等修改
    if not is_base:
        overlay["devices"] = [d for d in overlay.get("devices", [])
                              if not (isinstance(d, dict) and str(d.get("id")) == device_id)]
    deleted = [str(x) for x in overlay.get("deleted_devices", []) if str(x) != device_id]
    if is_base:
        deleted.append(device_id)
    overlay["deleted_devices"] = deleted


def restore_device(overlay: dict[str, Any], device_id: str) -> None:
    overlay["deleted_devices"] = [x for x in overlay.get("deleted_devices", []) if str(x) != device_id]


def add_suppression(overlay: dict[str, Any], entry: dict[str, Any]) -> None:
    clean = _norm_supp(entry)
    key = (clean["target_id"], clean["rule_id"], clean["match"].lower())
    overlay["suppression_removals"] = [
        s for s in overlay.get("suppression_removals", [])
        if isinstance(s, dict) and
        (_norm_supp(s)["target_id"], _norm_supp(s)["rule_id"], _norm_supp(s)["match"].lower()) != key
    ]
    for item in overlay.setdefault("suppressions", []):
        if isinstance(item, dict) and \
                (_norm_supp(item)["target_id"], _norm_supp(item)["rule_id"], _norm_supp(item)["match"].lower()) == key:
            item.update(clean)
            return
    overlay["suppressions"].append(clean)


def remove_suppression(overlay: dict[str, Any], entry: dict[str, Any]) -> None:
    clean = _norm_supp(entry)
    key = (clean["target_id"], clean["rule_id"], clean["match"].lower())
    overlay["suppressions"] = [
        s for s in overlay.get("suppressions", [])
        if isinstance(s, dict) and
        (_norm_supp(s)["target_id"], _norm_supp(s)["rule_id"], _norm_supp(s)["match"].lower()) != key
    ]
    removals = overlay.setdefault("suppression_removals", [])
    if not any(isinstance(s, dict) and
               (_norm_supp(s)["target_id"], _norm_supp(s)["rule_id"], _norm_supp(s)["match"].lower()) == key
               for s in removals):
        removals.append({k: clean[k] for k in ("target_id", "rule_id", "match")})


def validate_device(raw: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    did = str(raw.get("id", "")).strip()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", did):
        errors.append("id 只能使用小写字母、数字、-、_，且以字母或数字开头")
    for field, label in (("name", "名称"), ("region", "区域"), ("host", "地址")):
        if not str(raw.get(field, "")).strip():
            errors.append(f"缺少{label}")
    os_name = normalize_os(raw.get("os", "")) or str(raw.get("os", "")).strip().lower()
    if os_name not in _OS_VALUES:
        errors.append("os 只能是 " + " / ".join(_OS_VALUES) + "（兼容别名 h3c / cisco / ruijie / hp_comware 等）")
    try:
        port = int(raw.get("port", 22))
        if not 1 <= port <= 65535:
            errors.append("端口必须在 1~65535 之间")
    except (TypeError, ValueError):
        errors.append("端口必须是数字")
    blob = f"{did} {raw.get('name', '')} {' '.join(str(t) for t in raw.get('tags') or [])}".upper()
    if "IDC" in blob:
        errors.append("按安全约定，禁止把 IDC 生产设备纳入巡检")
    return errors


def normalize_device(raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in DEVICE_KEYS:
        if key not in raw:
            continue
        value = raw[key]
        if key == "tags":
            if isinstance(value, str):
                value = [x.strip() for x in re.split(r"[,，;；\s]+", value) if x.strip()]
            elif isinstance(value, list):
                value = [str(x).strip() for x in value if str(x).strip()]
            else:
                value = []
        elif key in ("monitored_interfaces", "watch_services", "cert_endpoints"):
            if isinstance(value, str):
                value = [x.strip() for x in re.split(r"[,，;；\s]+", value) if x.strip()]
            elif isinstance(value, list):
                value = [str(x).strip() for x in value if str(x).strip()]
            else:
                value = []
        elif key in ("enabled", "check_docker", "collect_hardware"):
            if isinstance(value, str):
                value = value.strip().lower() in _BOOL_TRUE
            else:
                value = bool(value)
        elif key == "port":
            try:
                value = int(value)
            except (TypeError, ValueError):
                value = 22
        elif key in ("id", "name", "region", "os", "role", "vendor", "model", "host", "username",
                     "password_env", "scrt_session", "password_enc", "session_file", "zabbix_host",
                     "asset_tag", "serial", "oob_address"):
            value = str(value).strip()
        out[key] = value
    out["region"] = str(out.get("region", "")).upper()
    raw_os = str(out.get("os", "")).strip()
    out["os"] = normalize_os(raw_os) or raw_os.lower()
    return out


def _parse_bool(value: Any, default: bool = True) -> bool:
    if value is None or str(value).strip() == "":
        return default
    return str(value).strip().lower() in _BOOL_TRUE


def _decode_text(raw: bytes) -> str:
    """资产文件解码：优先 UTF-8（含 BOM），其次 GB18030（兼容旧版 Excel 中文 CSV）。"""
    for enc in ("utf-8-sig", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def import_devices(path: str | Path) -> list[dict[str, Any]]:
    p = Path(path)
    suffix = p.suffix.lower()
    raw_items: list[dict[str, Any]] = []
    if suffix in (".yaml", ".yml"):
        raw = yaml.safe_load(_decode_text(p.read_bytes())) or {}
        if isinstance(raw, dict):
            raw = raw.get("devices") or []
        if not isinstance(raw, list):
            raise ValueError("YAML 文件应为设备列表，或包含 devices 列表的映射")
        raw_items = [x for x in raw if isinstance(x, dict)]
    elif suffix == ".csv":
        text = _decode_text(p.read_bytes())
        reader = csv.DictReader(io.StringIO(text, newline=""))
        for row in reader:
            item: dict[str, Any] = {}
            for k, v in row.items():
                if k is None:
                    continue
                key = k.strip().lstrip("\ufeff")
                key = _CSV_ALIASES.get(key, _CSV_ALIASES.get(key.lower(), key))
                if key and v is not None and str(v).strip() != "":
                    item[key] = v
            raw_items.append(item)
    else:
        raise ValueError("仅支持导入 .csv 或 .yaml/.yml 资产文件")
    devices = []
    for item in raw_items:
        raw_pw = str(item.pop("password", "") or "").strip()
        dev = normalize_device(item)
        if not dev.get("session_file") and dev.get("scrt_session"):
            dev["session_file"] = dev["scrt_session"]
        if raw_pw:
            # 导入时直接填写的明文密码立即加密，返回与写盘的都只有密文
            dev["password_enc"] = encrypt_secret(raw_pw)
        devices.append(dev)
    return devices
