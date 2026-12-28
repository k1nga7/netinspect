# -*- coding: utf-8 -*-
"""Linux 服务器资产档案 / 硬件清单采集（全部为只读命令，解析函数便于离线单测）。

采集内容：品牌/型号/SN/UUID/BIOS/主板/机箱、物理机或虚拟机识别、CPU 型号与拓扑、
内存条（DIMM）、块设备/物理盘、RAID 控制器/逻辑盘/物理盘槽位、网卡（PCI/驱动/速率）、
GPU 卡、BMC/带外地址。可选项目不可用（权限不足/无厂商工具/虚拟机）时仅记录说明，不影响巡检。
"""
from __future__ import annotations

import json
import re
from typing import Any

from ..config import Device
from ..connectors import CommandFailed, LinuxConnection

# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------

_PLACEHOLDERS = {
    "", "not specified", "not present", "not installed", "none", "n/a", "na", "unknown",
    "default string", "to be filled by o.e.m.", "to be filled by o.e.m", "to be filled by oem",
    "filled by o.e.m.", "system serial number", "chassis serial number", "base board serial number",
    "serial number", "0123456789", "123456789", "00000000-0000-0000-0000-000000000000",
    "no serial", "not available", "no module installed", "not applicable", "oem", "o.e.m.",
    "invalid", "uninitialized", "not set", "null",
}


def clean(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()


def usable(value: Any) -> str:
    text = clean(value)
    return "" if text.lower() in _PLACEHOLDERS else text


def _to_float(value: Any) -> float | None:
    try:
        return float(str(value).strip().split()[0])
    except (TypeError, ValueError, IndexError):
        return None


def _to_int(value: Any) -> int | None:
    try:
        return int(float(str(value).strip().split()[0]))
    except (TypeError, ValueError, IndexError):
        return None


_UNIT_TO_GB = {"KB": 1 / 1024 / 1024, "MB": 1 / 1024, "GB": 1.0, "TB": 1024.0,
               "KIB": 1 / 1024 / 1024, "MIB": 1 / 1024, "GIB": 1.073741824, "TIB": 1099.511627776}


def size_to_gb(text: Any) -> float | None:
    """把 '16384 MB' / '1.2 TB' / '894.25 GB' 等转换为 GB。"""
    s = clean(text)
    if not s or s.lower() in _PLACEHOLDERS:
        return None
    m = re.search(r"([\d.]+)\s*(KB|MB|GB|TB|KiB|MiB|GiB|TiB)\b", s, re.I)
    if not m:
        return None
    try:
        val = float(m.group(1)) * _UNIT_TO_GB.get(m.group(2).upper(), 1.0)
    except ValueError:
        return None
    return round(val, 2)


def _last_size_gb(text: str) -> tuple[float | None, str]:
    found = list(re.finditer(r"([\d.]+)\s*(KB|MB|GB|TB|KiB|MiB|GiB|TiB)\b", text or "", re.I))
    if not found:
        return None, ""
    m = found[-1]
    val = round(float(m.group(1)) * _UNIT_TO_GB.get(m.group(2).upper(), 1.0), 2)
    return val, f"{m.group(1)} {m.group(2).upper()}"


def _pci_key(addr: str) -> str:
    parts = clean(addr).lower().split(":")
    return ":".join(parts[-2:]) if len(parts) >= 2 else clean(addr).lower()


def _bool_setting(value: Any, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "y", "on", "是")


def hardware_enabled(device: Device, settings: dict[str, Any] | None) -> bool:
    settings = settings or {}
    if not _bool_setting(settings.get("hardware_inventory"), True):
        return False
    return _bool_setting(getattr(device, "collect_hardware", True), True)


def manual_fields(device: Device) -> dict[str, str]:
    return {
        "asset_tag": clean(getattr(device, "asset_tag", "") or ""),
        "serial": clean(getattr(device, "serial", "") or ""),
        "oob_address": clean(getattr(device, "oob_address", "") or ""),
    }


# ---------------------------------------------------------------------------
# DMI / 虚拟化
# ---------------------------------------------------------------------------

def parse_dmi_sysfs(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        if "=" not in line:
            continue
        k, _, v = line.partition("=")
        out[k.strip()] = clean(v)
    return out


def parse_dmidecode(text: str) -> dict[str, Any]:
    """解析 `dmidecode -q` 输出为 system/baseboard/bios/chassis/processors/memory_devices/ipmi。"""
    blocks: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        stripped = line.strip()
        if stripped.startswith("Handle ") or stripped.startswith("# dmidecode"):
            if cur:
                blocks.append(cur)
                cur = None
            continue
        if stripped.startswith(("Getting SMBIOS", "SMBIOS ")):
            continue
        if not line[0].isspace() and ":" not in line:
            if cur:
                blocks.append(cur)
            cur = {"type": stripped, "fields": {}}
            continue
        if cur is None:
            continue
        if line.startswith(("\t", " ")) and not line.startswith(("\t\t", "    ")):
            m = re.match(r"^\s+([^:]+):\s*(.*)$", line)
            if m:
                key = m.group(1).strip()
                val = clean(m.group(2))
                if key not in cur["fields"] or (not cur["fields"][key] and val):
                    cur["fields"][key] = val
    if cur:
        blocks.append(cur)

    result: dict[str, Any] = {
        "system": {}, "baseboard": {}, "bios": {}, "chassis": {}, "ipmi": {},
        "processors": [], "memory_devices": [],
    }

    def pick(fields: dict[str, str], *keys: str) -> str:
        for k in keys:
            if fields.get(k):
                return fields[k]
        return ""

    for b in blocks:
        typ = b["type"]
        f = b["fields"]
        if typ.startswith("System Information"):
            result["system"] = {
                "manufacturer": pick(f, "Manufacturer"), "product": pick(f, "Product Name"),
                "version": pick(f, "Version"), "serial": pick(f, "Serial Number"),
                "uuid": pick(f, "UUID"), "sku": pick(f, "SKU Number"), "family": pick(f, "Family"),
            }
        elif typ.startswith("Base Board Information"):
            result["baseboard"] = {
                "manufacturer": pick(f, "Manufacturer"), "product": pick(f, "Product Name"),
                "version": pick(f, "Version"), "serial": pick(f, "Serial Number"),
                "asset_tag": pick(f, "Asset Tag"),
            }
        elif typ.startswith("BIOS Information"):
            result["bios"] = {
                "vendor": pick(f, "Vendor"), "version": pick(f, "Version"),
                "release_date": pick(f, "Release Date"), "revision": pick(f, "BIOS Revision"),
                "firmware_revision": pick(f, "Firmware Revision"),
            }
        elif typ.startswith("Chassis Information"):
            result["chassis"] = {
                "manufacturer": pick(f, "Manufacturer"), "type": pick(f, "Type"),
                "version": pick(f, "Version"), "serial": pick(f, "Serial Number"),
                "asset_tag": pick(f, "Asset Tag"), "sku": pick(f, "SKU Number"),
            }
        elif typ.startswith("Processor Information"):
            result["processors"].append({
                "socket": pick(f, "Socket Designation"), "manufacturer": pick(f, "Manufacturer"),
                "version": pick(f, "Version"), "max_speed": pick(f, "Max Speed"),
                "current_speed": pick(f, "Current Speed"), "core_count": _to_int(pick(f, "Core Count")),
                "core_enabled": _to_int(pick(f, "Core Enabled")),
                "thread_count": _to_int(pick(f, "Thread Count")),
                "l1_cache": pick(f, "L1 Cache Handle"), "l2_cache": pick(f, "L2 Cache Handle"),
                "l3_cache": pick(f, "L3 Cache Handle"), "serial": usable(pick(f, "Serial Number")),
                "part_number": usable(pick(f, "Part Number")), "status": pick(f, "Status"),
            })
        elif typ.startswith("Memory Device"):
            raw_size = pick(f, "Size")
            size_gb = size_to_gb(raw_size)
            installed = bool(size_gb and size_gb > 0)
            result["memory_devices"].append({
                "locator": pick(f, "Locator") or pick(f, "Socket Designation"),
                "bank_locator": pick(f, "Bank Locator"), "size_text": raw_size,
                "size_gb": size_gb, "installed": installed,
                "form_factor": pick(f, "Form Factor"), "type": pick(f, "Type"),
                "speed": pick(f, "Speed"), "configured_speed": pick(f, "Configured Memory Speed")
                or pick(f, "Configured Clock Speed"),
                "manufacturer": usable(pick(f, "Manufacturer")),
                "serial": usable(pick(f, "Serial Number")),
                "part_number": usable(pick(f, "Part Number")),
                "rank": pick(f, "Rank"), "asset_tag": usable(pick(f, "Asset Tag")),
            })
        elif typ.startswith("IPMI Device Information"):
            result["ipmi"] = {
                "interface_type": pick(f, "Interface Type"),
                "specification_version": pick(f, "IPMI Specification Version"),
                "bmc_firmware_revision": clean(pick(f, "BMC Firmware Revision")),
                "ipmi_version": clean(pick(f, "IPMI Version")),
                "base_address": pick(f, "Base Address"),
            }
    return result


_VIRT_LABELS = {
    "vmware": "VMware", "kvm": "KVM/QEMU", "qemu": "KVM/QEMU", "microsoft": "Hyper-V",
    "hyper-v": "Hyper-V", "xen": "Xen", "xen-dom0": "Xen", "oracle": "Oracle VM",
    "virtualbox": "VirtualBox", "parallels": "Parallels", "amazon": "AWS EC2",
    "google": "Google Cloud", "azure": "Microsoft Azure", "nutanix": "Nutanix AHV",
    "bochs": "Bochs/QEMU", "uml": "User-mode Linux", "zvm": "IBM z/VM",
    "powerkvm": "KVM/QEMU", "bhyve": "bhyve",
}
_CONTAINER_LABELS = {
    "docker": "Docker 容器", "lxc": "LXC 容器", "lxc-libvirt": "LXC 容器", "podman": "Podman 容器",
    "systemd-nspawn": "systemd-nspawn 容器", "rkt": "rkt 容器", "openvz": "OpenVZ 容器",
    "wsl": "WSL 环境",
}


def detect_virtualization(virt_text: str, dmi: dict[str, Any]) -> dict[str, Any]:
    virt = ""
    for line in (virt_text or "").splitlines():
        s = line.strip().lower()
        if s:
            virt = s
            break
    platform = ""
    vtype = "unknown"
    if virt in _CONTAINER_LABELS:
        vtype, platform = "container", _CONTAINER_LABELS[virt]
    elif virt in _VIRT_LABELS:
        vtype, platform = "virtual", _VIRT_LABELS[virt]
    elif virt in ("none", "bare-metal"):
        vtype, platform = "physical", "物理机"
    elif virt and virt not in ("unknown",):
        # systemd-detect-virt 输出了未收录的虚拟化标识，仍按虚拟机处理
        vtype, platform = "virtual", virt

    if vtype == "unknown":
        blob = " ".join([
            str(dmi.get("manufacturer", "")), str(dmi.get("product", "")),
            str(dmi.get("version", "")), str(dmi.get("board_manufacturer", "")),
            str(dmi.get("board_product", "")),
        ]).lower()
        if "microsoft corporation" in blob and any(k in blob for k in ("virtual", "hyper-v")):
            vtype, platform = "virtual", "Hyper-V"
        patterns = [
            ("vmware", "VMware"), ("qemu", "KVM/QEMU"), ("kvm", "KVM/QEMU"), ("bochs", "Bochs/QEMU"),
            ("virtualbox", "VirtualBox"), ("innotek", "VirtualBox"), ("xen", "Xen"),
            ("openstack", "OpenStack"), ("amazon ec2", "AWS EC2"), ("alibaba", "Alibaba Cloud"),
            ("aliyun", "Alibaba Cloud"), ("huawei cloud", "Huawei Cloud"), ("tencent cloud", "Tencent Cloud"),
            ("parallels", "Parallels"), ("nutanix", "Nutanix AHV"), ("hyper-v", "Hyper-V"),
            ("virtual machine", "虚拟化平台（厂商未识别）"), ("virtual platform", "虚拟化平台（厂商未识别）"),
        ]
        if vtype == "unknown":
            for pat, label in patterns:
                if pat in blob:
                    vtype, platform = "virtual", label
                    break
    if vtype == "unknown":
        vtype, platform = "physical", "物理机"
    type_label = {"physical": "物理机", "virtual": "虚拟机", "container": "容器环境"}.get(vtype, vtype)
    return {"type": vtype, "type_label": type_label, "platform": platform,
            "detect_virt": virt, "is_virtual": vtype in ("virtual", "container")}


# ---------------------------------------------------------------------------
# CPU / 内存条
# ---------------------------------------------------------------------------

def _norm_key(key: str) -> str:
    return re.sub(r"_+", "_", re.sub(r"[^a-z0-9]+", "_", key.strip().lower())).strip("_")


def parse_lscpu(text: str) -> dict[str, Any]:
    fields: dict[str, str] = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        fields[_norm_key(k)] = clean(v)
    if not fields.get("model_name") and not fields.get("cpu_s"):
        return {}
    sockets = _to_int(fields.get("socket_s"))
    cps = _to_int(fields.get("core_s_per_socket"))
    tpc = _to_int(fields.get("thread_s_per_core"))
    logical = _to_int(fields.get("cpu_s"))
    max_mhz = _to_float(fields.get("cpu_max_mhz"))
    min_mhz = _to_float(fields.get("cpu_min_mhz"))
    mhz = _to_float(fields.get("cpu_mhz"))
    return {
        "model": fields.get("model_name", ""), "architecture": fields.get("architecture", ""),
        "vendor": usable(fields.get("vendor_id", "")), "sockets": sockets,
        "cores_per_socket": cps, "threads_per_core": tpc,
        "physical_cores": sockets * cps if sockets and cps else None,
        "logical_cpus": logical,
        "mhz": round(mhz, 1) if mhz else None,
        "max_mhz": round(max_mhz, 1) if max_mhz else None,
        "min_mhz": round(min_mhz, 1) if min_mhz else None,
        "family": fields.get("cpu_family", ""), "model_id": fields.get("model", ""),
        "stepping": fields.get("stepping", ""), "virtualization": fields.get("virtualization", ""),
        "hypervisor_vendor": fields.get("hypervisor_vendor", ""),
        "cache_l1d": fields.get("l1d_cache", ""), "cache_l1i": fields.get("l1i_cache", ""),
        "cache_l2": fields.get("l2_cache", ""), "cache_l3": fields.get("l3_cache", ""),
        "numa_nodes": _to_int(fields.get("numa_node_s")),
    }


def parse_cpuinfo(text: str) -> dict[str, Any]:
    blocks: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            if cur:
                blocks.append(cur)
                cur = {}
            continue
        if ":" in line:
            k, _, v = line.partition(":")
            cur[k.strip().lower()] = clean(v)
    if cur:
        blocks.append(cur)
    if not blocks:
        return {}
    first = blocks[0]
    phys_ids = {b.get("physical id", "0") for b in blocks}
    core_pairs = {(b.get("physical id", "0"), b.get("core id", str(i))) for i, b in enumerate(blocks)}
    cores_per_socket = None
    try:
        cores_per_socket = int(first.get("cpu cores", "")) or None
    except ValueError:
        cores_per_socket = None
    mhz = _to_float(first.get("cpu mhz"))
    threads_per_core = None
    siblings = _to_int(first.get("siblings"))
    if siblings and cores_per_socket:
        threads_per_core = max(1, siblings // cores_per_socket)
    sockets = len(phys_ids) or 1
    return {
        "model": first.get("model name", ""), "architecture": first.get("architecture", ""),
        "vendor": usable(first.get("vendor_id", "")), "sockets": sockets,
        "cores_per_socket": cores_per_socket or len(core_pairs),
        "threads_per_core": threads_per_core,
        "physical_cores": len(core_pairs) or None, "logical_cpus": len(blocks),
        "mhz": round(mhz, 1) if mhz else None, "max_mhz": None, "min_mhz": None,
        "family": first.get("cpu family", ""), "model_id": first.get("model", ""),
        "stepping": first.get("stepping", ""), "virtualization": "",
        "hypervisor_vendor": "", "cache_l1d": "", "cache_l1i": "",
        "cache_l2": "", "cache_l3": first.get("cache size", ""), "numa_nodes": None,
    }


def parse_memory_modules(devices: list[dict[str, Any]]) -> dict[str, Any]:
    installed = [d for d in devices if d.get("installed")]
    return {
        "slots_total": len(devices),
        "slots_used": len(installed),
        "modules": [{
            "locator": d.get("locator", ""), "bank_locator": d.get("bank_locator", ""),
            "size_gb": d.get("size_gb"), "type": usable(d.get("type", "")),
            "speed": usable(d.get("speed", "")), "configured_speed": usable(d.get("configured_speed", "")),
            "manufacturer": d.get("manufacturer", ""), "part_number": d.get("part_number", ""),
            "serial": d.get("serial", ""), "rank": usable(d.get("rank", "")),
            "form_factor": usable(d.get("form_factor", "")),
        } for d in installed],
    }


# ---------------------------------------------------------------------------
# PCI / 块设备 / 网卡 / GPU
# ---------------------------------------------------------------------------

def parse_lspci_nnk(text: str) -> list[dict[str, Any]]:
    devices: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        if not line[0].isspace():
            m = re.match(r"^([0-9a-fA-F:.]+)\s+(.+?)\s+\[([0-9a-fA-F]{4})\]:\s*(.*)$", line)
            if not m:
                cur = None
                continue
            pci, class_name, class_id, rest = m.group(1), m.group(2).strip(), m.group(3).lower(), m.group(4).strip()
            vendor_device = ""
            rest = re.sub(r"\s*\(rev [0-9a-fA-F]+\)\s*$", "", rest).strip()
            vm = re.search(r"\s*\[([0-9a-fA-F]{4}:[0-9a-fA-F]{4})\]\s*$", rest)
            if vm:
                vendor_device = vm.group(1).lower()
                rest = rest[:vm.start()].strip()
            cur = {"pci": pci, "pci_key": _pci_key(pci), "class_name": class_name, "class_id": class_id,
                   "description": rest, "vendor_device": vendor_device, "subsystem": "",
                   "driver": "", "modules": ""}
            devices.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"^\s+([^:]+):\s*(.*)$", line)
        if not m:
            continue
        k, v = m.group(1).strip(), clean(m.group(2))
        if k == "Subsystem":
            cur["subsystem"] = v
        elif k == "Kernel driver in use":
            cur["driver"] = v
        elif k == "Kernel modules":
            cur["modules"] = v
    return devices


def _disk_media(rota: Any, tran: str, model: str) -> str:
    low = f"{model} {tran}".lower()
    if any(k in low for k in ("virtual disk", "vmware", "vbox", "qemu", "msft virtual", "virtual hd", "virtual block")):
        return "虚拟磁盘"
    if rota in (True, 1, "1", "true"):
        return "HDD"
    if tran.lower() == "nvme" or "nvme" in low:
        return "NVMe SSD"
    return "SSD/闪存"


def _disk_from_lsblk(node: dict[str, Any]) -> dict[str, Any]:
    name = clean(node.get("name") or node.get("kname") or "")
    kname = clean(node.get("kname") or name)
    path = clean(node.get("path") or (f"/dev/{kname}" if kname else ""))
    size_b = node.get("size")
    try:
        size_bytes = int(size_b)
    except (TypeError, ValueError):
        size_bytes = 0
    model = clean(node.get("model") or node.get("vendor") or "")
    serial = usable(node.get("serial") or "")
    vendor = clean(node.get("vendor") or "")
    if vendor.upper() in ("ATA", "SCSI", "SATA", "SAS", "NVME", "USB") or (vendor and model.lower().startswith(vendor.lower())):
        vendor = ""
    rota = node.get("rota")
    tran = clean(node.get("tran") or "")
    return {
        "name": name, "path": path, "size_bytes": size_bytes,
        "size_gb": round(size_bytes / 1024**3, 2) if size_bytes else None,
        "model": model, "vendor": vendor, "serial": serial, "rev": usable(node.get("rev") or ""),
        "rota": rota in (True, 1, "1", "true"), "tran": tran,
        "media": _disk_media(rota, tran, model), "virtual": _disk_media(rota, tran, model) == "虚拟磁盘",
    }


def parse_lsblk_json(text: str) -> list[dict[str, Any]]:
    try:
        data = json.loads(text or "")
    except (ValueError, TypeError):
        return []
    disks: list[dict[str, Any]] = []

    def walk(items: Any) -> None:
        if not isinstance(items, list):
            return
        for node in items:
            if not isinstance(node, dict):
                continue
            typ = str(node.get("type") or "").lower()
            if typ == "disk":
                disks.append(_disk_from_lsblk(node))
            walk(node.get("children"))

    walk(data.get("blockdevices"))
    return disks


def parse_lsblk_pairs(text: str) -> list[dict[str, Any]]:
    disks: list[dict[str, Any]] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line.startswith("NAME="):
            continue
        node = dict(re.findall(r'([A-Z]+)="([^"]*)"', line))
        node = {k.lower(): v for k, v in node.items()}
        if node.get("type", "disk") != "disk":
            continue
        disks.append(_disk_from_lsblk(node))
    return disks


def parse_nvme_json(text: str) -> list[dict[str, Any]]:
    try:
        data = json.loads(text or "")
    except (ValueError, TypeError):
        return []
    devs = data.get("Devices") if isinstance(data, dict) else None
    if not isinstance(devs, list):
        devs = data.get("devices") if isinstance(data, dict) and isinstance(data.get("devices"), list) else []
    out: list[dict[str, Any]] = []
    for d in devs:
        if not isinstance(d, dict):
            continue
        path = clean(d.get("DevicePath") or d.get("NameSpace") or "")
        size = d.get("PhysicalSize") or d.get("UsedBytes")
        try:
            size_gb = round(int(size) / 1024**3, 2)
        except (TypeError, ValueError):
            size_gb = None
        out.append({"path": path, "name": clean(d.get("NameSpace") or ""),
                    "model": usable(d.get("ModelNumber") or ""), "serial": usable(d.get("SerialNumber") or ""),
                    "firmware": usable(d.get("Firmware") or ""), "size_gb": size_gb})
    return out


def _parse_nic_sysfs(text: str) -> list[dict[str, Any]]:
    nics: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^@@NIC\s+(.+)@@$", line)
        if m:
            cur = {"name": m.group(1).strip(), "sysfs": {}, "ethtool": {}, "ethtool_i": {}}
            nics.append(cur)
            continue
        if cur is None:
            continue
        if line.startswith("ethtool_i."):
            k, _, v = line[len("ethtool_i."):].partition(":")
            cur["ethtool_i"][k.strip()] = clean(v)
        elif line.startswith("ethtool."):
            k, _, v = line[len("ethtool."):].partition(":")
            cur["ethtool"][k.strip().lower()] = clean(v)
        elif "=" in line:
            k, _, v = line.partition("=")
            cur["sysfs"][k.strip()] = clean(v)
    return nics


_VIRTUAL_NIC_DRIVERS = {"virtio_net", "vmxnet3", "xen-netfront", "hv_netvsc", "netvsc", "ena", "vif"}
_VIRTUAL_NIC_HINTS = ("vmware", "virtio", "hyper-v", "microsoft", "red hat", "xen", "virtual", "qemu", "parallels")


def build_nics(nic_sysfs: list[dict[str, Any]], pci_devices: list[dict[str, Any]],
               base_interfaces: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    pci_by_key = {d.get("pci_key"): d for d in pci_devices if d.get("pci_key")}
    base_by_name = {str(i.get("name")): i for i in (base_interfaces or []) if isinstance(i, dict)}
    result: list[dict[str, Any]] = []
    for raw in nic_sysfs:
        name = raw.get("name", "")
        sysfs = raw.get("sysfs") or {}
        eti = raw.get("ethtool_i") or {}
        et = raw.get("ethtool") or {}
        pci_addr = clean(sysfs.get("pci") or ethi_bus(eti) or "")
        pkey = _pci_key(pci_addr) if pci_addr else ""
        pci = pci_by_key.get(pkey, {})
        driver = clean(eti.get("driver") or sysfs.get("driver") or "")
        description = pci.get("description") or ""
        firmware = clean(eti.get("firmware-version") or "")
        if firmware.lower() in ("n/a", "not available"):
            firmware = ""
        speed = _to_int(sysfs.get("speed"))
        if not speed or speed <= 0:
            sm = re.search(r"(\d+)", str(et.get("speed", "")))
            speed = int(sm.group(1)) if sm else None
        virtual = bool(
            not pci_addr
            or driver in _VIRTUAL_NIC_DRIVERS
            or any(h in description.lower() for h in _VIRTUAL_NIC_HINTS)
            or usable(sysfs.get("vendor") or "").lower() in ("0x1af4", "0x15ad", "0x1414")
        )
        base = base_by_name.get(name, {})
        model = description or ("虚拟网卡" if virtual else "")
        if not model and driver:
            model = driver
        result.append({
            "name": name, "pci": pci_addr, "model": model,
            "vendor_device": pci.get("vendor_device", ""), "driver": driver,
            "driver_version": clean(eti.get("version") or ""), "firmware": firmware,
            "bus_info": clean(eti.get("bus-info") or ""), "speed_mbps": speed,
            "duplex": clean(et.get("duplex") or ""),
            "link_detected": clean(et.get("linkdetected") or ""),
            "mac": clean(sysfs.get("address") or base.get("mac") or ""),
            "state": clean(base.get("state") or sysfs.get("operstate") or ""),
            "ipv4": list(base.get("ipv4") or []), "mtu": _to_int(sysfs.get("mtu")),
            "virtual": virtual,
        })
    return result


def ethi_bus(eti: dict[str, Any]) -> str:
    # ethtool -i 的 bus-info 形如 0000:01:00.0；仅当 sysfs 无法解析 device 链接时作为兜底
    bus = clean(eti.get("bus-info") or "")
    return bus if re.match(r"^[0-9a-fA-F:.]+$", bus) else ""


def parse_nvidia_smi(text: str) -> list[dict[str, Any]]:
    gpus: list[dict[str, Any]] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("No devices"):
            continue
        parts = [clean(p) for p in line.split(",")]
        if len(parts) < 8:
            continue
        # 兼容少数字段返回 [N/A]/[Not Supported]
        def val(i: int) -> str:
            return parts[i] if i < len(parts) else ""
        def num(i: int) -> float | None:
            v = val(i).replace("[N/A]", "").replace("[Not Supported]", "").strip()
            try:
                return round(float(v), 1)
            except ValueError:
                return None
        gpus.append({
            "index": _to_int(val(0)), "name": val(1), "serial": usable(val(2)), "uuid": usable(val(3)),
            "memory_total_mb": num(4), "memory_used_mb": num(5), "driver": usable(val(6)),
            "vbios": usable(val(7)), "pci": val(8), "pci_key": _pci_key(val(8)),
            "temperature_c": num(9), "utilization_gpu_percent": num(10), "power_draw_w": num(11),
            "source": "nvidia-smi", "virtual": False,
        })
    return gpus


_GPU_CLASS_IDS = {"0300", "0302", "0380"}
_STORAGE_CLASS_IDS = {"0104", "0106", "0107", "0108"}
_GPU_VIRTUAL_HINTS = ("vmware svga", "virtualbox", "qxl", "virtio", "cirrus logic", "hyper-v", "microsoft basic display",
                      "bochs", "virtual", "llvmpipe", "parallels", "display controller")


def build_gpus(smi_gpus: list[dict[str, Any]], pci_devices: list[dict[str, Any]]) -> list[dict[str, Any]]:
    display_pci = [d for d in pci_devices if d.get("class_id") in _GPU_CLASS_IDS]
    used_keys: set[str] = set()
    result: list[dict[str, Any]] = []
    pci_by_key = {d.get("pci_key"): d for d in display_pci}
    for g in smi_gpus:
        pkey = g.get("pci_key", "")
        pci = pci_by_key.get(pkey, {})
        if pkey:
            used_keys.add(pkey)
        item = dict(g)
        item["model"] = clean(g.get("name") or pci.get("description") or "")
        item["description"] = pci.get("description", "")
        item["vendor"] = "NVIDIA" if "nvidia" in f"{item['model']} {pci.get('description', '')}".lower() else ""
        result.append(item)
    for d in display_pci:
        if d.get("pci_key") in used_keys:
            continue
        desc = clean(d.get("description") or d.get("class_name") or "")
        low = f"{desc} {d.get('driver', '')}".lower()
        virtual = any(h in low for h in _GPU_VIRTUAL_HINTS)
        result.append({
            "index": len(result), "model": desc, "name": desc, "vendor": "", "pci": d.get("pci", ""),
            "pci_key": d.get("pci_key", ""), "serial": "", "uuid": "", "memory_total_mb": None,
            "memory_used_mb": None, "driver": clean(d.get("driver") or ""), "vbios": "",
            "temperature_c": None, "utilization_gpu_percent": None, "power_draw_w": None,
            "source": "lspci", "vendor_device": d.get("vendor_device", ""), "virtual": virtual,
        })
    return result


# ---------------------------------------------------------------------------
# RAID：storcli/perccli、ssacli、MegaCli、arcconf、mdadm
# ---------------------------------------------------------------------------

_RAID_STATE_LABELS = {
    "onln": "在线", "online": "在线", "ugood": "正常(未配置)", "ubad": "故障", "ofln": "离线", "offln": "离线",
    "rbld": "重建中", "jbod": "JBOD", "dhs": "专用热备", "ghs": "全局热备", "ubunsp": "未配置坏盘",
    "optl": "正常", "dgrd": "降级", "pdgd": "部分降级", "ofll": "离线", "rec": "恢复中",
    "optimal": "正常", "degraded": "降级", "offline": "离线", "failed": "故障", "clean": "正常",
    "active": "活动", "resyncing": "同步中", "recovering": "恢复中", "ok": "正常",
}


def _raid_state_label(value: Any) -> str:
    s = clean(value)
    if not s:
        return ""
    low = s.split()[0].lower()
    return _RAID_STATE_LABELS.get(low, s)


def parse_storcli_controllers(text: str) -> list[dict[str, Any]]:
    controllers: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^(?:Controller|Ctl)\s*=\s*(\d+)$", line, re.I)
        if m:
            cur = {"index": int(m.group(1)), "model": "", "serial": "", "firmware": "",
                   "status": "", "source": "storcli"}
            controllers.append(cur)
            continue
        if cur is None or "=" not in line or line.startswith(("---", "===")):
            continue
        k, _, v = line.partition("=")
        k = k.strip().lower()
        v = clean(v)
        if k in ("ctrl model", "model", "product name", "controller model"):
            cur["model"] = v
        elif k in ("ctrl serial number", "serial number", "serial"):
            cur["serial"] = usable(v)
        elif k in ("firmware version", "fw version", "firmware"):
            cur["firmware"] = v
        elif k in ("ctrl status", "controller status", "status"):
            cur["status"] = v
    # /call show 会重复 "Controller = N" 各一次；去重保留首个非空字段
    merged: dict[int, dict[str, Any]] = {}
    for c in controllers:
        idx = c["index"]
        if idx not in merged:
            merged[idx] = c
        else:
            for k in ("model", "serial", "firmware", "status"):
                if not merged[idx].get(k) and c.get(k):
                    merged[idx][k] = c[k]
    return [merged[k] for k in sorted(merged)]


def parse_storcli_vds(text: str) -> list[dict[str, Any]]:
    lds: list[dict[str, Any]] = []
    ctl: int | None = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^Controller\s*=\s*(\d+)$", line, re.I)
        if m:
            ctl = int(m.group(1))
            continue
        m = re.match(r"^(\d+)/(\d+)\s+(.+)$", line)
        if not m:
            continue
        rest = m.group(3).strip()
        sm = re.search(r"([\d.]+)\s*(KB|MB|GB|TB)\b(.*)$", rest, re.I)
        if not sm:
            continue
        prefix = rest[:sm.start()].split()
        if not prefix:
            continue
        size_text = f"{sm.group(1)} {sm.group(2).upper()}"
        lds.append({
            "controller": ctl, "dg": int(m.group(1)), "vd": int(m.group(2)),
            "raid_level": prefix[0].upper(), "state": prefix[1] if len(prefix) > 1 else "",
            "state_label": _raid_state_label(prefix[1] if len(prefix) > 1 else ""),
            "access": prefix[2] if len(prefix) > 2 else "",
            "size_text": size_text, "size_gb": size_to_gb(size_text),
            "name": clean(sm.group(3)), "source": "storcli",
        })
    return lds


def parse_storcli_pds(text: str) -> list[dict[str, Any]]:
    pds: list[dict[str, Any]] = []
    ctl: int | None = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^Controller\s*=\s*(\d+)$", line, re.I)
        if m:
            ctl = int(m.group(1))
            continue
        m = re.match(
            r"^(\d+):(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+([\d.]+)\s*(KB|MB|GB|TB)\s+(\S+)\s+(\S+)(?:\s+(.*))?$",
            line, re.I,
        )
        if not m:
            continue
        rest_tokens = (m.group(10) or "").split()
        model = ""
        for i, t in enumerate(rest_tokens):
            if re.fullmatch(r"(?:512|520|4096|4K)[A-Za-z]{0,2}", t, re.I):
                if i + 1 < len(rest_tokens):
                    model = rest_tokens[i + 1]
                break
        if not model:
            for t in rest_tokens:
                if t.upper() not in ("N", "Y", "-"):
                    model = t
                    break
        eid, slot = int(m.group(1)), int(m.group(2))
        size_text = f"{m.group(6)} {m.group(7).upper()}"
        state = m.group(4)
        pds.append({
            "controller": ctl, "enclosure": eid, "slot": slot, "slot_label": f"{eid}:{slot}",
            "device": m.group(3), "state": state, "state_label": _raid_state_label(state),
            "dg": m.group(5), "size_text": size_text, "size_gb": size_to_gb(size_text),
            "interface": m.group(8).upper(), "media_raw": m.group(9).upper(),
            "media": f"{m.group(8).upper()} {m.group(9).upper()}", "model": clean(model),
            "serial": "", "source": "storcli",
        })
    return pds


def parse_megacli_adp(text: str) -> list[dict[str, Any]]:
    controllers: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        m = re.match(r"^Adapter\s*#\s*(\d+)$", line, re.I)
        if m:
            cur = {"index": int(m.group(1)), "model": "", "serial": "", "firmware": "",
                   "status": "", "source": "megacli"}
            controllers.append(cur)
            continue
        if cur is None:
            continue
        key, _, val = line.partition(":")
        if not _:
            continue
        k = key.strip().lower()
        v = clean(val)
        if k in ("product name", "controller model", "model"):
            cur["model"] = v
        elif k in ("serial number",):
            cur["serial"] = usable(v)
        elif k in ("fw version", "firmware version"):
            cur["firmware"] = v
        elif k in ("controller status", "status"):
            cur["status"] = v
    return controllers


def parse_megacli_vds(text: str) -> list[dict[str, Any]]:
    lds: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    ctl: int | None = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^Adapter\s*#\s*(\d+)$", line, re.I)
        if m:
            ctl = int(m.group(1))
            continue
        m = re.match(r"^Virtual Drive:\s*(\d+)", line, re.I)
        if m:
            if cur:
                lds.append(cur)
            cur = {"controller": ctl, "vd": int(m.group(1)), "dg": None, "raid_level": "",
                   "state": "", "state_label": "", "size_gb": None, "size_text": "", "name": "",
                   "source": "megacli"}
            continue
        if cur is None or ":" not in line:
            continue
        k, _, v = line.partition(":")
        k = k.strip().lower()
        v = clean(v)
        if k == "name":
            cur["name"] = v
        elif k == "raid level":
            mapping = {"primary-0": "RAID0", "primary-1": "RAID1", "primary-5": "RAID5",
                       "primary-6": "RAID6", "primary-10": "RAID10", "primary-50": "RAID50"}
            cur["raid_level"] = mapping.get(v.split(",")[0].strip().lower(), v)
        elif k == "state":
            cur["state"] = v
            cur["state_label"] = _raid_state_label(v)
        elif k == "size":
            cur["size_text"] = v
            cur["size_gb"] = size_to_gb(v)
    if cur:
        lds.append(cur)
    return lds


def parse_megacli_pds(text: str) -> list[dict[str, Any]]:
    pds: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    ctl: int | None = None

    def flush() -> None:
        if cur and (cur.get("slot_label") or cur.get("model") or cur.get("serial")):
            pds.append(dict(cur))

    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            flush()
            cur = None
            continue
        m = re.match(r"^Adapter\s*#\s*(\d+)$", line, re.I)
        if m:
            ctl = int(m.group(1))
            continue
        if cur is not None and line.lower().startswith("enclosure device id") and cur.get("enclosure") is not None:
            flush()
            cur = None
        if cur is None:
            cur = {"controller": ctl, "enclosure": None, "slot": None, "slot_label": "",
                   "device": "", "state": "", "state_label": "", "size_gb": None, "size_text": "",
                   "media": "", "interface": "", "model": "", "serial": "", "firmware": "",
                   "temperature_c": None, "source": "megacli"}
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        k = k.strip().lower()
        v = clean(v)
        if k == "enclosure device id":
            cur["enclosure"] = _to_int(v)
        elif k == "slot number":
            cur["slot"] = _to_int(v)
        elif k == "device id":
            cur["device"] = v
        elif k in ("raw size", "coerced size"):
            if not cur.get("size_text") or k == "coerced size":
                sm = re.search(r"([\d.]+)\s*(KB|MB|GB|TB|KiB|MiB|GiB|TiB)\b", v, re.I)
                cur["size_text"] = f"{sm.group(1)} {sm.group(2).upper()}" if sm else v
                cur["size_gb"] = size_to_gb(v)
        elif k == "media type":
            cur["media"] = v
        elif k in ("pd type",):
            cur["interface"] = v
        elif k in ("firmware state", "state"):
            cur["state"] = v
            cur["state_label"] = _raid_state_label(v.split(",")[0])
        elif k in ("model number", "product name"):
            cur["model"] = v
        elif k == "serial number":
            cur["serial"] = usable(v)
        elif k == "firmware version":
            cur["firmware"] = v
        elif k in ("drive temperature", "temperature"):
            sm = re.search(r"(\d+)", v)
            cur["temperature_c"] = int(sm.group(1)) if sm else None
    flush()
    for pd in pds:
        if pd.get("enclosure") is not None and pd.get("slot") is not None:
            pd["slot_label"] = f"{pd['enclosure']}:{pd['slot']}"
        elif pd.get("slot") is not None:
            pd["slot_label"] = str(pd["slot"])
        elif pd.get("device"):
            pd["slot_label"] = pd["device"]
    return pds


def parse_ssacli_detail(text: str) -> dict[str, Any]:
    controllers: list[dict[str, Any]] = []
    lds: list[dict[str, Any]] = []
    pds: list[dict[str, Any]] = []
    cur_ctl: dict[str, Any] | None = None
    cur_ld: dict[str, Any] | None = None
    cur_pd: dict[str, Any] | None = None
    array_name = ""
    mode = ""
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^((?:HP\s+|HPE\s+)?Smart\s+(?:Array|HBA)\s+.+?)\s+in\s+Slot\s+(\d+)", line, re.I)
        if m:
            cur_ctl = {"index": len(controllers), "model": clean(m.group(1)), "slot": m.group(2),
                       "serial": "", "firmware": "", "status": "", "source": "ssacli"}
            controllers.append(cur_ctl)
            mode, array_name, cur_ld, cur_pd = "controller", "", None, None
            continue
        m = re.match(r"^Array\s+([A-Za-z0-9]+)\b", line)
        if m and cur_ctl is not None:
            array_name = m.group(1)
            mode, cur_ld, cur_pd = "array", None, None
            continue
        m = re.match(r"^Logical Drive\s+(\d+)\s*\(([^)]*)\)", line, re.I)
        if m and cur_ctl is not None:
            content = m.group(2)
            parts = [p.strip() for p in content.split(",")]
            size_gb = None
            size_text = ""
            for p in parts:
                if re.search(r"[\d.]+\s*(?:KB|MB|GB|TB)\b", p, re.I):
                    size_gb = size_to_gb(p)
                    size_text = p
                    break
            raid_level = next((p for p in parts if "raid" in p.lower()), "")
            state = parts[-1] if len(parts) >= 3 and not re.search(r"raid|[\d.]+ ?(?:GB|TB|MB)", parts[-1], re.I) else ""
            if not state:
                state = next((p for p in parts if p.lower() in ("ok", "degraded", "failed", "offline")), "")
            cur_ld = {"controller": cur_ctl.get("index"), "dg": array_name, "vd": int(m.group(1)),
                      "raid_level": raid_level.upper(), "state": state, "state_label": _raid_state_label(state),
                      "size_gb": size_gb, "size_text": size_text, "name": f"Array {array_name} / LD {m.group(1)}",
                      "source": "ssacli"}
            lds.append(cur_ld)
            mode, cur_pd = "ld", None
            continue
        m = re.match(r"^physicaldrive\s+(\S+)\s*\(([^)]*)\)", line, re.I)
        if m and cur_ctl is not None:
            slot = clean(m.group(1))
            content = m.group(2)
            parts = [p.strip() for p in content.split(",")]
            size_text = ""
            size_gb = None
            for p in parts:
                if re.search(r"[\d.]+\s*(?:KB|MB|GB|TB)\b", p, re.I):
                    size_text = p
                    size_gb = size_to_gb(p)
                    break
            state = ""
            for p in reversed(parts):
                if re.match(r"^(OK|Online|Offline|Failed|Rebuilding|Predictive Failure|Erasing|Ready|Degraded|Unconfigured.*)$", p, re.I):
                    state = p
                    break
            media_parts = [p for p in parts if any(k in p.upper() for k in ("HDD", "SSD", "SAS", "SATA", "NVME", "SCSI"))]
            interface = next((k for k in ("NVMe", "SAS", "SATA", "SCSI") if k.lower() in content.lower()), "")
            cur_pd = {"controller": cur_ctl.get("index"), "slot_label": slot, "slot": slot,
                      "location": parts[0] if parts else "", "device": slot, "state": state,
                      "state_label": _raid_state_label(state), "size_gb": size_gb, "size_text": size_text,
                      "media": " ".join(media_parts), "interface": interface, "model": "", "serial": "",
                      "firmware": "", "source": "ssacli"}
            pds.append(cur_pd)
            mode, cur_ld = "pd", None
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9 /()-]*?):\s*(.*)$", line)
        if not m:
            continue
        k, v = m.group(1).strip().lower(), clean(m.group(2))
        if mode == "controller" and cur_ctl is not None:
            if k == "serial number":
                cur_ctl["serial"] = usable(v)
            elif k in ("controller status", "status"):
                cur_ctl["status"] = v
            elif k == "firmware version":
                cur_ctl["firmware"] = v
        elif mode == "pd" and cur_pd is not None:
            if k == "serial number":
                cur_pd["serial"] = usable(v)
            elif k == "model":
                cur_pd["model"] = v
            elif k in ("firmware revision", "firmware version"):
                cur_pd["firmware"] = v
            elif k == "status":
                cur_pd["state"] = v
                cur_pd["state_label"] = _raid_state_label(v)
            elif k == "interface type":
                cur_pd["interface"] = v
            elif k == "drive type":
                cur_pd["media"] = (cur_pd.get("media") or v)
        elif mode == "ld" and cur_ld is not None:
            if k == "status":
                cur_ld["state"] = v
                cur_ld["state_label"] = _raid_state_label(v)
            elif k == "fault tolerance":
                cur_ld["raid_level"] = v.upper()
            elif k == "size" and not cur_ld.get("size_gb"):
                cur_ld["size_text"] = v
                cur_ld["size_gb"] = size_to_gb(v)
    return {"controllers": controllers, "logical_drives": lds, "physical_drives": pds}


def parse_mdadm_detail(text: str) -> list[dict[str, Any]]:
    arrays: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    in_devices = False
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        m = re.match(r"^@@MD\s+(\S+)@@$", stripped)
        if m:
            if cur:
                arrays.append(cur)
            cur = {"name": m.group(1), "controller": "mdadm", "source": "mdadm", "members": [],
                   "raid_level": "", "state": "", "state_label": "", "size_gb": None, "size_text": ""}
            in_devices = False
            continue
        m = re.match(r"^(/dev/md\S+):\s*$", stripped)
        if m:
            if cur and cur.get("name") == m.group(1) and not cur.get("raid_level") and not cur.get("members"):
                in_devices = False
                continue
            if cur:
                arrays.append(cur)
            cur = {"name": m.group(1), "controller": "mdadm", "source": "mdadm", "members": [],
                   "raid_level": "", "state": "", "state_label": "", "size_gb": None, "size_text": ""}
            in_devices = False
            continue
        if cur is None or not stripped:
            continue
        if re.match(r"^Number\s+Major\s+Minor\s+RaidDevice\s+State", stripped):
            in_devices = True
            continue
        if in_devices:
            parts = stripped.split()
            if len(parts) >= 5 and re.fullmatch(r"\d+", parts[0]) and re.fullmatch(r"\d+", parts[1]) \
                    and re.fullmatch(r"\d+", parts[2]) and re.fullmatch(r"\d+", parts[3]):
                dev = next((tok for tok in reversed(parts) if tok.startswith("/dev/")), "")
                state_parts = [tok for tok in parts[4:] if tok != dev]
                cur["members"].append({
                    "slot": parts[3], "number": parts[0], "major": parts[1], "minor": parts[2],
                    "raid_device": parts[3], "device": dev, "state": " ".join(state_parts),
                })
            continue
        m = re.match(r"^\s*([A-Za-z][A-Za-z ]*?)\s*:\s*(.+)$", line)
        if not m:
            continue
        k, v = m.group(1).strip().lower(), clean(m.group(2))
        if k == "raid level":
            cur["raid_level"] = v.upper()
        elif k == "array size":
            cur["size_gb"], cur["size_text"] = _last_size_gb(v)
        elif k == "state":
            cur["state"] = v
            cur["state_label"] = _raid_state_label(v)
        elif k == "raid devices":
            cur["raid_devices"] = _to_int(v)
        elif k == "total devices":
            cur["total_devices"] = _to_int(v)
        elif k == "active devices":
            cur["active_devices"] = _to_int(v)
        elif k == "working devices":
            cur["working_devices"] = _to_int(v)
        elif k == "failed devices":
            cur["failed_devices"] = _to_int(v)
        elif k == "spare devices":
            cur["spare_devices"] = _to_int(v)
        elif k == "uuid":
            cur["uuid"] = v
        elif k in ("version", "name"):
            cur[k] = v
    if cur:
        arrays.append(cur)
    for a in arrays:
        a["name"] = a.get("name", "")
        a.setdefault("dg", "")
        a.setdefault("vd", a.get("name", ""))
        if a.get("members"):
            a["member_devices"] = ", ".join(m.get("device", "") for m in a["members"] if m.get("device"))
    return arrays


def parse_arcconf_config(text: str) -> dict[str, Any]:
    controllers: list[dict[str, Any]] = []
    lds: list[dict[str, Any]] = []
    pds: list[dict[str, Any]] = []
    cur_ctl: dict[str, Any] | None = None
    cur_ld: dict[str, Any] | None = None
    cur_pd: dict[str, Any] | None = None
    mode = ""
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith("logical device information"):
            mode, cur_ld, cur_pd = "logical", None, None
            continue
        if low.startswith("physical device information"):
            mode, cur_ld, cur_pd = "physical", None, None
            continue
        if low.startswith("controller information"):
            mode = "controller"
            continue
        m = re.match(r"^Logical device number\s+(\d+)", line, re.I)
        if m:
            cur_ld = {"controller": len(controllers) - 1 if controllers else 0, "dg": "", "vd": int(m.group(1)),
                      "raid_level": "", "state": "", "state_label": "", "size_gb": None, "size_text": "",
                      "name": f"Logical device {m.group(1)}", "source": "arcconf"}
            lds.append(cur_ld)
            mode, cur_pd = "logical", None
            continue
        m = re.match(r"^Physical Device\s+(?:#)?(\d+)", line, re.I)
        if m:
            cur_pd = {"controller": len(controllers) - 1 if controllers else 0, "slot_label": f"Device {m.group(1)}",
                      "slot": m.group(1), "device": m.group(1), "state": "", "state_label": "",
                      "size_gb": None, "size_text": "", "media": "", "interface": "", "model": "",
                      "serial": "", "firmware": "", "location": "", "source": "arcconf"}
            pds.append(cur_pd)
            mode, cur_ld = "physical", None
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9 ,()/#_-]*?)\s*:\s*(.*)$", line)
        if not m:
            continue
        k, v = m.group(1).strip().lower(), clean(m.group(2))
        if mode == "controller":
            if k in ("controller model", "model", "controller serial number", "serial number",
                     "firmware", "firmware version", "controller status", "status"):
                if cur_ctl is None or (k in ("controller model", "model") and cur_ctl.get("model")
                                       and cur_ctl.get("status") and cur_ctl.get("serial")):
                    cur_ctl = {"index": len(controllers), "model": "", "serial": "", "firmware": "",
                               "status": "", "source": "arcconf"}
                    controllers.append(cur_ctl)
            if cur_ctl is not None:
                if k in ("controller model", "model"):
                    cur_ctl["model"] = v
                elif k in ("controller serial number", "serial number"):
                    cur_ctl["serial"] = usable(v)
                elif k in ("firmware", "firmware version"):
                    cur_ctl["firmware"] = v
                elif k in ("controller status", "status"):
                    cur_ctl["status"] = v
        elif mode == "logical" and cur_ld is not None:
            if k in ("raid level", "fault tolerance"):
                cur_ld["raid_level"] = v.upper()
            elif k in ("status of logical device", "status"):
                cur_ld["state"] = v
                cur_ld["state_label"] = _raid_state_label(v)
            elif k == "size":
                cur_ld["size_text"] = v
                cur_ld["size_gb"] = size_to_gb(v)
            elif k == "logical device name":
                cur_ld["name"] = v
        elif mode == "physical" and cur_pd is not None:
            if k == "reported location":
                cur_pd["location"] = v
                sm = re.search(r"Slot\s+(\d+)", v, re.I)
                if sm:
                    cur_pd["slot_label"] = sm.group(1)
            elif k == "reported channel,device(t:l)":
                cur_pd["device"] = v
            elif k == "model":
                cur_pd["model"] = v
            elif k in ("serial number", "serial"):
                cur_pd["serial"] = usable(v)
            elif k in ("firmware", "firmware version"):
                cur_pd["firmware"] = v
            elif k == "size":
                cur_pd["size_text"] = v
                cur_pd["size_gb"] = size_to_gb(v)
            elif k == "state":
                cur_pd["state"] = v
                cur_pd["state_label"] = _raid_state_label(v)
            elif k in ("interface type", "pd type"):
                cur_pd["interface"] = v
            elif k in ("device type", "media type"):
                cur_pd["media"] = v
    return {"controllers": controllers, "logical_drives": lds, "physical_drives": pds}


# ---------------------------------------------------------------------------
# BMC / 带外地址
# ---------------------------------------------------------------------------

def parse_ipmi_mc(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in (text or "").splitlines():
        if ":" not in raw:
            continue
        k, _, v = raw.partition(":")
        key = k.strip().lower()
        val = clean(v)
        if key == "manufacturer":
            out["vendor"] = val
        elif key == "product id":
            out["product_id"] = val
        elif key == "firmware revision":
            out["firmware"] = val
        elif key == "ipmi version":
            out["ipmi_version"] = val
        elif key == "device id":
            out["device_id"] = val
    return out


def parse_ipmi_lan(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for raw in (text or "").splitlines():
        if ":" not in raw:
            continue
        k, _, v = raw.partition(":")
        key = k.strip().lower()
        val = clean(v)
        if key == "ip address":
            out["ip"] = val
        elif key == "subnet mask":
            out["netmask"] = val
        elif key in ("gateway ip address", "default gateway ip"):
            out["gateway"] = val
        elif key == "mac address":
            out["mac"] = val
        elif key == "ip address source":
            out["source"] = val
        elif key in ("vlan id", "802.1q vlan id"):
            out["vlan"] = val
        elif key == "channel":
            out["channel"] = val
    if out.get("ip") in ("0.0.0.0", ""):
        out["ip"] = ""
    return out


def parse_racadm_niccfg(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        m = re.match(r"^(?:IPv4 Address|IP Address|Current IP Address|Static IP Address)\s*[:=]\s*(\S+)", line, re.I)
        if m:
            out.setdefault("ip", clean(m.group(1)))
        m = re.match(r"^(?:Subnet Mask|Netmask)\s*[:=]\s*(\S+)", line, re.I)
        if m:
            out.setdefault("netmask", clean(m.group(1)))
        m = re.match(r"^(?:Gateway|Default Gateway)\s*[:=]\s*(\S+)", line, re.I)
        if m:
            out.setdefault("gateway", clean(m.group(1)))
        m = re.match(r"^MAC Address\s*[:=]\s*([0-9A-Fa-f:]{17})", line, re.I)
        if m:
            out.setdefault("mac", clean(m.group(1)))
        m = re.match(r"^(?:DHCP|DHCP Enabled|IP Address Source)\s*[:=]\s*(.+)$", line, re.I)
        if m:
            out.setdefault("source", clean(m.group(1)))
    if out.get("ip") in ("0.0.0.0", ""):
        out["ip"] = ""
    return out


# ---------------------------------------------------------------------------
# 采集流程
# ---------------------------------------------------------------------------

_CAPS = ("dmidecode", "lscpu", "lsblk", "lspci", "ethtool", "nvidia-smi", "ipmitool", "racadm",
         "storcli64", "storcli", "perccli64", "perccli", "ssacli", "hpssacli", "hpacucli",
         "MegaCli64", "megacli", "arcconf", "mdadm", "nvme", "systemd-detect-virt")


def _parse_caps(text: str) -> tuple[int | None, bool, dict[str, str]]:
    uid: int | None = None
    sudo_nopass = False
    tools: dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if line.startswith("uid="):
            uid = _to_int(line[4:])
        elif line.startswith("sudo_nopass="):
            sudo_nopass = line.split("=", 1)[1].strip() in ("1", "true", "yes")
        elif "=" in line:
            k, _, v = line.partition("=")
            if k in _CAPS:
                tools[k] = v.strip()
    return uid, sudo_nopass, tools


def collect_linux_hardware(
    device: Device,
    conn: LinuxConnection,
    settings: dict[str, Any],
    base_memory: dict[str, Any] | None = None,
    base_interfaces: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    settings = settings or {}
    timeout = int(settings.get("hardware_timeout", settings.get("command_timeout", 30)) or 30)
    timeout = max(8, min(timeout, 120))
    raw: dict[str, str] = {}
    notes: list[str] = []
    manual = manual_fields(device)

    def run(label: str, command: str, tmo: int | None = None) -> str:
        try:
            out = conn.exec(command, timeout=tmo or timeout)
            raw[label] = out or ""
            return out or ""
        except CommandFailed as exc:
            raw[label] = f"__ERROR__ {exc}"
            notes.append(f"{label}: {str(exc)[:160]}")
            return ""
        except Exception as exc:  # noqa: BLE001
            raw[label] = f"__ERROR__ {type(exc).__name__}: {exc}"
            notes.append(f"{label}: {type(exc).__name__}: {str(exc)[:160]}")
            return ""

    def note(text: str) -> None:
        if text and text not in notes:
            notes.append(text)

    caps_cmd = (
        "echo \"uid=$(id -u)\"; "
        "for t in " + " ".join(_CAPS) + "; do p=$(command -v \"$t\" 2>/dev/null); "
        "[ -n \"$p\" ] && echo \"$t=$p\"; done; "
        "if [ \"$(id -u)\" != \"0\" ] && command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then "
        "echo 'sudo_nopass=1'; fi"
    )
    uid, sudo_nopass, tools = _parse_caps(run("hw_capabilities", caps_cmd, tmo=12))
    root_prefix = "sudo -n " if uid not in (None, 0) and sudo_nopass else ""
    is_root = uid == 0
    if uid not in (None, 0) and not sudo_nopass:
        note("当前 SSH 账号为非 root 且无免密 sudo，dmidecode/部分 RAID/BMC 信息可能无法读取（不影响免 root 的资产信息）")

    # 1) DMI sysfs（免 root）+ 虚拟化识别
    dmi_cmd = (
        "for f in sys_vendor product_name product_version product_serial product_uuid "
        "board_vendor board_name board_version board_serial bios_vendor bios_version bios_date "
        "chassis_vendor chassis_type chassis_serial chassis_asset_tag; do "
        "printf '%s=' \"$f\"; cat /sys/class/dmi/id/\"$f\" 2>/dev/null || true; done"
    )
    sysfs_raw = parse_dmi_sysfs(run("hw_dmi_sysfs", dmi_cmd))
    virt_raw = run("hw_dmi_virt", "systemd-detect-virt 2>/dev/null || true", tmo=10) if "systemd-detect-virt" in tools else ""
    if not virt_raw:
        virt_raw = run("hw_dmi_virt", "cat /sys/class/dmi/id/sys_vendor 2>/dev/null; cat /sys/class/dmi/id/product_name 2>/dev/null", tmo=10)
    dmi_sys = {
        "manufacturer": sysfs_raw.get("sys_vendor", ""), "product": sysfs_raw.get("product_name", ""),
        "version": sysfs_raw.get("product_version", ""), "serial": sysfs_raw.get("product_serial", ""),
        "uuid": sysfs_raw.get("product_uuid", ""),
        "board_manufacturer": sysfs_raw.get("board_vendor", ""), "board_product": sysfs_raw.get("board_name", ""),
    }
    virt = detect_virtualization(virt_raw, dmi_sys)

    # 2) dmidecode（详细系统/主板/BIOS/机箱/处理器/内存条/IPMI 设备）
    dmi: dict[str, Any] = {}
    if "dmidecode" in tools:
        dmidecode_out = run("hw_dmidecode", root_prefix + "dmidecode -q 2>/dev/null", tmo=timeout)
        dmi = parse_dmidecode(dmidecode_out)
        if not dmidecode_out.strip() or not (dmi.get("system") or dmi.get("memory_devices")):
            if is_root:
                note("dmidecode 未返回数据（可能系统未提供 SMBIOS/DMI 表）")
            else:
                note("dmidecode 需要 root 权限或免密 sudo，未能读取内存条/主板/BIOS 等详细硬件信息")
    else:
        note("未安装 dmidecode，跳过内存条/主板/BIOS 等详细硬件信息采集（已采集 /sys DMI 基础信息）")

    # 3) 合并系统/主板/BIOS/机箱资产信息
    dd_sys = dmi.get("system") or {}
    dd_board = dmi.get("baseboard") or {}
    dd_bios = dmi.get("bios") or {}
    dd_chassis = dmi.get("chassis") or {}
    brand = usable(sysfs_raw.get("sys_vendor")) or usable(dd_sys.get("manufacturer"))
    model = usable(sysfs_raw.get("product_name")) or usable(dd_sys.get("product"))
    serial_auto = usable(sysfs_raw.get("product_serial")) or usable(dd_sys.get("serial"))
    uuid = usable(sysfs_raw.get("product_uuid")) or usable(dd_sys.get("uuid"))
    board_model = usable(sysfs_raw.get("board_name")) or usable(dd_board.get("product"))
    board_vendor = usable(sysfs_raw.get("board_vendor")) or usable(dd_board.get("manufacturer"))
    board_serial = usable(sysfs_raw.get("board_serial")) or usable(dd_board.get("serial"))
    bios_vendor = usable(sysfs_raw.get("bios_vendor")) or usable(dd_bios.get("vendor"))
    bios_version = usable(sysfs_raw.get("bios_version")) or usable(dd_bios.get("version"))
    bios_date = usable(sysfs_raw.get("bios_date")) or usable(dd_bios.get("release_date"))
    chassis_type = usable(dd_chassis.get("type")) or usable(sysfs_raw.get("chassis_type"))
    chassis_serial = usable(dd_chassis.get("serial")) or usable(sysfs_raw.get("chassis_serial"))
    chassis_asset = usable(dd_chassis.get("asset_tag")) or usable(sysfs_raw.get("chassis_asset_tag"))
    asset_tag = manual["asset_tag"] or chassis_asset
    serial = manual["serial"] or serial_auto
    serial_source = "手工登记" if manual["serial"] else ("DMI" if serial_auto else "")
    asset_tag_source = "手工登记" if manual["asset_tag"] else ("DMI/机箱" if chassis_asset else "")

    # 4) CPU 型号与拓扑
    lscpu_out = run("hw_lscpu", "LC_ALL=C lscpu 2>/dev/null || true", tmo=12)
    cpu_inv = parse_lscpu(lscpu_out)
    if not cpu_inv:
        cpu_inv = parse_cpuinfo(run("hw_cpuinfo", "cat /proc/cpuinfo 2>/dev/null || true", tmo=15))
    if "lscpu" not in tools and not cpu_inv:
        note("未安装 lscpu 且无法读取 /proc/cpuinfo，CPU 型号未采集")

    # 5) 内存条
    mem_modules = parse_memory_modules(dmi.get("memory_devices") or [])
    mem_inv: dict[str, Any] = {"total_mb": (base_memory or {}).get("mem_total_mb"),
                               "slots_total": mem_modules["slots_total"],
                               "slots_used": mem_modules["slots_used"],
                               "modules": mem_modules["modules"]}
    if dmi.get("memory_devices") and not mem_modules["modules"] and virt["is_virtual"]:
        note("检测到虚拟化环境，DMI 未提供物理内存条（DIMM）明细，仅展示总内存")
    elif not dmi.get("memory_devices") and not virt["is_virtual"] and "dmidecode" in tools:
        note("未能读取内存条（DIMM）槽位信息（通常需要 root/免密 sudo 运行 dmidecode）")

    # 6) 块设备
    disks: list[dict[str, Any]] = []
    if "lsblk" in tools:
        disks = parse_lsblk_json(run("hw_lsblk", "lsblk -J -b -o NAME,KNAME,PATH,TYPE,SIZE,MODEL,SERIAL,ROTA,TRAN,VENDOR,REV 2>/dev/null || true", tmo=15))
        if not disks:
            disks = parse_lsblk_pairs(run("hw_lsblk_pairs", "lsblk -P -b -d -o NAME,KNAME,PATH,TYPE,SIZE,MODEL,SERIAL,ROTA,TRAN,VENDOR,REV 2>/dev/null || true", tmo=15))
    if "nvme" in tools:
        nvme_out = run("hw_nvme", "nvme list -o json 2>/dev/null || true", tmo=15)
        nvme_infos = parse_nvme_json(nvme_out)
        if nvme_infos:
            by_path = {d.get("path"): d for d in disks}
            for info in nvme_infos:
                target = by_path.get(info.get("path"))
                if target:
                    if not target.get("model") and info.get("model"):
                        target["model"] = info["model"]
                    if not target.get("serial") and info.get("serial"):
                        target["serial"] = info["serial"]
                    if info.get("firmware"):
                        target["rev"] = info["firmware"]
                    if not target.get("size_gb") and info.get("size_gb"):
                        target["size_gb"] = info["size_gb"]
                elif info.get("path"):
                    disks.append({
                        "name": info["path"].split("/")[-1], "path": info["path"],
                        "size_bytes": int((info.get("size_gb") or 0) * 1024**3),
                        "size_gb": info.get("size_gb"), "model": info.get("model", ""), "vendor": "",
                        "serial": info.get("serial", ""), "rev": info.get("firmware", ""),
                        "rota": False, "tran": "nvme", "media": "NVMe SSD", "virtual": False,
                    })
    if not disks:
        note("未获取到物理磁盘/块设备清单（lsblk 不可用或无权限）")
    if virt["is_virtual"]:
        for d in disks:
            d["virtual"] = True
            if not d.get("media") or d.get("media") in ("HDD", "SSD/闪存", "NVMe SSD"):
                # 虚拟机中看到的是虚拟磁盘；保留介质类型备注
                d["virtual_disk"] = True
    elif all(d.get("virtual") for d in disks) and disks:
        pass

    # 7) PCI 设备（网卡、GPU、RAID 控制器）+ 网卡
    pci_devices: list[dict[str, Any]] = []
    if "lspci" in tools:
        pci_devices = parse_lspci_nnk(run("hw_lspci", "lspci -nnk 2>/dev/null || true", tmo=15))
    else:
        note("未安装 lspci，网卡/GPU 的 PCI 型号与驱动信息可能不完整")
    nic_sysfs = _parse_nic_sysfs(run("hw_nics", NIC_SYSFS_CMD, tmo=timeout)) if "ethtool" in tools or True else []
    if not nic_sysfs and "lspci" in tools:
        pass
    nics = build_nics(nic_sysfs, pci_devices, base_interfaces)
    nv_pci = [d for d in pci_devices if d.get("class_id") in ("0200", "0280")]
    for d in nv_pci:
        if not any(n.get("pci") and _pci_key(n["pci"]) == d.get("pci_key") for n in nics):
            nics.append({
                "name": "", "pci": d.get("pci", ""), "model": d.get("description", ""),
                "vendor_device": d.get("vendor_device", ""), "driver": d.get("driver", ""),
                "driver_version": "", "firmware": "", "bus_info": "", "speed_mbps": None,
                "duplex": "", "link_detected": "", "mac": "", "state": "", "ipv4": [], "mtu": None,
                "virtual": any(h in d.get("description", "").lower() for h in _VIRTUAL_NIC_HINTS),
                "note": "未找到对应网络接口（可能未加载驱动或为未启用网卡）",
            })
    if not nics:
        note("未采集到网卡清单（/sys/class/net 无可用接口或权限不足）")

    # 8) GPU
    smi_gpus: list[dict[str, Any]] = []
    if "nvidia-smi" in tools:
        smi_out = run(
            "hw_nvidia_smi",
            "nvidia-smi --query-gpu=index,name,serial,uuid,memory.total,memory.used,driver_version,"
            "vbios_version,pci.bus_id,temperature.gpu,utilization.gpu,power.draw --format=csv,noheader,nounits 2>/dev/null || true",
            tmo=20,
        )
        smi_gpus = parse_nvidia_smi(smi_out)
    gpus = build_gpus(smi_gpus, pci_devices)
    if not gpus:
        if virt["is_virtual"]:
            note("检测到虚拟化环境，未发现直通 GPU 或 nvidia-smi 不可用")
        else:
            note("未发现 GPU 卡（lspci 未识别到 VGA/3D/Display 设备或 lspci 不可用）")
    elif not smi_gpus and "nvidia-smi" not in tools and any("nvidia" in str(g.get("model", "")).lower() for g in gpus):
        note("检测到 NVIDIA GPU，但未安装 nvidia-smi，仅采集到 PCI 型号（显存/SN/温度未采集）")

    # 9) RAID / 存储控制器
    raid: dict[str, Any] = {"controllers": [], "logical_drives": [], "physical_drives": [], "tools": []}
    raid_tools_used: list[str] = []

    def add_tool_result(tool_key: str, parsed: dict[str, Any]) -> None:
        ctrls = parsed.get("controllers") or []
        lds = parsed.get("logical_drives") or []
        pds = parsed.get("physical_drives") or []
        if ctrls or lds or pds:
            raid["controllers"].extend(ctrls)
            raid["logical_drives"].extend(lds)
            raid["physical_drives"].extend(pds)
            if tool_key not in raid_tools_used:
                raid_tools_used.append(tool_key)

    storcli_key = next((k for k in ("storcli64", "storcli", "perccli64", "perccli") if k in tools), "")
    if storcli_key:
        exe = storcli_key
        ctrl_out = run("hw_raid_storcli_ctrl", root_prefix + f"{exe} /call show 2>/dev/null || true", tmo=max(timeout, 25))
        vd_out = run("hw_raid_storcli_vd", root_prefix + f"{exe} /call/vall show 2>/dev/null || true", tmo=max(timeout, 25))
        pd_out = run("hw_raid_storcli_pd", root_prefix + f"{exe} /call/eall/sall show 2>/dev/null || true", tmo=max(timeout, 25))
        parsed = {"controllers": parse_storcli_controllers(ctrl_out),
                  "logical_drives": parse_storcli_vds(vd_out), "physical_drives": parse_storcli_pds(pd_out)}
        add_tool_result("storcli/perccli", parsed)
        if not any(parsed.values()):
            note("检测到 storcli/perccli，但未读取到 RAID 信息（可能需要 root 权限或设备不支持）")
    elif any(k in tools for k in ("ssacli", "hpssacli", "hpacucli")):
        exe = next(k for k in ("ssacli", "hpssacli", "hpacucli") if k in tools)
        ss_out = run("hw_raid_ssacli", root_prefix + f"{exe} ctrl all show config detail 2>/dev/null || true", tmo=max(timeout + 15, 40))
        parsed = parse_ssacli_detail(ss_out)
        add_tool_result(exe, parsed)
        if not any(parsed.values()):
            note(f"检测到 {exe}，但未读取到阵列/磁盘信息（可能需要 root 权限或控制器不兼容）")
    elif any(k in tools for k in ("MegaCli64", "megacli")):
        exe = next(k for k in ("MegaCli64", "megacli") if k in tools)
        adp_out = run("hw_raid_megacli_ctrl", root_prefix + f"{exe} -AdpAllInfo -aALL 2>/dev/null || true", tmo=max(timeout, 25))
        ld_out = run("hw_raid_megacli_ld", root_prefix + f"{exe} -LDInfo -Lall -aALL 2>/dev/null || true", tmo=max(timeout, 25))
        pd_out = run("hw_raid_megacli_pd", root_prefix + f"{exe} -PDList -aALL 2>/dev/null || true", tmo=max(timeout, 25))
        parsed = {"controllers": parse_megacli_adp(adp_out),
                  "logical_drives": parse_megacli_vds(ld_out), "physical_drives": parse_megacli_pds(pd_out)}
        add_tool_result("megacli", parsed)
        if not any(parsed.values()):
            note(f"检测到 {exe}，但未读取到 RAID 信息（可能需要 root 权限或设备不支持）")
    elif "arcconf" in tools:
        arc_out = run("hw_raid_arcconf", root_prefix + "arcconf getconfig 1 2>/dev/null || true", tmo=max(timeout + 15, 40))
        parsed = parse_arcconf_config(arc_out)
        add_tool_result("arcconf", parsed)
        if not any(parsed.values()):
            note("检测到 arcconf，但未读取到 RAID 信息（可能需要 root 权限或未安装 Adaptec 控制器）")

    if "mdadm" in tools:
        md_out = run("hw_raid_mdadm", (
            "for d in /dev/md*; do [ -b \"$d\" ] || continue; echo \"@@MD $d@@\"; mdadm --detail \"$d\" 2>/dev/null || true; done"
        ), tmo=max(timeout, 25))
        md_arrays = parse_mdadm_detail(md_out)
        if md_arrays:
            raid["logical_drives"].extend(md_arrays)
            if "mdadm" not in raid_tools_used:
                raid_tools_used.append("mdadm")
            if not any("mdadm" in str(c.get("source", "")) for c in raid["controllers"]):
                raid["controllers"].append({"index": len(raid["controllers"]), "model": "Linux mdadm 软件 RAID",
                                            "serial": "", "firmware": "", "status": "已启用", "source": "mdadm"})

    # 未找到厂商工具时，用 lspci 的存储控制器信息兜底
    storage_pci = [d for d in pci_devices if d.get("class_id") in _STORAGE_CLASS_IDS]
    if not raid["controllers"] and storage_pci:
        for d in storage_pci:
            raid["controllers"].append({"index": len(raid["controllers"]), "model": d.get("description", ""),
                                        "serial": "", "firmware": "", "status": "", "pci": d.get("pci", ""),
                                        "driver": d.get("driver", ""), "source": "lspci"})
    if not raid["controllers"] and not raid["logical_drives"] and not raid["physical_drives"]:
        if storage_pci:
            note("未发现 RAID/存储管理工具（storcli/perccli/ssacli/megacli/arcconf/mdadm），无法读取 RAID 级别与物理盘槽位；已通过 PCI 识别到存储控制器型号")
        elif not virt["is_virtual"]:
            note("未发现 RAID 控制器/阵列（未安装 storcli/perccli/ssacli/megacli/arcconf/mdadm，或该机为直连磁盘/软 RAID）")
    raid["tools"] = raid_tools_used

    # 10) BMC / 带外地址
    bmc: dict[str, Any] = {"available": False, "ip": "", "netmask": "", "gateway": "", "mac": "",
                           "vendor": "", "firmware": "", "source": "", "note": ""}
    if "ipmitool" in tools:
        mc_out = run("hw_bmc_mc", root_prefix + "ipmitool mc info 2>/dev/null || true", tmo=15)
        lan_out = run("hw_bmc_lan", root_prefix + "ipmitool lan print 1 2>/dev/null || ipmitool lan print 2>/dev/null || true", tmo=15)
        mc = parse_ipmi_mc(mc_out)
        lan = parse_ipmi_lan(lan_out)
        if mc or lan.get("ip"):
            bmc.update(mc)
            bmc.update(lan)
            bmc["available"] = True
            bmc["source"] = "IPMI/ipmitool"
        else:
            bmc["note"] = "ipmitool 未返回 BMC 信息（可能未启用 IPMI、非 root/无本地 IPMI 设备）"
            note("未读取到 BMC/带外地址：" + bmc["note"] + "；可在资产信息中手工填写带外地址")
    elif "racadm" in tools:
        nic_out = run("hw_bmc_racadm", root_prefix + "racadm getniccfg 2>/dev/null || true", tmo=15)
        lan = parse_racadm_niccfg(nic_out)
        if lan.get("ip"):
            bmc.update(lan)
            bmc["available"] = True
            bmc["source"] = "iDRAC racadm"
        else:
            bmc["note"] = "racadm 未返回 iDRAC 网络配置（可能需要 root 权限或本机无 iDRAC）"
            note("未读取到 iDRAC 带外地址：" + bmc["note"] + "；可在资产信息中手工填写带外地址")
    else:
        bmc["note"] = "未发现 ipmitool/racadm 命令"
        if not virt["is_virtual"]:
            note("未发现 ipmitool/racadm，无法自动读取 BMC/带外地址；可在资产信息中手工填写带外地址")
        else:
            note("虚拟机不适用 BMC/带外地址；可在资产信息中手工登记管理地址")
    if dmi.get("ipmi"):
        bmc["ipmi_device"] = dmi["ipmi"]
        if dmi["ipmi"].get("bmc_firmware_revision") and not bmc.get("firmware"):
            bmc["firmware"] = dmi["ipmi"]["bmc_firmware_revision"]

    oob_auto = bmc.get("ip") or ""
    oob_address = manual["oob_address"] or oob_auto
    oob_source = "手工登记" if manual["oob_address"] else (bmc.get("source") or ("手动" if oob_auto else ""))

    asset = {
        "type": virt["type"], "type_label": virt["type_label"], "platform": virt["platform"],
        "detect_virt": virt.get("detect_virt", ""), "brand": brand, "model": model,
        "serial": serial, "serial_source": serial_source, "serial_auto": serial_auto,
        "uuid": uuid, "asset_tag": asset_tag, "asset_tag_source": asset_tag_source,
        "board_manufacturer": board_vendor, "board_model": board_model, "board_serial": board_serial,
        "bios_vendor": bios_vendor, "bios_version": bios_version, "bios_date": bios_date,
        "chassis_type": chassis_type, "chassis_serial": chassis_serial, "sku": usable(dd_sys.get("sku")),
        "family": usable(dd_sys.get("family")),
        "oob_address": oob_address, "oob_source": oob_source, "oob_auto": oob_auto,
        "manual_asset_tag": manual["asset_tag"], "manual_serial": manual["serial"],
        "manual_oob_address": manual["oob_address"],
    }

    hardware = {
        "kind": "linux", "asset": asset, "cpu": cpu_inv, "memory": mem_inv,
        "disks": disks, "raid": raid, "nics": nics, "gpus": gpus, "bmc": bmc,
        "notes": list(dict.fromkeys(notes)),
    }
    return hardware, raw


# 网卡 sysfs + ethtool 只读采集脚本（单次 SSH 执行）
NIC_SYSFS_CMD = (
    "for i in /sys/class/net/*; do n=${i##*/}; [ \"$n\" = \"lo\" ] && continue; "
    "echo \"@@NIC $n@@\"; "
    "echo \"address=$(cat \"$i/address\" 2>/dev/null)\"; "
    "echo \"operstate=$(cat \"$i/operstate\" 2>/dev/null)\"; "
    "echo \"mtu=$(cat \"$i/mtu\" 2>/dev/null)\"; "
    "echo \"speed=$(cat \"$i/speed\" 2>/dev/null)\"; "
    "p=$(readlink -f \"$i/device\" 2>/dev/null); echo \"pci=${p##*/}\"; "
    "d=$(readlink -f \"$i/device/driver\" 2>/dev/null); echo \"driver=${d##*/}\"; "
    "echo \"vendor=$(cat \"$i/device/vendor\" 2>/dev/null)\"; "
    "echo \"device=$(cat \"$i/device/device\" 2>/dev/null)\"; "
    "if command -v ethtool >/dev/null 2>&1; then "
    "ethtool -i \"$n\" 2>/dev/null | sed 's/^/ethtool_i./'; "
    "ethtool \"$n\" 2>/dev/null | grep -E 'Speed:|Duplex:|Link detected:' | tr -d ' ' | sed 's/^/ethtool./'; "
    "fi; done"
)
