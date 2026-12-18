# -*- coding: utf-8 -*-
"""生成 Windows 安装包（MSI，当前用户安装，无需管理员权限）。

用法（在项目目录下，先执行 build_exe.py 生成 onedir 便携目录）：
    python build_msi.py
    python build_msi.py --dir dist/NetInspect-0.3.8-windows-x64
    python build_msi.py --dir dist/NetInspect-0.3.8-windows-x86

说明：
- 使用 Python 3.12 标准库 msilib 直接生成 MSI（Python 3.13 起移除 msilib，
  因此打包 MSI 请使用 Python 3.12 或更早版本；只使用 exe/msi 的用户无需 Python）。
- 根据目录中 exe 的 PE 头自动识别 32/64 位，生成对应的 x86 / x64 安装包（两者 ProductCode、
  UpgradeCode、安装目录均独立，可分别安装，互不覆盖）。
- 安装包把 onedir 目录（NetInspect <版本>.exe + _internal/ 全部运行时文件）直接安装到本机，
  启动时无需解压到临时目录，启动速度与便携目录版一致（约 0.3~0.8 秒）。
- 产品名/快捷方式：NetInspect 0.3.8（32 位为 NetInspect 0.3.8 (32 位)）；
  安装位置：%LOCALAPPDATA%\\Programs\\NetInspect 0.3.8（32 位为 NetInspect 0.3.8 (x86)）；
  发行者/联系信息/版权均写入作者 k1nga7 与 GitHub 仓库链接。
- 自动创建开始菜单与桌面快捷方式，可在“设置 -> 应用”或 msiexec /x 中卸载。
- 仅打包程序文件，不包含源码、.env、本地覆盖层、data、reports 或任何凭据。
- Python 解释器、依赖库与 Tcl/Tk 均已内置在安装目录中，用户无需安装 Python 或 requirements.txt。
"""
from __future__ import annotations

import argparse
import re
import struct
import sys
import uuid
import warnings
from pathlib import Path

warnings.simplefilter("ignore", DeprecationWarning)  # msilib 在 Python 3.12 中的弃用提示
try:
    import msilib
    from msilib import schema
except ImportError as exc:  # pragma: no cover
    raise SystemExit("当前 Python 版本不包含 msilib，请使用 Python 3.12 生成 MSI。") from exc

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from netinspect import (  # noqa: E402
    APP_AUTHOR,
    APP_NAME,
    GITHUB_RELEASES_URL,
    GITHUB_REPO_URL,
    TAGLINE,
    __version__,
)

MANUFACTURER = APP_AUTHOR  # 发行者/作者：k1nga7
UPGRADE_BASE = "{8F3C2A71-6B4D-4E9A-9C2F-1A7D5E3B9C40}"
APP_TITLE = f"{APP_NAME} {__version__}"  # 例如 NetInspect 0.3.8
EXE_NAME = f"{APP_TITLE}.exe"            # 例如 NetInspect 0.3.8.exe
RELEASE_PREFIX = APP_NAME                # 发布产物前缀 NetInspect
_SHORT_OK = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'()-@^_`{}~")


def _guid(name: str) -> str:
    value = uuid.uuid5(uuid.UUID(UPGRADE_BASE.strip("{}")), name)
    return "{" + str(value).upper() + "}"


def _pe_arch(exe_path: Path) -> str:
    """读取 PE 头判断 exe 架构：x64 或 x86。"""
    with exe_path.open("rb") as fh:
        head = fh.read(0x40)
        if len(head) < 0x40 or head[:2] != b"MZ":
            raise SystemExit(f"不是有效的 Windows 可执行文件：{exe_path}")
        pe_off = struct.unpack_from("<I", head, 0x3C)[0]
        fh.seek(pe_off)
        pe = fh.read(6)
    if len(pe) < 6 or pe[:4] != b"PE\x00\x00":
        raise SystemExit(f"不是有效的 PE 文件：{exe_path}")
    machine = struct.unpack_from("<H", pe, 4)[0]
    if machine == 0x8664:
        return "x64"
    if machine == 0x014C:
        return "x86"
    raise SystemExit(f"未知的 PE 架构 0x{machine:04X}：{exe_path}")


def release_dir_name(arch: str) -> str:
    return f"{RELEASE_PREFIX}-{__version__}-windows-{arch}"


def release_msi_name(arch: str) -> str:
    return f"{RELEASE_PREFIX}-{__version__}-windows-{arch}.msi"


def _is_valid_83(name: str) -> bool:
    if not name or name in (".", "..") or name.startswith("."):
        return False
    if any(ord(ch) > 127 or ch == " " for ch in name):
        return False
    parts = name.split(".")
    if len(parts) > 2:
        return False
    base = parts[0]
    ext = parts[1] if len(parts) == 2 else ""
    if not base or len(base) > 8 or len(ext) > 3:
        return False
    return all(ch in _SHORT_OK for ch in base + ext)


def _file_short_name(index: int, name: str) -> str:
    ext = ""
    if "." in name:
        ext = re.sub(r"[^A-Za-z0-9]", "", name.rsplit(".", 1)[1])[:3].upper()
    return f"F{index:04d}.{ext}" if ext else f"F{index:04d}"


def _dir_default(index: int, name: str) -> str:
    if _is_valid_83(name):
        return name
    return f"D{index:04d}~1|{name}"


def build_msi(app_dir: Path, out_path: Path) -> Path:
    exe_path = app_dir / EXE_NAME
    if not app_dir.is_dir() or not exe_path.is_file():
        raise SystemExit(f"找不到目录版程序：{app_dir}（需包含 {EXE_NAME}，请先运行 python build_exe.py）")
    arch = _pe_arch(exe_path)
    is_x64 = arch == "x64"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        out_path.unlink()

    product_name = APP_TITLE if is_x64 else f"{APP_TITLE} (32 位)"
    upgrade_code = _guid(f"upgrade-code-{arch}")
    product_code = _guid(f"{APP_NAME}-{__version__}-{arch}")
    install_dir_default = f"NETINS~1|{APP_TITLE}" if is_x64 else f"NETINS~2|{APP_TITLE} (x86)"
    component_attrs = 256 if is_x64 else 0  # msidbComponentAttributes64bit

    # 收集目录与文件
    rel_dirs: list[tuple[str, ...]] = [()]
    for p in sorted(app_dir.rglob("*")):
        if p.is_dir():
            rel_dirs.append(p.relative_to(app_dir).parts)
    rel_dirs = sorted(set(rel_dirs), key=lambda t: (len(t), t))
    dir_key_map: dict[tuple[str, ...], str] = {(): "INSTALLDIR"}
    dir_rows: list[tuple] = []
    dir_counter = 0
    for rel in rel_dirs[1:]:
        dir_counter += 1
        key = f"DIR{dir_counter:04d}"
        dir_key_map[rel] = key
        dir_rows.append((key, dir_key_map[rel[:-1]], _dir_default(dir_counter, rel[-1])))

    dir_files: dict[tuple[str, ...], list[Path]] = {}
    for p in sorted(app_dir.rglob("*")):
        if p.is_file():
            dir_files.setdefault(p.relative_to(app_dir).parts[:-1], []).append(p)

    component_rows: list[tuple] = []
    feature_component_rows: list[tuple] = []
    file_rows: list[tuple] = []
    cab_entries: list[tuple[Path, str]] = []
    comp_counter = 0
    file_counter = 0
    main_comp_key = None
    for rel in rel_dirs:
        files = dir_files.get(rel) or []
        if not files:
            continue
        comp_counter += 1
        comp_key = f"CMP{comp_counter:04d}"
        if rel == ():
            main_comp_key = comp_key
        comp_guid = _guid(f"component-{arch}-{'/'.join(rel) or 'root'}")
        # 先生成该目录下的文件行，KeyPath 取第一个文件
        first_file_key = None
        for p in files:
            file_counter += 1
            file_key = f"FIL{file_counter:04d}"
            if first_file_key is None:
                first_file_key = file_key
            short = _file_short_name(file_counter, p.name)
            file_name = p.name if _is_valid_83(p.name) else f"{short}|{p.name}"
            file_rows.append((file_key, comp_key, file_name, p.stat().st_size, None, None, 512, file_counter))
            cab_entries.append((p, file_key))
        component_rows.append((comp_key, comp_guid, dir_key_map[rel], component_attrs, None, first_file_key))
        feature_component_rows.append(("MainFeature", comp_key))

    db = msilib.init_database(
        str(out_path), schema, product_name, product_code, __version__, MANUFACTURER
    )
    try:
        # 中文（简体）代码页 936；摘要模板按目标 exe 架构设置（x64 / Intel）
        try:
            si = db.GetSummaryInformation(20)
            si.SetProperty(msilib.PID_CODEPAGE, 936)
            si.SetProperty(msilib.PID_TEMPLATE, "x64;1033" if is_x64 else "Intel;1033")
            si.SetProperty(msilib.PID_SUBJECT, product_name)
            si.SetProperty(msilib.PID_AUTHOR, MANUFACTURER)
            si.SetProperty(msilib.PID_COMMENTS, f"{APP_TITLE} · {TAGLINE}")
            si.Persist()
            db.Commit()
        except Exception:
            pass
        try:
            view = db.OpenView("UPDATE `Property` SET `Value`='2052' WHERE `Property`='ProductLanguage'")
            view.Execute(None)
            view.Close()
            db.Commit()
        except Exception:
            pass
        # 当前用户安装（无需管理员权限），同时写入“应用和功能”信息
        # ProductLanguage 由 init_database 预先写入，重复插入会主键冲突
        msilib.add_data(db, "Property", [
            ("UpgradeCode", upgrade_code),
            ("ARPNOMODIFY", "1"),
            ("ARPNOREPAIR", "1"),
            ("ARPCONTACT", f"{MANUFACTURER} ({GITHUB_REPO_URL})"),
            ("ARPCOMMENTS", f"{APP_TITLE} · {TAGLINE} · 作者：{APP_AUTHOR}"),
            ("ARPHELPLINK", GITHUB_REPO_URL),
            ("ARPURLINFOABOUT", GITHUB_REPO_URL),
            ("ARPURLUPDATEINFO", GITHUB_RELEASES_URL),
            ("DisplayIcon", f"[INSTALLDIR]{EXE_NAME},0"),
            ("MSIINSTALLPERUSER", "1"),
            ("SecureCustomProperties", "OLDERVERSION;NEWERVERSION"),
        ])

        # 目录表
        msilib.add_data(db, "Directory", [
            ("TARGETDIR", None, "SourceDir"),
            ("LocalAppDataFolder", "TARGETDIR", "."),
            ("Programs", "LocalAppDataFolder", "Programs"),
            ("INSTALLDIR", "Programs", install_dir_default),
            ("ProgramMenuFolder", "TARGETDIR", "."),
            ("DesktopFolder", "TARGETDIR", "."),
        ] + dir_rows)

        # 组件 / 文件 / 特性
        msilib.add_data(db, "Component", component_rows)
        msilib.add_data(db, "Feature", [
            ("MainFeature", None, product_name, "网络设备/服务器 · 只读巡检图形界面", 1, 1, "INSTALLDIR", 8),
        ])
        msilib.add_data(db, "FeatureComponents", feature_component_rows)
        msilib.add_data(db, "File", file_rows)

        # 开始菜单与桌面快捷方式（Shortcut.Component_ 需指向主 exe 所在组件）
        msilib.add_data(db, "Shortcut", [
            ("StartMenuShortcut", "ProgramMenuFolder", product_name, main_comp_key,
             f"[INSTALLDIR]{EXE_NAME}", "", "网络设备/服务器 · 只读巡检", None, None, None, 1, "INSTALLDIR"),
            ("DesktopShortcut", "DesktopFolder", product_name, main_comp_key,
             f"[INSTALLDIR]{EXE_NAME}", "", "网络设备/服务器 · 只读巡检", None, None, None, 1, "INSTALLDIR"),
        ])

        # 升级与降级检测
        msilib.add_data(db, "Upgrade", [
            (upgrade_code, "0.0.0", __version__, "", 257, None, "OLDERVERSION"),
            (upgrade_code, __version__, None, "", 258, None, "NEWERVERSION"),
        ])
        msilib.add_data(db, "LaunchCondition", [
            ("Installed OR (VersionNT >= 601)", "需要 Windows 7 或更高版本。"),
            ("NOT NEWERVERSION", f"已安装相同或更高版本的 {APP_NAME}，请先在“应用和功能”中卸载后再安装。"),
        ])

        # 标准执行序列
        msilib.add_data(db, "InstallExecuteSequence", [
            ("LaunchConditions", None, 100),
            ("FindRelatedProducts", None, 200),
            ("ValidateProductID", None, 700),
            ("CostInitialize", None, 800),
            ("FileCost", None, 900),
            ("CostFinalize", None, 1000),
            ("MigrateFeatureStates", None, 1200),
            ("InstallValidate", None, 1400),
            ("InstallInitialize", None, 1500),
            ("ProcessComponents", None, 1600),
            ("UnpublishFeatures", None, 1800),
            ("RemoveShortcuts", None, 3200),
            ("RemoveFiles", None, 3500),
            ("RemoveFolders", None, 3600),
            ("CreateFolders", None, 3700),
            ("InstallFiles", None, 4000),
            ("CreateShortcuts", None, 4500),
            ("RegisterUser", None, 6000),
            ("RegisterProduct", None, 6100),
            ("PublishFeatures", None, 6300),
            ("PublishProduct", None, 6400),
            ("InstallFinalize", None, 6600),
            ("RemoveExistingProducts", "OLDERVERSION", 6700),
        ])
        msilib.add_data(db, "InstallUISequence", [
            ("LaunchConditions", None, 100),
            ("FindRelatedProducts", None, 200),
            ("ValidateProductID", None, 700),
            ("CostInitialize", None, 800),
            ("FileCost", None, 900),
            ("CostFinalize", None, 1000),
            ("MigrateFeatureStates", None, 1200),
            ("ExecuteAction", None, 1300),
        ])
        msilib.add_data(db, "AdminExecuteSequence", [
            ("CostInitialize", None, 800),
            ("FileCost", None, 900),
            ("CostFinalize", None, 1000),
            ("InstallValidate", None, 1400),
            ("InstallInitialize", None, 1500),
            ("InstallAdminPackage", None, 3900),
            ("InstallFiles", None, 4000),
            ("InstallFinalize", None, 6600),
        ])
        msilib.add_data(db, "AdminUISequence", [
            ("CostInitialize", None, 800),
            ("FileCost", None, 900),
            ("CostFinalize", None, 1000),
            ("ExecuteAction", None, 1300),
        ])
        msilib.add_data(db, "AdvtExecuteSequence", [
            ("CostInitialize", None, 800),
            ("CostFinalize", None, 1000),
            ("InstallInitialize", None, 1500),
            ("InstallValidate", None, 1400),
            ("CreateShortcuts", None, 4500),
            ("PublishFeatures", None, 6300),
            ("PublishProduct", None, 6400),
            ("InstallFinalize", None, 6600),
        ])

        # 把所有程序文件压缩进内嵌 CAB
        cab = msilib.CAB("netinspect.cab")
        for full, file_key in cab_entries:
            cab.append(str(full), file_key, file_key)
        cab.commit(db)
        db.Commit()
    except Exception:
        try:
            db.Close()
        except Exception:
            pass
        try:
            out_path.unlink()
        except OSError:
            pass
        raise

    # 摘要信息（部分 Windows Installer 版本依赖 ANSI 代码页，失败时忽略）
    try:
        db2 = msilib.OpenDatabase(str(out_path), msilib.MSIDBOPEN_TRANSACT)
        si = db2.GetSummaryInformation(20)
        si.SetProperty(msilib.PID_TITLE, "Installation Database")
        si.SetProperty(msilib.PID_SUBJECT, product_name)
        si.SetProperty(msilib.PID_AUTHOR, MANUFACTURER)
        si.SetProperty(msilib.PID_COMMENTS, f"{APP_TITLE} · {TAGLINE} · {GITHUB_REPO_URL}")
        si.Persist()
        db2.Commit()
    except Exception:
        pass
    print(f"MSI 内容：目录 {len(rel_dirs)} 个、组件 {len(component_rows)} 个、文件 {len(file_rows)} 个")
    return out_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"生成 {APP_TITLE} Windows 安装包 (MSI，目录版)")
    parser.add_argument(
        "--dir",
        default=str(ROOT / "dist" / release_dir_name("x64")),
        help="build_exe.py 生成的目录版路径（默认 dist/NetInspect-<版本>-windows-x64）",
    )
    parser.add_argument("--out", default="", help="输出 MSI 路径（默认 dist/NetInspect-<版本>-windows-<架构>.msi）")
    args = parser.parse_args(argv)
    app_dir = Path(args.dir)
    exe_path = app_dir / EXE_NAME
    if not exe_path.is_file():
        raise SystemExit(f"找不到目录版程序：{exe_path}（请先运行 build_exe.py 生成对应架构的目录版）")
    arch = _pe_arch(exe_path)
    out_path = Path(args.out) if args.out else ROOT / "dist" / release_msi_name(arch)
    out = build_msi(app_dir, out_path)
    print(f"MSI 已生成（Windows {arch}）：{out}（{out.stat().st_size / 1024 / 1024:.1f} MB）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
