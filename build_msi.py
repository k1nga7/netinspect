# -*- coding: utf-8 -*-
"""生成 Windows 安装包（MSI，当前用户安装，无需管理员权限）。

用法（在项目目录下，先执行 build_exe.py 生成 exe）：
    python build_msi.py
    python build_msi.py --exe dist/netinspect-0.3.2-windows-x86.exe
    python build_msi.py --exe dist/netinspect-0.3.2-windows-x64.exe --out dist/xxx.msi

说明：
- 使用 Python 3.12 标准库 msilib 直接生成 MSI（Python 3.13 起移除 msilib，
  因此打包 MSI 请使用 Python 3.12 或更早版本；只使用 exe 的用户无需 Python）。
- 根据 exe 的 PE 头自动识别 32/64 位，生成对应的 x86 / x64 安装包（两者 ProductCode、
  UpgradeCode、安装目录均独立，可分别安装，互不覆盖）。
- 安装位置：%LOCALAPPDATA%\\Programs\\网络巡检工具（32 位为 网络巡检工具 (x86)）
- 自动创建开始菜单与桌面快捷方式，可在“设置 -> 应用”或 msiexec /x 中卸载。
- 仅打包 exe，不包含源码、.env、本地覆盖层、data、reports 或任何凭据。
- MSI 仅封装 exe：Python 解释器、依赖库与 Tcl/Tk 均已内置在 exe 中，用户无需安装
  Python 或 requirements.txt。
"""
from __future__ import annotations

import argparse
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
from netinspect import APP_NAME, TAGLINE, __version__  # noqa: E402

MANUFACTURER = "King7"
UPGRADE_BASE = "{8F3C2A71-6B4D-4E9A-9C2F-1A7D5E3B9C40}"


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


def release_msi_name(arch: str) -> str:
    return f"netinspect-{__version__}-windows-{arch}.msi"


def build_msi(exe_path: Path, out_path: Path) -> Path:
    if not exe_path.is_file():
        raise SystemExit(f"找不到可执行程序：{exe_path}（请先运行 python build_exe.py）")
    arch = _pe_arch(exe_path)
    is_x64 = arch == "x64"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        out_path.unlink()

    product_name = APP_NAME if is_x64 else f"{APP_NAME} (32 位)"
    upgrade_code = _guid(f"upgrade-code-{arch}")
    product_code = _guid(f"{APP_NAME}-{__version__}-{arch}")
    component_guid = _guid(f"main-exe-component-{arch}")
    install_dir_default = "NETINS~1|网络巡检工具" if is_x64 else "NETINS~2|网络巡检工具 (x86)"
    exe_short = "NETINS~1.EXE" if is_x64 else "NETINS~2.EXE"
    # 安装到目标目录时统一命名为“网络巡检工具.exe”，不带上游发布文件名里的版本号/架构后缀
    installed_exe_name = f"{APP_NAME}.exe"
    component_attrs = 256 if is_x64 else 0  # msidbComponentAttributes64bit
    exe_size = exe_path.stat().st_size

    db = msilib.init_database(
        str(out_path), schema, product_name, product_code, __version__, MANUFACTURER
    )
    try:
        # 中文（简体）代码页 936：msilib 默认按 1252 写入，中文字符会损坏或报 UnicodeDecodeError；
        # 摘要模板按目标 exe 架构设置（x64 / Intel），不能只依赖当前运行 build_msi.py 的 Python 架构
        try:
            si = db.GetSummaryInformation(20)
            si.SetProperty(msilib.PID_CODEPAGE, 936)
            si.SetProperty(msilib.PID_TEMPLATE, "x64;1033" if is_x64 else "Intel;1033")
            si.SetProperty(msilib.PID_SUBJECT, product_name)
            si.SetProperty(msilib.PID_AUTHOR, MANUFACTURER)
            si.SetProperty(msilib.PID_COMMENTS, TAGLINE)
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
        # 注意：ProductLanguage 由 init_database 预先写入，重复插入会主键冲突
        msilib.add_data(db, "Property", [
            ("UpgradeCode", upgrade_code),
            ("ARPNOMODIFY", "1"),
            ("ARPNOREPAIR", "1"),
            ("ARPCONTACT", MANUFACTURER),
            ("ARPCOMMENTS", TAGLINE),
            ("MSIINSTALLPERUSER", "1"),
            ("SecureCustomProperties", "OLDERVERSION;NEWERVERSION"),
        ])

        # 目录：%LOCALAPPDATA%\Programs\网络巡检工具（32 位单独使用 网络巡检工具 (x86)）
        msilib.add_data(db, "Directory", [
            ("TARGETDIR", None, "SourceDir"),
            ("LocalAppDataFolder", "TARGETDIR", "."),
            ("Programs", "LocalAppDataFolder", "Programs"),
            ("INSTALLDIR", "Programs", install_dir_default),
            ("ProgramMenuFolder", "TARGETDIR", "."),
            ("DesktopFolder", "TARGETDIR", "."),
        ])

        # 组件与唯一文件
        msilib.add_data(db, "Component", [
            ("MainExe", component_guid, "INSTALLDIR", component_attrs, None, "MainExeFile"),
        ])
        msilib.add_data(db, "Feature", [
            ("MainFeature", None, product_name, "网络设备 · 服务器 · 只读巡检图形界面", 1, 1, "INSTALLDIR", 8),
        ])
        msilib.add_data(db, "FeatureComponents", [("MainFeature", "MainExe")])
        msilib.add_data(db, "File", [
            ("MainExeFile", "MainExe", f"{exe_short}|{installed_exe_name}", exe_size, None, None, 512, 1),
        ])

        # 开始菜单与桌面快捷方式
        msilib.add_data(db, "Shortcut", [
            ("StartMenuShortcut", "ProgramMenuFolder", product_name, "MainExe",
             f"[INSTALLDIR]{installed_exe_name}", "", "网络设备 · 服务器 · 只读巡检", None, None, None, 1, "INSTALLDIR"),
            ("DesktopShortcut", "DesktopFolder", product_name, "MainExe",
             f"[INSTALLDIR]{installed_exe_name}", "", "网络设备 · 服务器 · 只读巡检", None, None, None, 1, "INSTALLDIR"),
        ])

        # 升级与降级检测
        msilib.add_data(db, "Upgrade", [
            (upgrade_code, "0.0.0", __version__, "", 257, None, "OLDERVERSION"),
            (upgrade_code, __version__, None, "", 258, None, "NEWERVERSION"),
        ])
        msilib.add_data(db, "LaunchCondition", [
            ("Installed OR (VersionNT >= 601)", "需要 Windows 7 或更高版本。"),
            ("NOT NEWERVERSION", "已安装相同或更高版本的网络巡检工具，请先在“应用和功能”中卸载后再安装。"),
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

        # 把 exe 压缩进内嵌 CAB
        cab = msilib.CAB("netinspect.cab")
        cab.append(str(exe_path), exe_path.name, "MainExeFile")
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
        si.SetProperty(msilib.PID_COMMENTS, TAGLINE)
        si.Persist()
        db2.Commit()
    except Exception:
        pass
    return out_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="生成网络巡检工具 Windows 安装包 (MSI)")
    parser.add_argument(
        "--exe",
        default=str(ROOT / "dist" / f"netinspect-{__version__}-windows-x64.exe"),
        help="已生成的 exe 路径（根据其 PE 架构自动生成 x86 或 x64 安装包）",
    )
    parser.add_argument("--out", default="", help="输出 MSI 路径（默认 dist/网络巡检工具-<版本>-windows-<架构>.msi）")
    args = parser.parse_args(argv)
    exe_path = Path(args.exe)
    if not exe_path.is_file():
        raise SystemExit(f"找不到可执行程序：{exe_path}（请先运行 build_exe.py 生成对应架构的 exe）")
    arch = _pe_arch(exe_path)
    out_path = Path(args.out) if args.out else ROOT / "dist" / release_msi_name(arch)
    out = build_msi(exe_path, out_path)
    print(f"MSI 已生成（Windows {arch}）：{out}（{out.stat().st_size / 1024 / 1024:.1f} MB）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
