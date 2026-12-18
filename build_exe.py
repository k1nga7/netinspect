# -*- coding: utf-8 -*-
"""生成 Windows 可执行程序（PyInstaller onedir 目录版 + 便携 zip，无控制台窗口）。

用法（在项目目录下）：
    python build_exe.py            # 未安装 PyInstaller 时自动 pip 安装后打包
    python build_exe.py --no-install   # 仅使用已安装的 PyInstaller

产物（架构取决于运行本脚本的 Python，PyInstaller 不支持交叉编译）：
    dist/NetInspect-<版本>-windows-<x64|x86>/      解压即用的目录（NetInspect <版本>.exe + _internal/）
    dist/NetInspect-<版本>-windows-<x64|x86>-portable.zip
例如 0.3.8：dist/NetInspect-0.3.8-windows-x64/（内含 NetInspect 0.3.8.exe）与
dist/NetInspect-0.3.8-windows-x64-portable.zip。exe 文件属性中写入作者 k1nga7 / 产品名 NetInspect 0.3.8。

为什么默认使用 onedir 目录版而不是 PyInstaller 单文件 onefile：
- onefile 每次启动都要把几十 MB 的 Python 运行时、DLL、Crypto/OpenSSL、Tcl/Tk 等解压到
  %TEMP%\\_MEIxxxx，再被杀毒软件逐文件扫描，实测启动需要 20~35 秒；
- onedir 无需每次解压，实测首次启动约 2 秒内、后续启动约 0.3~0.8 秒。
因此仓库的 Release 使用“便携 zip + MSI（安装目录版）”发布。

仅收集运行所需资源：netinspect/templates 与 config 下的默认清单（inventory.yaml、
thresholds.yaml、assets.example.csv）、.env.example 及 assets/icon.ico、icon.png、
icon_128.png、github.png；不包含 .env、inventory.local.yaml、*.bak、data、reports 或任何凭据。
首次运行会在 exe 同目录生成 config 默认文件与 reports/data 目录（目录在首次巡检时创建）。
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
try:
    from netinspect import APP_AUTHOR, APP_NAME, GITHUB_REPO_URL, TAGLINE, __version__ as APP_VERSION
except Exception:  # noqa: BLE001
    APP_VERSION = "0.3.8"
    APP_NAME = "NetInspect"
    APP_AUTHOR = "k1nga7"
    GITHUB_REPO_URL = "https://github.com/k1nga7/netinspect"
    TAGLINE = "网络设备/服务器 · 只读巡检 —— by: K1nga7"

APP_TITLE = f"{APP_NAME} {APP_VERSION}"          # 例如 NetInspect 0.3.8
EXE_NAME = f"{APP_TITLE}.exe"                    # 例如 NetInspect 0.3.8.exe
BUILD_NAME = "netinspect-gui"
RELEASE_PREFIX = APP_NAME                        # 发布产物前缀 NetInspect
ICON_FILE = ROOT / "assets" / "icon.ico"
# 运行期需要的图标/关于页资源（全部打包进 _internal/assets）
BUNDLED_ASSETS = ("icon.ico", "icon.png", "icon_128.png", "github.png")
# 仅打包这些默认文件，避免把 inventory.local.yaml / *.bak 等本地个人配置带入 exe
BUNDLED_CONFIG_FILES = ("inventory.yaml", "thresholds.yaml", "assets.example.csv")
# 可安全裁剪的 Tcl/Tk 数据：GUI 不使用 Tcl 的时区数据库（609 个文件）和多语言消息目录（约 145 个文件），
# 裁剪后 onedir 文件数从 ~1100 降到 ~350，显著降低首次启动时安全软件逐文件扫描的耗时。
PRUNE_DIRS = (
    ("_internal", "_tcl_data", "tzdata"),
    ("_internal", "_tcl_data", "msgs"),
    ("_internal", "_tk_data", "msgs"),
)
# 仅保留常用 Tcl 编码（其余 70+ 个编码映射文件在中文 Windows 桌面 GUI 中不使用）
PRUNE_TCL_ENCODING_KEEP = {"ascii.enc", "cp936.enc", "cp1252.enc", "iso8859-1.enc", "symbol.enc"}
def _arch_tag() -> str:
    """当前 Python 解释器架构：PyInstaller 只能生成与运行它的 Python 相同架构的程序。"""
    return "x64" if struct.calcsize("P") == 8 else "x86"


def release_folder_name(arch: str | None = None) -> str:
    return f"{RELEASE_PREFIX}-{APP_VERSION}-windows-{arch or _arch_tag()}"


def release_zip_name(arch: str | None = None) -> str:
    return f"{release_folder_name(arch)}-portable.zip"


def _stage_config(dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    for name in BUNDLED_CONFIG_FILES:
        src = ROOT / "config" / name
        if src.is_file():
            shutil.copyfile(src, dest / name)


def _ensure_pyinstaller(allow_install: bool) -> None:
    if importlib.util.find_spec("PyInstaller") is not None:
        return
    if not allow_install:
        raise SystemExit("未安装 PyInstaller，请先执行：python -m pip install pyinstaller")
    print("[1/4] 正在安装 PyInstaller……")
    subprocess.check_call([sys.executable, "-m", "pip", "install", "pyinstaller>=6.0.0"])


def _clean_previous() -> None:
    """清理 PyInstaller 临时构建目录与 spec；保留 dist 中其他架构的产物。"""
    build = ROOT / "build"
    if build.is_dir():
        shutil.rmtree(build, ignore_errors=True)
    for spec in ROOT.glob("*.spec"):
        try:
            spec.unlink()
        except OSError:
            pass


def _data_arg(src: Path, dest: str = ".") -> str:
    """PyInstaller --add-data 参数：Windows 使用分号分隔源与目标目录。"""
    return f"{src}{os.pathsep}{dest}"


def _version_tuple(version: str) -> tuple[int, int, int, int]:
    parts: list[int] = []
    for item in str(version).split("."):
        try:
            parts.append(int(item))
        except ValueError:
            parts.append(0)
        if len(parts) == 4:
            break
    return tuple((parts + [0, 0, 0, 0])[:4])  # type: ignore[return-value]


def write_version_file(path: Path) -> Path:
    """生成 PyInstaller --version-file 所需的 Windows 版本信息资源（含作者/版权/产品名）。"""
    vt = _version_tuple(APP_VERSION)
    vstr = ".".join(str(x) for x in vt)
    fields = [
        ("CompanyName", APP_AUTHOR),
        ("FileDescription", f"{APP_TITLE} - 网络设备/服务器只读巡检工具"),
        ("FileVersion", vstr),
        ("InternalName", APP_NAME),
        ("LegalCopyright", f"Copyright (C) 2026 {APP_AUTHOR}. All rights reserved."),
        ("OriginalFilename", EXE_NAME),
        ("ProductName", APP_TITLE),
        ("ProductVersion", vstr),
        ("Author", APP_AUTHOR),
        ("Comments", f"{GITHUB_REPO_URL} | {TAGLINE}"),
    ]
    strings = ",\n".join(f"        StringStruct({k!r}, {v!r})" for k, v in fields)
    content = (
        "# UTF-8\n"
        "VSVersionInfo(\n"
        "  ffi=FixedFileInfo(\n"
        f"    filevers={vt!r},\n"
        f"    prodvers={vt!r},\n"
        "    mask=0x3f,\n"
        "    flags=0x0,\n"
        "    OS=0x40004,\n"
        "    fileType=0x1,\n"
        "    subtype=0x0,\n"
        "    date=(0, 0)\n"
        "  ),\n"
        "  kids=[\n"
        "    StringFileInfo(\n"
        "      [\n"
        "        StringTable(\n"
        "          '080404b0',\n"
        "          [\n"
        f"{strings}\n"
        "          ])\n"
        "      ]),\n"
        "    VarFileInfo([VarStruct('Translation', [2052, 1200])])\n"
        "  ]\n"
        ")\n"
    )
    path.write_text(content, encoding="utf-8")
    return path


def _prune_bundle(app_dir: Path) -> int:
    removed = 0
    for parts in PRUNE_DIRS:
        target = app_dir.joinpath(*parts)
        if target.is_dir():
            removed += sum(1 for p in target.rglob("*") if p.is_file())
            shutil.rmtree(target, ignore_errors=True)
    enc_dir = app_dir / "_internal" / "_tcl_data" / "encoding"
    if enc_dir.is_dir():
        for p in enc_dir.glob("*.enc"):
            if p.name not in PRUNE_TCL_ENCODING_KEEP:
                try:
                    p.unlink()
                    removed += 1
                except OSError:
                    pass
    # Windows 10/11 系统目录自带 Universal CRT / API Set 转发 DLL；移除包内重复的 api-ms-win-*.dll，
    # 减少首次启动时安全软件逐文件扫描的耗时（已实测 Win10/11 正常运行）。
    internal = app_dir / "_internal"
    for p in internal.glob("api-ms-win-*.dll"):
        try:
            p.unlink()
            removed += 1
        except OSError:
            pass
    return removed


def _make_portable_zip(app_dir: Path, zip_path: Path) -> None:
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in sorted(app_dir.rglob("*")):
            if not path.is_file():
                continue
            arcname = f"{app_dir.name}/{path.relative_to(app_dir).as_posix()}"
            zf.write(path, arcname)
            # 保留可执行权限位（对 Windows 无影响，解压到其他平台时有用）
            if path.suffix.lower() in (".exe", ".dll", ".pyd"):
                info = zf.getinfo(arcname)
                info.external_attr = 0o755 << 16
        # ZIP 注释写入作者与项目地址信息
        zf.comment = f"{APP_TITLE} by {APP_AUTHOR} - {GITHUB_REPO_URL}".encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"打包 {APP_NAME} 为 Windows 目录版（并生成便携 zip）")
    parser.add_argument("--no-install", action="store_true", help="未安装 PyInstaller 时不自动 pip 安装")
    parser.add_argument("--skip-zip", action="store_true", help="只生成目录版，不生成便携 zip")
    parser.add_argument("--clean-only", action="store_true", help="仅清理旧构建产物，不执行打包")
    args = parser.parse_args(argv)

    if args.clean_only:
        _clean_previous()
        print("已清理 build / *.spec")
        return 0

    _ensure_pyinstaller(not args.no_install)
    _clean_previous()
    arch = _arch_tag()
    folder_name = release_folder_name(arch)
    target_dir = ROOT / "dist" / folder_name
    zip_path = ROOT / "dist" / release_zip_name(arch)
    for stale in (target_dir,):
        if stale.is_dir():
            shutil.rmtree(stale, ignore_errors=True)
    if zip_path.exists():
        zip_path.unlink()
    # 清理旧版单文件 onefile 产物（启动慢，不再发布）
    legacy_exe = ROOT / "dist" / f"{RELEASE_PREFIX}-{APP_VERSION}-windows-{arch}.exe"
    if legacy_exe.exists():
        try:
            legacy_exe.unlink()
        except OSError:
            pass

    with tempfile.TemporaryDirectory(prefix="netinspect-build-") as tmp:
        staged_config = Path(tmp) / "config"
        _stage_config(staged_config)
        version_file = write_version_file(Path(tmp) / "version_info.txt")
        icon_args: list[str] = []
        if ICON_FILE.is_file():
            # exe 文件图标（--icon）
            icon_args = ["--icon", str(ICON_FILE)]
        asset_args: list[str] = []
        for name in BUNDLED_ASSETS:
            asset_path = ROOT / "assets" / name
            if asset_path.is_file():
                # 运行期 exe/窗口/关于页图标资源（assets/icon.ico、icon.png、icon_128.png、github.png）
                asset_args += ["--add-data", _data_arg(asset_path, "assets")]
        cmd: list[str] = [
            sys.executable, "-m", "PyInstaller",
            "--noconfirm", "--clean", "--onedir", "--windowed",
            "--contents-directory", "_internal",
            "--name", BUILD_NAME,
            *icon_args,
            "--version-file", str(version_file),
            *asset_args,
            "--paths", str(ROOT),
            "--collect-submodules", "netinspect",
            "--collect-submodules", "Crypto",
            "--exclude-module", "pytest",
            "--exclude-module", "setuptools",
            "--add-data", _data_arg(ROOT / "netinspect" / "templates", "netinspect/templates"),
            "--add-data", _data_arg(staged_config, "config"),
            "--add-data", _data_arg(ROOT / ".env.example", "."),
            "--distpath", str(ROOT / "dist"),
            "--workpath", str(ROOT / "build"),
            "--specpath", str(ROOT),
            str(ROOT / "run_gui.pyw"),
        ]
        print(f"[2/4] 正在打包（PyInstaller 目录版，Windows {arch}）……")
        print(" ", " ".join(cmd))
        rc = subprocess.call(cmd, cwd=str(ROOT))
    if rc != 0:
        print("[失败] PyInstaller 返回非零状态码：", rc)
        return rc

    produced = ROOT / "dist" / BUILD_NAME
    if not produced.is_dir():
        print("[失败] 未找到打包产物目录：", produced)
        return 1
    # 清理可能因历史运行残留的运行时文件（正常构建不会存在）
    for runtime_name in ("config", ".env.example", "reports", "data"):
        stale = produced / runtime_name
        if stale.is_dir():
            shutil.rmtree(stale, ignore_errors=True)
        elif stale.is_file():
            stale.unlink()
    produced.replace(target_dir)

    # 可执行文件统一命名为 NetInspect <版本>.exe（_internal 目录名保持不变）
    produced_exe = target_dir / f"{BUILD_NAME}.exe"
    final_exe = target_dir / EXE_NAME
    if produced_exe.is_file():
        produced_exe.replace(final_exe)
    if not final_exe.is_file():
        print("[失败] 未找到可执行文件：", produced_exe)
        return 1

    removed = _prune_bundle(target_dir)
    print(f"[3/4] 已裁剪 Tcl/Tk 无用数据与重复系统 DLL {removed} 个，目录文件数："
          f"{sum(1 for p in target_dir.rglob('*') if p.is_file())}")

    if not args.skip_zip:
        _make_portable_zip(target_dir, zip_path)
        zip_mb = zip_path.stat().st_size / 1024 / 1024
        print(f"[4/4] 便携包已生成（{zip_mb:.1f} MB）：{zip_path}")
    total_mb = sum(p.stat().st_size for p in target_dir.rglob("*") if p.is_file()) / 1024 / 1024
    print(f"打包完成（Windows {arch}）：{target_dir}（{total_mb:.1f} MB）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
