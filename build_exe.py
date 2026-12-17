# -*- coding: utf-8 -*-
"""生成 Windows 可执行程序（PyInstaller onedir 目录版 + 便携 zip，无控制台窗口）。

用法（在项目目录下）：
    python build_exe.py            # 未安装 PyInstaller 时自动 pip 安装后打包
    python build_exe.py --no-install   # 仅使用已安装的 PyInstaller

产物（架构取决于运行本脚本的 Python，PyInstaller 不支持交叉编译）：
    dist/netinspect-<版本>-windows-<x64|x86>/      解压即用的目录（网络巡检工具.exe + _internal/）
    dist/netinspect-<版本>-windows-<x64|x86>-portable.zip

为什么默认使用 onedir 目录版而不是 PyInstaller 单文件 onefile：
- onefile 每次启动都要把几十 MB 的 Python 运行时、DLL、Crypto/OpenSSL、Tcl/Tk 等解压到
  %TEMP%\\_MEIxxxx，再被杀毒软件逐文件扫描，实测启动需要 20~35 秒；
- onedir 无需每次解压，实测首次启动约 2 秒内、后续启动约 0.3~0.5 秒。
因此仓库的 Release 使用“便携 zip + MSI（安装目录版）”发布。

仅收集运行所需资源：netinspect/templates 与 config 下的默认清单（inventory.yaml、
thresholds.yaml、assets.example.csv）及 .env.example；不包含 .env、inventory.local.yaml、
*.bak、data、reports 或任何凭据。首次运行会在 exe 同目录生成 config 默认文件与
reports/data 目录（目录在首次巡检时创建）。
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
APP_NAME = "网络巡检工具"
EXE_NAME = f"{APP_NAME}.exe"
BUILD_NAME = "netinspect-gui"
RELEASE_PREFIX = "netinspect"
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
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
try:
    from netinspect import __version__ as APP_VERSION
except Exception:  # noqa: BLE001
    APP_VERSION = "0.3.6"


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="打包网络巡检工具为 Windows 目录版（并生成便携 zip）")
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
        cmd: list[str] = [
            sys.executable, "-m", "PyInstaller",
            "--noconfirm", "--clean", "--onedir", "--windowed",
            "--contents-directory", "_internal",
            "--name", BUILD_NAME,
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

    # 可执行文件统一命名为 网络巡检工具.exe（_internal 目录名保持不变）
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
