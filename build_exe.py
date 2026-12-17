# -*- coding: utf-8 -*-
"""生成 Windows 可执行程序（PyInstaller 单文件，无控制台窗口）。

用法（在项目目录下）：
    python build_exe.py            # 未安装 PyInstaller 时自动 pip 安装后打包
    python build_exe.py --no-install   # 仅使用已安装的 PyInstaller

产物：dist/netinspect-0.3.2-windows-<x64|x86>.exe（架构取决于运行本脚本的 Python）。
- 生成 64 位 exe：使用 64 位 Python 运行本脚本
- 生成 32 位 exe：使用 32 位 Python 运行本脚本（PyInstaller 不支持交叉编译）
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
from pathlib import Path

ROOT = Path(__file__).resolve().parent
APP_NAME = "网络巡检工具"
BUILD_NAME = "netinspect-gui"
# 仅打包这些默认文件，避免把 inventory.local.yaml / *.bak 等本地个人配置带入 exe
BUNDLED_CONFIG_FILES = ("inventory.yaml", "thresholds.yaml", "assets.example.csv")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
try:
    from netinspect import __version__ as APP_VERSION
except Exception:  # noqa: BLE001
    APP_VERSION = "0.3.2"


def _arch_tag() -> str:
    """当前 Python 解释器架构：PyInstaller 只能生成与运行它的 Python 相同架构的程序。"""
    return "x64" if struct.calcsize("P") == 8 else "x86"


def release_exe_name(arch: str | None = None) -> str:
    return f"{APP_NAME}-{APP_VERSION}-windows-{arch or _arch_tag()}.exe"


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
    print("[1/3] 正在安装 PyInstaller……")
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="打包网络巡检工具为单文件 exe")
    parser.add_argument("--no-install", action="store_true", help="未安装 PyInstaller 时不自动 pip 安装")
    parser.add_argument("--clean-only", action="store_true", help="仅清理旧构建产物，不执行打包")
    args = parser.parse_args(argv)

    if args.clean_only:
        _clean_previous()
        print("已清理 build / dist / *.spec")
        return 0

    _ensure_pyinstaller(not args.no_install)
    _clean_previous()
    arch = _arch_tag()
    target = ROOT / "dist" / release_exe_name(arch)
    if target.exists():
        try:
            target.unlink()
        except OSError:
            pass

    with tempfile.TemporaryDirectory(prefix="netinspect-build-") as tmp:
        staged_config = Path(tmp) / "config"
        _stage_config(staged_config)
        cmd: list[str] = [
            sys.executable, "-m", "PyInstaller",
            "--noconfirm", "--clean", "--onefile", "--windowed",
            "--name", BUILD_NAME,
            "--paths", str(ROOT),
            "--collect-submodules", "netinspect",
            "--collect-submodules", "Crypto",
            "--add-data", _data_arg(ROOT / "netinspect" / "templates", "netinspect/templates"),
            "--add-data", _data_arg(staged_config, "config"),
            "--add-data", _data_arg(ROOT / ".env.example", "."),
            str(ROOT / "run_gui.pyw"),
        ]
        print(f"[2/3] 正在打包（PyInstaller 单文件，Windows {arch}）……")
        print(" ", " ".join(cmd))
        rc = subprocess.call(cmd, cwd=str(ROOT))
    if rc != 0:
        print("[失败] PyInstaller 返回非零状态码：", rc)
        return rc

    produced = ROOT / "dist" / f"{BUILD_NAME}.exe"
    if not produced.is_file():
        print("[失败] 未找到打包产物：", produced)
        return 1
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        produced.replace(target)
    except OSError:
        shutil.copyfile(produced, target)
        try:
            produced.unlink()
        except OSError:
            pass
    print(f"[3/3] 打包完成（Windows {arch}）：", target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
