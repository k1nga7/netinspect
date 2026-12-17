"""运行时路径：开发环境使用项目目录，打包为单文件 exe 后使用可执行文件所在目录。"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

_PACKAGE_ROOT = Path(__file__).resolve().parent.parent


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def bundle_dir() -> Path:
    """PyInstaller 解包资源所在目录；开发环境为项目根目录。"""
    meipass = getattr(sys, "_MEIPASS", None)
    return Path(meipass) if meipass else _PACKAGE_ROOT


def app_root() -> Path:
    """可写运行目录：打包后为 exe 同目录，开发环境为项目根目录。"""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return _PACKAGE_ROOT


def ensure_runtime_files() -> Path:
    """打包运行时，把内置的默认配置复制到 exe 同目录（已存在的文件不覆盖）。"""
    root = app_root()
    if not is_frozen():
        return root
    src_root = bundle_dir()
    cfg_dir = root / "config"
    try:
        cfg_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    for name in ("inventory.yaml", "thresholds.yaml", "assets.example.csv"):
        src = src_root / "config" / name
        dst = cfg_dir / name
        if src.is_file() and not dst.exists():
            try:
                shutil.copyfile(src, dst)
            except OSError:
                pass
    src_env = src_root / ".env.example"
    if src_env.is_file() and not (root / ".env.example").exists():
        try:
            shutil.copyfile(src_env, root / ".env.example")
        except OSError:
            pass
    return root
