"""清理旧巡检记录与临时文件，仅保留最新一次巡检报告与历史快照。"""
from __future__ import annotations

import re
import shutil
import sqlite3
from pathlib import Path
from typing import Any

_RUN_DIR = re.compile(r"^\d{8}_\d{6}(?:-\d+)?$")


def _run_dirs(report_dir: Path) -> list[Path]:
    dirs = [p for p in report_dir.iterdir() if p.is_dir() and _RUN_DIR.match(p.name)]
    # 巡检编号即时间戳（YYYYMMDD_HHMMSS[-N]），按名称排序即按时间先后排序，不依赖文件 mtime
    return sorted(dirs, key=lambda p: p.name)


def _sync_latest(report_dir: Path, run_name: str) -> None:
    run_dir = report_dir / run_name
    if not run_dir.is_dir():
        return
    html = run_dir / "report.html"
    if html.is_file():
        try:
            shutil.copyfile(html, report_dir / "latest.html")
        except OSError:
            pass
    summary = run_dir / "summary.json"
    if summary.is_file():
        try:
            shutil.copyfile(summary, report_dir / "latest_summary.json")
        except OSError:
            pass
    hardware = run_dir / "hardware.csv"
    latest_hw = report_dir / "latest_hardware.csv"
    try:
        if hardware.is_file():
            shutil.copyfile(hardware, latest_hw)
        elif latest_hw.is_file():
            latest_hw.unlink()
    except OSError:
        pass


def cleanup_old(root: str | Path, data_subdir: str = "data", reports_subdir: str = "reports") -> dict[str, Any]:
    """删除旧报告目录、旧历史记录与缓存/备份文件，仅保留最新一次巡检。"""
    root = Path(root).expanduser().resolve()
    report_dir = root / reports_subdir
    data_dir = root / data_subdir
    config_dir = root / "config"
    result: dict[str, Any] = {
        "removed_report_dirs": [], "kept_run": "", "removed_history_runs": 0,
        "removed_history_snapshots": 0, "removed_files": [], "removed_caches": [],
    }

    kept_run = ""
    if report_dir.is_dir():
        dirs = _run_dirs(report_dir)
        if dirs:
            kept = dirs[-1]
            kept_run = kept.name
            for p in dirs[:-1]:
                try:
                    shutil.rmtree(p)
                    result["removed_report_dirs"].append(p.name)
                except OSError:
                    pass
        result["kept_run"] = kept_run
        # 报告根目录下仅保留最新报告副本与保留的那一次目录
        keep_files = {"latest.html", "latest_summary.json", "latest_hardware.csv"}
        for p in list(report_dir.iterdir()):
            if p.is_file() and p.name not in keep_files:
                try:
                    p.unlink()
                    result["removed_files"].append(str(p.relative_to(root)))
                except OSError:
                    pass
            elif p.is_dir() and p.name != kept_run and not _RUN_DIR.match(p.name):
                try:
                    shutil.rmtree(p)
                except OSError:
                    pass
        if kept_run:
            _sync_latest(report_dir, kept_run)

    db_path = data_dir / "history.db"
    if db_path.is_file():
        conn = sqlite3.connect(str(db_path), timeout=30)
        try:
            cur = conn.execute("SELECT run_id, report_dir FROM runs ORDER BY started_at DESC, rowid DESC")
            rows = cur.fetchall()
            latest_run_id = kept_run
            if not latest_run_id and rows:
                latest_run_id = str(rows[0][0])
            if latest_run_id:
                old_runs = [r[0] for r in rows if str(r[0]) != latest_run_id]
                result["removed_history_runs"] = len(old_runs)
                conn.execute("DELETE FROM runs WHERE run_id != ?", (latest_run_id,))
                before = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
                conn.execute("DELETE FROM snapshots WHERE run_id != ?", (latest_run_id,))
                after = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
                result["removed_history_snapshots"] = int(before) - int(after)
                if not kept_run:
                    for rid, rdir in rows:
                        if str(rid) == latest_run_id and rdir:
                            rp = Path(rdir)
                            if rp.is_dir() and rp.name == latest_run_id and rp.parent.resolve() == report_dir.resolve():
                                _sync_latest(report_dir, latest_run_id)
                            break
            conn.commit()
            try:
                conn.execute("VACUUM")
            except sqlite3.Error:
                pass
        finally:
            conn.close()

    if config_dir.is_dir():
        for p in config_dir.glob("*.bak"):
            try:
                p.unlink()
                result["removed_files"].append(str(p.relative_to(root)))
            except OSError:
                pass

    for cache in list(root.rglob("__pycache__")):
        if not cache.is_dir():
            continue
        try:
            shutil.rmtree(cache)
            result["removed_caches"].append(str(cache.relative_to(root)))
        except OSError:
            pass
    return result
