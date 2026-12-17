"""SQLite 历史记录与配置快照。"""
from __future__ import annotations

import difflib
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

_SENSITIVE_LINE = re.compile(
    r"(?i)(password|secret|cipher|pre-shared-key|snmp-agent\s+community|snmp-agent\s+usm-user|"
    r"snmp-server\s+(?:community|user|group|host)|radius-server\s+key|tacacs-server\s+key|"
    r"key-string|(?<![\w-])key\s+\d+\s+\S|"
    r"private-key|public-key|authentication-mode|set\s+authentication|local-user\s+\S+)"
)


_VOLATILE_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+[+-]\d{2}:\d{2}$")


def normalize_config(text: str) -> str:
    lines = [ln.rstrip() for ln in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    # USG 部分版本的 display current-configuration 会在首行附带采集时刻，不能算作配置变更
    while lines and (not lines[0].strip() or _VOLATILE_TIMESTAMP.match(lines[0].strip())):
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines) + "\n"


def config_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _redact_line(line: str) -> str:
    if _SENSITIVE_LINE.search(line):
        prefix = line[:1] if line[:1] in ("+", "-", " ") else ""
        return prefix + "<敏感配置行已脱敏>"
    return line


def make_redacted_diff(old: str, new: str, max_lines: int = 200) -> tuple[str, dict[str, int]]:
    old_lines = normalize_config(old).splitlines()
    new_lines = normalize_config(new).splitlines()
    diff = list(difflib.unified_diff(old_lines, new_lines, fromfile="上次配置", tofile="本次配置", lineterm="", n=1))
    added = sum(1 for ln in diff if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in diff if ln.startswith("-") and not ln.startswith("---"))
    out: list[str] = []
    for ln in diff:
        if ln.startswith(("---", "+++")):
            continue
        out.append(_redact_line(ln))
        if len(out) >= max_lines:
            out.append("... 差异内容过长，已截断 ...")
            break
    return "\n".join(out), {"added_lines": added, "removed_lines": removed}


class HistoryStore:
    def __init__(self, db_path: str | Path) -> None:
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), timeout=30)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                started_at TEXT,
                finished_at TEXT,
                health TEXT,
                summary_json TEXT,
                report_dir TEXT
            );
            CREATE TABLE IF NOT EXISTS snapshots (
                device_id TEXT NOT NULL,
                run_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                config_text TEXT NOT NULL,
                diff_text TEXT,
                diff_json TEXT,
                PRIMARY KEY (device_id, run_id)
            );
            """
        )
        self.conn.commit()

    def previous_snapshot(self, device_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT device_id, run_id, created_at, sha256, config_text, diff_text, diff_json "
            "FROM snapshots WHERE device_id = ? ORDER BY rowid DESC LIMIT 1",
            (device_id,),
        ).fetchone()
        return dict(row) if row else None

    def save_snapshot(self, device_id: str, run_id: str, created_at: str, config_text: str,
                      sha256: str, diff_text: str, diff_stats: dict[str, int]) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO snapshots(device_id, run_id, created_at, sha256, config_text, diff_text, diff_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (device_id, run_id, created_at, sha256, config_text, diff_text, json.dumps(diff_stats, ensure_ascii=False)),
        )
        self.conn.commit()

    def save_run(self, result: Any, report_dir: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO runs(run_id, started_at, finished_at, health, summary_json, report_dir) VALUES (?, ?, ?, ?, ?, ?)",
            (result.run_id, result.started_at, result.finished_at, result.health,
             json.dumps(result.summary, ensure_ascii=False), report_dir),
        )
        self.conn.commit()

    def list_runs(self, limit: int = 10) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT run_id, started_at, finished_at, health, summary_json, report_dir FROM runs ORDER BY started_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            try:
                d["summary"] = json.loads(d.pop("summary_json") or "{}")
            except ValueError:
                d["summary"] = {}
            out.append(d)
        return out

    def latest_snapshot(self, device_id: str) -> dict[str, Any] | None:
        return self.previous_snapshot(device_id)

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:  # noqa: BLE001
            pass
