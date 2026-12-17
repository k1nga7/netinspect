"""统一数据模型：巡检结果、发现项、汇总。"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}
SEVERITY_LABEL = {"critical": "严重", "warning": "警告", "info": "提示"}
STATUS_LABEL = {
    "ok": "成功",
    "unreachable": "不可达",
    "auth_failed": "认证失败",
    "error": "采集异常",
    "skipped": "已跳过",
}


@dataclass
class Finding:
    rule_id: str
    severity: str  # critical | warning | info
    target_id: str
    target_name: str
    region: str
    category: str
    title: str
    detail: str = ""
    actual: Any = None
    expected: Any = None
    suggestion: str = ""
    source: str = "ssh"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TargetResult:
    id: str
    name: str
    region: str
    os: str
    role: str
    model: str
    host: str
    port: int
    username: str
    tags: list[str] = field(default_factory=list)
    status: str = "ok"
    error: str | None = None
    duration_sec: float = 0.0
    collected_at: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    raw: dict[str, str] = field(default_factory=dict)
    zabbix: dict[str, Any] | None = None
    config_snapshot: dict[str, Any] | None = None
    monitored_interfaces: list[str] = field(default_factory=list)

    @property
    def status_label(self) -> str:
        return STATUS_LABEL.get(self.status, self.status)

    def to_dict(self, include_raw: bool = False) -> dict[str, Any]:
        d = {
            "id": self.id,
            "name": self.name,
            "region": self.region,
            "os": self.os,
            "role": self.role,
            "model": self.model,
            "host": self.host,
            "port": self.port,
            "username": self.username,
            "tags": self.tags,
            "status": self.status,
            "status_label": self.status_label,
            "error": self.error,
            "duration_sec": round(self.duration_sec, 2),
            "collected_at": self.collected_at,
            "metrics": self.metrics,
            "findings": [f.to_dict() for f in self.findings],
            "zabbix": self.zabbix,
            "config_snapshot": self.config_snapshot,
            "monitored_interfaces": self.monitored_interfaces,
        }
        if include_raw:
            d["raw"] = self.raw
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TargetResult":
        tr = cls(
            id=d["id"], name=d["name"], region=d["region"], os=d["os"], role=d["role"],
            model=d["model"], host=d["host"], port=d["port"], username=d["username"],
            tags=d.get("tags", []), status=d.get("status", "ok"), error=d.get("error"),
            duration_sec=d.get("duration_sec", 0.0), collected_at=d.get("collected_at", ""),
            metrics=d.get("metrics", {}), zabbix=d.get("zabbix"),
            config_snapshot=d.get("config_snapshot"),
            monitored_interfaces=d.get("monitored_interfaces", []),
        )
        tr.findings = [Finding(**f) for f in d.get("findings", [])]
        tr.raw = d.get("raw", {})
        return tr


@dataclass
class RunResult:
    run_id: str
    started_at: str
    finished_at: str = ""
    duration_sec: float = 0.0
    targets: list[TargetResult] = field(default_factory=list)
    zabbix: dict[str, Any] = field(default_factory=dict)
    monitoring: dict[str, Any] = field(default_factory=dict)
    settings: dict[str, Any] = field(default_factory=dict)
    health: str = "ok"
    summary: dict[str, Any] = field(default_factory=dict)
    suppressed: list[dict[str, Any]] = field(default_factory=list)

    @property
    def all_findings(self) -> list[Finding]:
        out = [f for t in self.targets for f in t.findings]
        out += [Finding(**f) for f in self.zabbix.get("findings", [])]
        out.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.region, f.target_name, f.rule_id))
        return out

    def compute_summary(self) -> dict[str, Any]:
        findings = self.all_findings
        severity_counts = {"critical": 0, "warning": 0, "info": 0}
        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
        status_counts: dict[str, int] = {}
        for t in self.targets:
            status_counts[t.status] = status_counts.get(t.status, 0) + 1
        if severity_counts["critical"] > 0:
            health = "critical"
        elif severity_counts["warning"] > 0:
            health = "warning"
        else:
            health = "ok"
        self.health = health
        self.summary = {
            "total_targets": len(self.targets),
            "status_counts": status_counts,
            "severity_counts": severity_counts,
            "health": health,
            "health_label": {"ok": "正常", "warning": "存在告警", "critical": "存在严重异常"}[health],
        }
        return self.summary

    def to_dict(self, include_raw: bool = False) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_sec": round(self.duration_sec, 2),
            "health": self.health,
            "summary": self.summary,
            "settings": self.settings,
            "targets": [t.to_dict(include_raw=include_raw) for t in self.targets],
            "zabbix": self.zabbix,
            "monitoring": self.monitoring,
            "suppressed": self.suppressed,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RunResult":
        rr = cls(
            run_id=d["run_id"], started_at=d.get("started_at", ""),
            finished_at=d.get("finished_at", ""), duration_sec=d.get("duration_sec", 0.0),
            targets=[TargetResult.from_dict(t) for t in d.get("targets", [])],
            zabbix=d.get("zabbix", {}), monitoring=d.get("monitoring", {}) or {}, settings=d.get("settings", {}),
            health=d.get("health", "ok"), summary=d.get("summary", {}),
            suppressed=d.get("suppressed", []),
        )
        return rr
