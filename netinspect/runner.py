"""巡检调度：并发采集、规则判定、Zabbix 汇总、历史快照、报告生成。"""
from __future__ import annotations

import os
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .config import ConfigError, Device, Inventory, load_thresholds, resolve_zabbix_token
from .connectors import AuthFailed, ConnectFailed, LinuxConnection, NetworkConnection
from .collectors.linux import collect_linux
from .collectors.network import collect_network
from .history import HistoryStore, config_sha256, make_redacted_diff, normalize_config
from .models import Finding, RunResult, TargetResult
from .rules import check_linux, check_network, connection_finding
from .secrets import SecretError, SecretResolver
from .vendors import is_network_os, rule_prefix

# 配置回显命令（多厂商只读命令）：取命令行走之后的内容作为配置正文
_CONFIG_ECHO_RE = re.compile(r"(?:display\s+current-configuration|show\s+running-config|show\s+configuration|show\s+running)", re.I)
_CONFIG_VOLATILE_RES = (
    re.compile(r"^Building configuration\.\.\.$", re.I),
    re.compile(r"^Current configuration\s*:\s*\d+\s*bytes", re.I),
    re.compile(r"^!\s*Last configuration change", re.I),
    re.compile(r"^!\s*NVRAM config last updated", re.I),
    re.compile(r"^!\s*No configuration change since last restart", re.I),
)


def clean_config_output(text: str) -> str:
    """去掉 Netmiko 回显的命令行、尾部提示符、分页提示以及各厂商的易变时间戳行。"""
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    start_idx = 0
    for idx, line in enumerate(lines):
        if _CONFIG_ECHO_RE.search(line):
            start_idx = idx + 1
            break
    out: list[str] = []
    for line in lines[start_idx:]:
        s = line.strip()
        if re.fullmatch(r"[<\[][^<>\[\]]+[>\]]", s):
            continue
        if "---- More ----" in line or re.fullmatch(r"\s*----\s*More\s*----\s*", s):
            continue
        if any(rx.match(s) for rx in _CONFIG_VOLATILE_RES):
            continue
        # 某些驱动会把结尾提示符（如 HQ-SW# / HQ-SW>）带到最后一行
        if re.fullmatch(r"[A-Za-z0-9_.-]+[#>]\s*", s):
            continue
        out.append(line)
    return normalize_config("\n".join(out))


def _pattern_match(pattern: str, value: str) -> bool:
    if pattern == "*":
        return True
    if pattern.endswith("*"):
        return value.startswith(pattern[:-1])
    return pattern == value


def _matches_suppression(finding: dict[str, Any], rules: list[dict[str, Any]]) -> dict[str, Any] | None:
    blob = f"{finding.get('title', '')} {finding.get('detail', '')} {finding.get('actual', '')}".lower()
    for sup in rules:
        tid = str(sup.get("target_id", "*") or "*")
        rid = str(sup.get("rule_id", "*") or "*")
        if not _pattern_match(tid, str(finding.get("target_id", ""))):
            continue
        if not _pattern_match(rid, str(finding.get("rule_id", ""))):
            continue
        needle = str(sup.get("match", "") or "").lower()
        if needle and needle not in blob:
            continue
        return sup
    return None


def apply_suppressions(result: RunResult, suppressions: list[dict[str, Any]]) -> int:
    """把资产清单 suppressions 命中的发现项移入结果 suppressed，不计入异常统计与健康状态。"""
    if not suppressions:
        return 0
    suppressed = list(result.suppressed)
    moved = 0
    for tr in result.targets:
        kept: list[Finding] = []
        for f in tr.findings:
            entry = f.to_dict()
            sup = _matches_suppression(entry, suppressions)
            if sup is not None:
                entry["reason"] = sup.get("reason", "")
                suppressed.append(entry)
                moved += 1
            else:
                kept.append(f)
        tr.findings = kept
    zfind = result.zabbix.get("findings") or []
    if zfind:
        kept_z = []
        for f in zfind:
            sup = _matches_suppression(f, suppressions)
            if sup is not None:
                entry = dict(f)
                entry["reason"] = sup.get("reason", "")
                suppressed.append(entry)
                moved += 1
            else:
                kept_z.append(f)
        result.zabbix["findings"] = kept_z
    result.suppressed = suppressed
    return moved


def _collect_one(device: Device, password: str, settings: dict[str, Any], thresholds: dict[str, Any]) -> TargetResult:
    started = time.time()
    result = TargetResult(
        id=device.id, name=device.name, region=device.region, os=device.os, role=device.role,
        model=device.model, host=device.host, port=device.port, username=device.username,
        tags=list(device.tags), collected_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        monitored_interfaces=list(device.monitored_interfaces),
    )
    conn: Any = None
    timeout = int(settings.get("timeout", 15))
    try:
        if device.os == "linux":
            conn = LinuxConnection(device, password, timeout)
            conn.connect()
            metrics, raw, errors = collect_linux(device, conn, settings)
            findings = check_linux(device, metrics, thresholds)
        else:
            conn = NetworkConnection(device, password, timeout)
            conn.connect()
            metrics, raw, errors = collect_network(device, conn, settings)
            findings = check_network(device, metrics, thresholds)
        result.metrics = metrics
        result.raw = raw
        # 以设备实际回报的型号/操作系统为准（清单中的 model 仅作默认值）
        if device.os == "linux":
            actual_os = (metrics.get("system") or {}).get("os")
            if actual_os:
                result.model = actual_os
        else:
            actual_model = (metrics.get("version") or {}).get("model")
            if actual_model:
                result.model = actual_model
        if errors:
            result.error = "；".join(errors)[:500]
            findings.append(Finding(
                rule_id="collect.partial", severity="warning", target_id=device.id, target_name=device.name,
                region=device.region, category="system", title="部分采集命令执行失败",
                detail=result.error, actual=f"{len(errors)} 个命令异常", expected="全部成功",
                suggestion="报告内容可能不完整，请查看原始输出或手动登录设备核实。", source="ssh",
            ))
        result.findings = findings
    except AuthFailed as exc:
        result.status = "auth_failed"
        result.error = str(exc)
        result.findings = [connection_finding(device, "auth_failed", str(exc))]
    except ConnectFailed as exc:
        result.status = "unreachable"
        result.error = str(exc)
        result.findings = [connection_finding(device, "unreachable", str(exc))]
    except Exception as exc:  # noqa: BLE001
        result.status = "error"
        result.error = f"{type(exc).__name__}: {exc}"
        result.findings = [connection_finding(device, "error", result.error)]
    finally:
        if conn is not None:
            conn.close()
    result.duration_sec = time.time() - started
    return result


def _select_devices(inv: Inventory, regions: list[str] | None, only_ids: list[str] | None,
                    tags: list[str] | None, include_disabled: bool) -> list[Device]:
    devices = inv.devices
    if not include_disabled:
        devices = [d for d in devices if d.enabled]
    if regions:
        wanted = {r.upper() for r in regions}
        devices = [d for d in devices if d.region.upper() in wanted]
    if only_ids:
        wanted_ids = {x.strip() for x in only_ids if x.strip()}
        unknown = wanted_ids - {d.id for d in inv.devices}
        if unknown:
            raise ConfigError(f"未知设备 id: {', '.join(sorted(unknown))}")
        devices = [d for d in devices if d.id in wanted_ids]
    if tags:
        wanted_tags = {t.lower() for t in tags}
        devices = [d for d in devices if wanted_tags & {t.lower() for t in d.tags}]
    return devices


def run_inspection(
    inventory: Inventory,
    *,
    regions: list[str] | None = None,
    only_ids: list[str] | None = None,
    tags: list[str] | None = None,
    include_disabled: bool = False,
    use_zabbix: bool = True,
    use_history: bool = True,
    parallel: int | None = None,
    save_raw: bool = True,
    thresholds_path: str | Path | None = None,
    resolver: SecretResolver | None = None,
    echo: Callable[[str], None] = print,
) -> tuple[RunResult, dict[str, str]]:
    thresholds = load_thresholds(thresholds_path)
    devices = _select_devices(inventory, regions, only_ids, tags, include_disabled)
    if not devices:
        raise ConfigError("没有匹配的巡检目标，请检查 --region / --only / --tags 参数")

    settings = dict(inventory.settings)
    workers = max(1, min(int(parallel or settings.get("parallel", 8)), len(devices)))
    resolver = resolver or SecretResolver()
    base_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_id = base_id
    suffix = 2
    while (inventory.report_dir() / run_id).exists():
        run_id = f"{base_id}-{suffix}"
        suffix += 1
    started_wall = time.time()
    result = RunResult(run_id=run_id, started_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                       settings={"inventory": str(inventory.path), "regions": regions or ["ALL"],
                                 "parallel": workers, "devices": len(devices)})

    echo(f"[{run_id}] 开始巡检，共 {len(devices)} 个目标，并发 {workers}")
    # 在主线程中统一解析凭据（交互输入不会在子线程里抢终端）
    secrets: dict[str, str] = {}
    for dev in devices:
        try:
            secrets[dev.id] = resolver.get(
                dev.password_env, prompt_label=f"{dev.name} ({dev.username}@{dev.host})",
                scrt_session=dev.scrt_session, password_enc=dev.password_enc,
                session_file=dev.session_file, host=dev.host, username=dev.username,
            )
        except SecretError as exc:
            secrets[dev.id] = ""
            result.targets.append(_secret_missing_result(dev, str(exc)))
    runnable = [d for d in devices if secrets.get(d.id)]
    results_by_id: dict[str, TargetResult] = {t.id: t for t in result.targets}

    suppressed_entries: list[dict[str, Any]] = []
    if runnable:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(_collect_one, d, secrets[d.id], settings, thresholds): d for d in runnable}
            for fut in as_completed(futures):
                dev = futures[fut]
                tr = fut.result()
                results_by_id[tr.id] = tr
                if inventory.suppressions:
                    kept: list[Finding] = []
                    for f in tr.findings:
                        entry = f.to_dict()
                        sup = _matches_suppression(entry, inventory.suppressions)
                        if sup is not None:
                            entry["reason"] = sup.get("reason", "")
                            suppressed_entries.append(entry)
                        else:
                            kept.append(f)
                    tr.findings = kept
                sev = {}
                for f in tr.findings:
                    sev[f.severity] = sev.get(f.severity, 0) + 1
                extra = " ".join(f"{k}:{v}" for k, v in sorted(sev.items()))
                if not extra:
                    extra = "无异常"
                echo(f"  - {dev.region} {dev.name} [{dev.host}:{dev.port}] {tr.status_label} ({tr.duration_sec:.1f}s) {extra}".rstrip())

    result.targets = [results_by_id[d.id] for d in devices]

    # 历史快照与配置 diff
    history: HistoryStore | None = None
    try:
        if use_history:
            history = HistoryStore(inventory.data_dir() / "history.db")
        for tr in result.targets:
            if not is_network_os(tr.os):
                continue
            raw_cfg = tr.raw.get("config", "")
            if not raw_cfg or raw_cfg.startswith("__ERROR__"):
                if "config" in tr.raw:
                    tr.raw["config"] = "<配置采集失败，未保存>"
                continue
            cfg_text = clean_config_output(raw_cfg)
            if len(cfg_text.strip()) < 20:
                tr.raw["config"] = "<配置内容为空，未保存>"
                continue
            sha = config_sha256(cfg_text)
            snap: dict[str, Any] = {"sha256": sha[:12], "compared": False, "changed_since_last": False, "diff": ""}
            if history is not None:
                prev = history.previous_snapshot(tr.id)
                if prev is not None:
                    snap["compared"] = True
                    snap["previous_run_id"] = prev["run_id"]
                    snap["previous_created_at"] = prev["created_at"]
                    prev_cfg = normalize_config(prev["config_text"])
                    if config_sha256(prev_cfg) != sha:
                        diff_text, stats = make_redacted_diff(prev_cfg, cfg_text)
                        snap["changed_since_last"] = True
                        snap["diff"] = diff_text
                        snap["stats"] = stats
                        tr.findings.append(Finding(
                            rule_id=f"{rule_prefix(tr.os)}.config.changed", severity="warning", target_id=tr.id,
                            target_name=tr.name, region=tr.region, category="config",
                            title="设备配置与上次巡检相比发生变化",
                            detail=f"新增 {stats['added_lines']} 行，删除 {stats['removed_lines']} 行（敏感行已脱敏，完整差异见报告）",
                            actual=f"+{stats['added_lines']} / -{stats['removed_lines']}",
                            expected="与上次一致", suggestion="请核对变更是否经过审批；如为计划内变更可忽略。", source="ssh",
                        ))
                    else:
                        snap["stats"] = {"added_lines": 0, "removed_lines": 0}
                history.save_snapshot(
                    tr.id, run_id, tr.collected_at, cfg_text, sha,
                    snap.get("diff", ""), snap.get("stats", {"added_lines": 0, "removed_lines": 0}),
                )
                tr.raw["config"] = "<设备配置已保存到本地基线库 data/history.db，不在报告中明文展示>"
            else:
                snap["note"] = "未启用历史记录"
                tr.raw["config"] = "<配置采集成功，但未启用历史记录>"
            tr.config_snapshot = snap
    finally:
        if history is not None:
            history.close()

    # Zabbix 汇总（只读：优先 API Token；未配置 Token 时经指定 Zabbix 服务器 SSH 只读查询数据库）
    zabbix_summary: dict[str, Any]
    zcfg = inventory.zabbix or {}
    if not use_zabbix or not zcfg.get("enabled", False):
        zabbix_summary = {"status": "skipped", "message": "已关闭 Zabbix 数据汇总", "findings": [], "hosts": []}
    else:
        token_env = str(zcfg.get("token_env", "ZABBIX_TOKEN"))
        token = resolve_zabbix_token(zcfg)
        zres: dict[str, Any] | None = None
        zabbix_error: str | None = None
        if token:
            try:
                from .zabbix import collect_zabbix

                zres = collect_zabbix(zcfg, token, devices)
            except Exception as exc:  # noqa: BLE001
                zabbix_error = f"{type(exc).__name__}: {exc}"
        elif zcfg.get("ssh_db_fallback"):
            try:
                from .zabbix import ZabbixError, collect_zabbix_ssh_db

                zdev_id = str(zcfg.get("ssh_device_id", "")).strip()
                zdev = next((d for d in inventory.devices if d.id == zdev_id), None)
                if zdev is None:
                    raise ZabbixError(f"未在资产清单中找到 Zabbix 服务器设备 id={zdev_id}")
                zpw = secrets.get(zdev.id, "")
                if not zpw:
                    try:
                        zpw = resolver.get(
                            zdev.password_env,
                            prompt_label=f"{zdev.name} ({zdev.username}@{zdev.host})",
                            scrt_session=zdev.scrt_session, password_enc=zdev.password_enc,
                            session_file=zdev.session_file, host=zdev.host, username=zdev.username,
                        )
                    except SecretError as exc:
                        raise ZabbixError(f"无法获取 Zabbix 服务器 SSH 凭据: {exc}") from exc
                zres = collect_zabbix_ssh_db(zcfg, zdev, zpw, zdev.port, devices)
            except Exception as exc:  # noqa: BLE001
                zabbix_error = f"{type(exc).__name__}: {exc}"
        else:
            zabbix_summary = {
                "status": "skipped",
                "message": f"未配置环境变量 {token_env} / 本地加密 Token，且未启用 ssh_db_fallback，已跳过 Zabbix 数据汇总",
                "findings": [], "hosts": [],
            }
            echo(f"  ! {zabbix_summary['message']}")

        if zres is not None:
            attached = zres.pop("_attached_by_device", {})
            all_findings = zres.pop("findings", [])
            by_id = {t.id: t for t in result.targets}
            unmapped_findings: list[dict[str, Any]] = []
            for f in all_findings:
                tid = f.get("target_id", "")
                if tid in by_id:
                    by_id[tid].findings.append(Finding(**f))
                else:
                    unmapped_findings.append(f)
            for tid, entry in attached.items():
                if tid in by_id:
                    by_id[tid].zabbix = entry
            zres["findings"] = unmapped_findings
            zabbix_summary = zres
            mode = "只读数据库查询" if zres.get("source") == "ssh_db" else "API"
            echo(f"  - Zabbix 汇总完成（{mode}）：{zres.get('host_count', 0)} 台纳管主机，当前问题 {zres.get('problem_count', 0)} 条")
        elif zabbix_error is not None:
            zabbix_summary = {"status": "error", "message": zabbix_error, "findings": [], "hosts": []}
            echo(f"  ! Zabbix 汇总失败：{zabbix_error}")
    result.zabbix = zabbix_summary

    # 其他常用监控工具只读汇总（Prometheus / Grafana / Nagios / Nightingale / WGCLOUD）
    if not use_zabbix:
        monitoring_summary: dict[str, Any] = {"status": "skipped", "message": "已关闭监控汇总", "tools": []}
    else:
        try:
            from .monitoring import collect_monitoring

            monitoring_summary = collect_monitoring(inventory.monitoring or {})
            for mt in monitoring_summary.get("tools", []):
                if mt.get("status") == "ok":
                    tc = mt.get("target_count")
                    echo(f"  - 监控汇总 {mt.get('label')}：对象 {tc if tc is not None else '—'} 个，当前问题 {mt.get('problem_count', 0)} 条")
                else:
                    echo(f"  ! 监控汇总 {mt.get('label')} 失败：{mt.get('message')}")
        except Exception as exc:  # noqa: BLE001
            monitoring_summary = {"status": "error", "message": f"{type(exc).__name__}: {exc}", "tools": []}
    result.monitoring = monitoring_summary
    result.suppressed = suppressed_entries

    if inventory.suppressions:
        before = len(result.suppressed)
        apply_suppressions(result, inventory.suppressions)
        added = len(result.suppressed) - before
        total = len(result.suppressed)
        if total:
            msg = f"  - 已按清单 suppressions 忽略 {total} 项（详见报告“已忽略项”）"
            if added:
                msg += f"，其中 Zabbix 项 {added} 条"
            echo(msg)

    result.finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    result.duration_sec = time.time() - started_wall
    result.compute_summary()

    from .report import generate_reports

    out_dir = inventory.report_dir() / run_id
    paths = generate_reports(result, out_dir, save_raw=save_raw)
    paths["latest_html"] = str(_update_latest(inventory.report_dir(), paths["html"]))
    latest_hw = inventory.report_dir() / "latest_hardware.csv"
    if latest_hw.is_file():
        paths["latest_hardware_csv"] = str(latest_hw)

    if use_history:
        history2 = HistoryStore(inventory.data_dir() / "history.db")
        try:
            history2.save_run(result, str(out_dir))
        finally:
            history2.close()
    return result, paths


def _secret_missing_result(dev: Device, message: str) -> TargetResult:
    return TargetResult(
        id=dev.id, name=dev.name, region=dev.region, os=dev.os, role=dev.role, model=dev.model,
        host=dev.host, port=dev.port, username=dev.username, tags=list(dev.tags),
        monitored_interfaces=list(dev.monitored_interfaces),
        status="error", error=message, collected_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        findings=[Finding(
            rule_id="config.missing_secret", severity="critical", target_id=dev.id, target_name=dev.name,
            region=dev.region, category="connection", title="缺少登录凭据，未执行巡检", detail=message,
            actual="缺少凭据", expected="已配置",
            suggestion=("请在资产中填写密码或会话文件，或在 .env / 环境变量中填写 "
                        f"{dev.password_env or '对应密码变量'}。"), source="connection",
        )],
    )


def _update_latest(report_root: Path, html_path: str) -> Path:
    import shutil

    latest = report_root / "latest.html"
    try:
        shutil.copyfile(html_path, latest)
        latest_summary = report_root / "latest_summary.json"
        summary_src = Path(html_path).with_name("summary.json")
        if summary_src.is_file():
            shutil.copyfile(summary_src, latest_summary)
        latest_hw = report_root / "latest_hardware.csv"
        hw_src = Path(html_path).with_name("hardware.csv")
        if hw_src.is_file():
            shutil.copyfile(hw_src, latest_hw)
        elif latest_hw.is_file():
            latest_hw.unlink()
    except OSError:
        pass
    return latest
