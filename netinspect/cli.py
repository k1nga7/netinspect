"""netinspect 命令行入口。"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import __version__
from .cleanup import cleanup_old
from .config import ConfigError, Inventory, load_dotenv, load_inventory, load_thresholds, resolve_zabbix_token
from .history import HistoryStore
from .models import SEVERITY_LABEL
from .runner import run_inspection
from .secrets import SecretError, SecretResolver, check_device_credentials
from .vendors import NETWORK_OS, os_label, os_short, rule_prefix

_PACKAGE_ROOT = Path(__file__).resolve().parent.parent


def _setup_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass


def _default_inventory() -> Path:
    cwd = Path.cwd() / "config" / "inventory.yaml"
    if cwd.is_file():
        return cwd
    return _PACKAGE_ROOT / "config" / "inventory.yaml"


def _load_inventory(args: argparse.Namespace) -> Inventory:
    path = Path(args.inventory).expanduser() if args.inventory else _default_inventory()
    load_dotenv([Path.cwd() / ".env", _PACKAGE_ROOT / ".env", path.expanduser().resolve().parent.parent / ".env"])
    return load_inventory(path)


def _default_thresholds(inv: Inventory, value: str | None) -> Path | None:
    if value:
        return Path(value)
    p = inv.path.parent / "thresholds.yaml"
    if p.is_file():
        return p
    p2 = _PACKAGE_ROOT / "config" / "thresholds.yaml"
    return p2 if p2.is_file() else None


def cmd_run(args: argparse.Namespace) -> int:
    inv = _load_inventory(args)
    regions = [x.strip() for x in args.region.split(",") if x.strip()] if args.region else None
    only = [x.strip() for x in args.only.split(",") if x.strip()] if args.only else None
    tags = [x.strip() for x in args.tags.split(",") if x.strip()] if args.tags else None
    result, paths = run_inspection(
        inv, regions=regions, only_ids=only, tags=tags, include_disabled=args.include_disabled,
        use_zabbix=not args.no_zabbix, use_history=not args.no_history, parallel=args.parallel,
        save_raw=not args.no_raw, thresholds_path=_default_thresholds(inv, args.thresholds),
        echo=print,
    )
    findings = result.all_findings
    print()
    print("=" * 72)
    print(f"巡检完成：{result.summary['health_label']}（严重 {result.summary['severity_counts']['critical']} / "
          f"警告 {result.summary['severity_counts']['warning']} / 提示 {result.summary['severity_counts']['info']}），"
          f"耗时 {result.duration_sec:.1f} 秒")
    if findings:
        print("-" * 72)
        print("发现项：")
        for f in findings:
            mark = {"critical": "[严重]", "warning": "[警告]", "info": "[提示]"}.get(f.severity, "[信息]")
            line = f"{mark} {f.region} {f.target_name} | {f.title}"
            if f.detail:
                line += f" —— {f.detail}"
            print("  " + line[:300] + ("..." if len(line) > 300 else ""))
    else:
        print("未发现异常。")
    print("-" * 72)
    print(f"HTML 报告：{paths['html']}")
    print(f"最新报告：  {paths['latest_html']}")
    print(f"JSON 数据：{paths['json']}")
    print(f"CSV 汇总： {paths['csv']}")
    if paths.get("hardware_csv"):
        print(f"硬件清单： {paths['hardware_csv']}")
    print("=" * 72)
    if args.open:
        try:
            webbrowser.open(Path(paths["latest_html"]).resolve().as_uri())
        except Exception:  # noqa: BLE001
            pass
    if result.summary["severity_counts"]["critical"] > 0:
        return 2
    if result.summary["severity_counts"]["warning"] > 0:
        return 1
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    inv = _load_inventory(args)
    print(f"资产清单：{inv.path}")
    header = f"{'ID':<24} {'区域':<4} {'名称':<24} {'类型/型号':<22} {'地址':<24} {'用户':<12} {'状态':<6} 凭据来源"
    print(header)
    print("-" * 140)
    for d in inv.devices:
        kind = "Linux" if d.os == "linux" else f"{os_short(d.os)}/{d.role}"
        addr = f"{d.host}:{d.port}"
        state = "启用" if d.enabled else "停用"
        cred = check_device_credentials(d)
        print(f"{d.id:<24} {d.region:<4} {d.name:<24} {kind + ' ' + d.model:<22} {addr:<24} {d.username:<12} {state:<6} {cred}")
    return 0


def _tcp_probe(host: str, port: int, timeout: float = 3.0) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, ""
    except OSError as exc:
        return False, str(exc)


def cmd_check(args: argparse.Namespace) -> int:
    inv = _load_inventory(args)
    thresholds = load_thresholds(_default_thresholds(inv, args.thresholds))
    print(f"资产清单：{inv.path}")
    print(f"设备数量：{len(inv.devices)}（启用 {sum(1 for d in inv.devices if d.enabled)}，停用 {sum(1 for d in inv.devices if not d.enabled)}）")
    net_keys = " / ".join(rule_prefix(x) for x in NETWORK_OS)
    print(f"阈值配置：linux {len(thresholds.get('linux', {}))} 项，网络设备（{net_keys}，共用默认值，可按厂商覆盖）")
    print("支持的网络设备类型：" + "，".join(f"{os_label(os_name)}({os_name})" for os_name in NETWORK_OS))
    devices = [d for d in inv.devices if d.enabled]
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(devices)))) as pool:
        probes = {d.id: pool.submit(_tcp_probe, d.host, d.port) for d in devices}
    cred_sources = {d.id: check_device_credentials(d) for d in devices}
    missing = [d for d in devices if cred_sources[d.id].startswith("缺失")]
    unreachable: list[Any] = []
    print("\n连通性与凭据检查：")
    for d in devices:
        ok, err = probes[d.id].result()
        cred_ok = not cred_sources[d.id].startswith("缺失")
        status = "TCP 可达" if ok else f"不可达（{err[:60]}）"
        if not ok:
            unreachable.append(d)
        print(f"  {d.region} {d.name:<22} {d.host}:{d.port:<5} {status:<36} 凭据:{'已配置' if cred_ok else '缺失'}（{cred_sources[d.id]}）")
    zcfg = inv.zabbix or {}
    if zcfg.get("enabled", False):
        token_env = str(zcfg.get("token_env", "ZABBIX_TOKEN"))
        if not zcfg.get("enabled", False):
            zmsg = "未启用"
        elif resolve_zabbix_token(zcfg):
            zmsg = "已配置（只读 API）"
        elif zcfg.get("ssh_db_fallback"):
            zdev = next((d for d in inv.devices if d.id == zcfg.get("ssh_device_id")), None)
            zmsg = (f"未配置（将经 {zdev.name if zdev else zcfg.get('ssh_device_id')} SSH 只读查询数据库）")
        else:
            zmsg = "未配置（将跳过 Zabbix 汇总）"
        print(f"\nZabbix：{zcfg.get('url')}  Token({token_env}): {zmsg}")
    if missing:
        print(f"\n缺少可用凭据（{len(missing)} 台）：")
        for d in missing:
            hint = f" / password_env={d.password_env}" if d.password_env else ""
            print(f"  - {d.name}: {cred_sources[d.id]}{hint}")
        print("  请在资产中填写密码或会话文件，或在 .env 中填写对应密码变量后重试。")
    if unreachable:
        print(f"\n不可达目标 {len(unreachable)} 台：" + ", ".join(d.name for d in unreachable))
        print("  请检查本机网络、目标端口与防火墙策略。")
    if not unreachable and not missing:
        print("\n检查通过。")
        return 0
    return 1


def cmd_history(args: argparse.Namespace) -> int:
    inv = _load_inventory(args)
    store = HistoryStore(inv.data_dir() / "history.db")
    try:
        runs = store.list_runs(args.limit)
    finally:
        store.close()
    if not runs:
        print("暂无历史巡检记录。")
        return 0
    print(f"{'巡检编号':<18} {'开始时间':<20} {'状态':<8} {'目标':>4} {'严重':>4} {'警告':>4} {'提示':>4}  报告目录")
    for r in runs:
        s = r.get("summary", {})
        sev = s.get("severity_counts", {})
        health = {"ok": "正常", "warning": "告警", "critical": "严重"}.get(r.get("health", ""), r.get("health", ""))
        print(f"{r['run_id']:<18} {r.get('started_at', ''):<20} {health:<8} {s.get('total_targets', 0):>4} "
              f"{sev.get('critical', 0):>4} {sev.get('warning', 0):>4} {sev.get('info', 0):>4}  {r.get('report_dir', '')}")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    inv = _load_inventory(args)
    dev = next((d for d in inv.devices if d.id == args.device), None)
    if not dev:
        print(f"未知设备 id: {args.device}", file=sys.stderr)
        return 3
    store = HistoryStore(inv.data_dir() / "history.db")
    try:
        snap = store.latest_snapshot(dev.id)
    finally:
        store.close()
    if not snap:
        print(f"设备 {dev.name} 暂无配置快照。")
        return 0
    print(f"设备：{dev.name} ({dev.id})  最近快照：{snap['created_at']}  巡检编号：{snap['run_id']}")
    if snap.get("diff_text"):
        print("与上一次快照的差异（敏感行已脱敏）：\n")
        print(snap["diff_text"])
    else:
        print("与上一次快照相比无变化（或这是首次采集）。")
    return 0


def cmd_cleanup(args: argparse.Namespace) -> int:
    inv = _load_inventory(args)
    root = inv.path.parent.parent
    reports_sub = str(inv.report_dir().resolve().relative_to(root)) if inv.report_dir().resolve().is_relative_to(root) else "reports"
    data_sub = str(inv.data_dir().resolve().relative_to(root)) if inv.data_dir().resolve().is_relative_to(root) else "data"
    res = cleanup_old(root, data_subdir=data_sub, reports_subdir=reports_sub)
    kept = res.get("kept_run") or "（无）"
    print(f"清理完成：保留最新巡检 {kept}")
    print(f"  删除旧报告目录 {len(res['removed_report_dirs'])} 个，旧历史巡检 {res['removed_history_runs']} 条，"
          f"旧配置快照 {res['removed_history_snapshots']} 条")
    print(f"  删除备份/杂项文件 {len(res['removed_files'])} 个，缓存目录 {len(res['removed_caches'])} 个")
    return 0


def cmd_gui(args: argparse.Namespace) -> int:
    from .gui import main as gui_main

    return gui_main()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netinspect", description="网络自动化巡检工具（网络设备 + Linux 服务器 + Zabbix 监控汇总 · 只读巡检）")
    parser.add_argument("--version", action="version", version=f"netinspect {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="执行巡检并生成中文报告")
    p_run.add_argument("-i", "--inventory", help="资产清单 YAML 路径（默认 config/inventory.yaml）")
    p_run.add_argument("--region", "-g", help="按区域筛选，逗号分隔，如 HQ 或 HQ,BRANCH（支持资产中自建的区域代码）")
    p_run.add_argument("--only", help="只巡检指定设备 id，逗号分隔")
    p_run.add_argument("--tags", help="按标签筛选，逗号分隔，如 network 或 linux")
    p_run.add_argument("--include-disabled", action="store_true", help="包含 enabled:false 的设备")
    p_run.add_argument("--no-zabbix", action="store_true", help="跳过 Zabbix 数据汇总")
    p_run.add_argument("--no-history", action="store_true", help="不读写 SQLite 历史与配置基线")
    p_run.add_argument("--no-raw", action="store_true", help="报告目录不保存原始命令输出")
    p_run.add_argument("--parallel", type=int, help="并发数（默认读取 inventory settings.parallel）")
    p_run.add_argument("--thresholds", help="阈值 YAML 路径（默认 config/thresholds.yaml）")
    p_run.add_argument("--open", action="store_true", help="完成后用默认浏览器打开 HTML 报告")
    p_run.set_defaults(func=cmd_run)

    p_list = sub.add_parser("list", help="列出资产清单与凭据配置情况")
    p_list.add_argument("-i", "--inventory", help="资产清单 YAML 路径")
    p_list.set_defaults(func=cmd_list)

    p_check = sub.add_parser("check", help="校验清单、凭据、TCP 连通性与 Zabbix 只读接入方式")
    p_check.add_argument("-i", "--inventory", help="资产清单 YAML 路径")
    p_check.add_argument("--thresholds", help="阈值 YAML 路径")
    p_check.set_defaults(func=cmd_check)

    p_hist = sub.add_parser("history", help="查看历史巡检记录")
    p_hist.add_argument("-i", "--inventory", help="资产清单 YAML 路径")
    p_hist.add_argument("-n", "--limit", type=int, default=10, help="显示最近 N 次（默认 10）")
    p_hist.set_defaults(func=cmd_history)

    p_diff = sub.add_parser("diff", help="查看某台网络设备最近一次配置变化")
    p_diff.add_argument("-i", "--inventory", help="资产清单 YAML 路径")
    p_diff.add_argument("--device", required=True, help="设备 id，如 hq-switch")
    p_diff.set_defaults(func=cmd_diff)

    p_clean = sub.add_parser("cleanup", help="清理旧巡检报告、旧历史记录与缓存备份，仅保留最新一次")
    p_clean.add_argument("-i", "--inventory", help="资产清单 YAML 路径")
    p_clean.set_defaults(func=cmd_cleanup)

    p_gui = sub.add_parser("gui", help="启动图形界面")
    p_gui.set_defaults(func=cmd_gui)
    return parser


def main(argv: list[str] | None = None) -> int:
    _setup_console()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        rc = args.func(args)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        rc = 3
    except SecretError as exc:
        print(f"凭据错误：{exc}", file=sys.stderr)
        rc = 3
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        rc = 130
    if argv is None:
        sys.exit(rc)
    return rc


if __name__ == "__main__":
    main()
