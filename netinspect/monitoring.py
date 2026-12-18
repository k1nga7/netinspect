"""常用监控工具只读对接：Prometheus / Grafana / Nagios / Nightingale（夜莺）/ WGCLOUD。

- 仅发送只读 GET 请求（各工具公开/内置 HTTP API），不修改任何监控配置。
- Token / 密码支持环境变量或本地加密存储（token_enc / password_enc），不写入日志、报告或明文配置。
- Zabbix 仍由 zabbix.py 负责（API 或 SSH 只读数据库查询）；本模块处理其余监控工具。
"""
from __future__ import annotations

import os
import re
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

TOOL_ORDER = ("prometheus", "grafana", "nagios", "nightingale", "wgcloud")
# Zabbix 监控网段白名单默认值：常用内网网段 + 回环地址（IDC/公网主机仍由排除关键字与白名单过滤）
DEFAULT_ZABBIX_INCLUDE_NETWORKS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
TOOL_META: dict[str, dict[str, Any]] = {
    "prometheus": {
        "label": "Prometheus",
        "url_hint": "例：http://prometheus.example.internal:9090",
        "status_path": "",
        "status_path_label": "（未使用；Prometheus 固定调用 /api/v1/targets 与 /api/v1/alerts）",
        "description": "只读调用 /api/v1/targets 与 /api/v1/alerts，汇总抓取目标数与 firing 告警。",
    },
    "grafana": {
        "label": "Grafana",
        "url_hint": "例：http://grafana.example.internal:3000",
        "status_path": "",
        "status_path_label": "（未使用；Grafana 固定调用 /api/health、/api/search 与告警接口）",
        "description": "只读调用 /api/health、/api/search（Dashboard 数量）与告警接口，汇总 Dashboard 数与告警。",
    },
    "nagios": {
        "label": "Nagios",
        "url_hint": "例：http://nagios.example.internal/nagios",
        "status_path": "/cgi-bin/statusjson.cgi?query=servicelist&formatoptions=json",
        "status_path_label": "状态接口路径（Nagios Core 需启用 JSON CGI）",
        "description": "只读调用 Nagios Core 状态 JSON CGI，汇总主机/服务数与告警状态。",
    },
    "nightingale": {
        "label": "Nightingale（夜莺）",
        "url_hint": "例：http://n9e.example.internal:17000",
        "status_path": "/api/n9e/self/status",
        "status_path_label": "状态接口路径（不同版本路径可能不同，可按实际 API 调整）",
        "description": "只读调用夜莺 HTTP API（默认 /api/n9e/self/status，可通过 Token 认证），自动识别主机/告警列表。",
    },
    "wgcloud": {
        "label": "WGCLOUD",
        "url_hint": "例：http://wgcloud.example.internal:9999",
        "status_path": "/api/host/list",
        "status_path_label": "状态接口路径（WGCLOUD 各版本 API 不同，可按实际接口调整；留空则仅探测首页）",
        "description": "只读调用 WGCLOUD HTTP API（可配置状态接口路径与 Token/登录凭据），自动识别主机/告警列表。",
    },
}


class MonitorError(Exception):
    pass


def tool_label(tool: str) -> str:
    meta = TOOL_META.get(tool)
    if meta:
        return str(meta["label"])
    if tool == "zabbix":
        return "Zabbix"
    return tool


def monitoring_summary_text(zcfg: dict[str, Any], monitoring: dict[str, Any] | None = None) -> str:
    """首页/监控汇总页显示的配置状态摘要（不含任何 Token/密码）。"""
    zcfg = zcfg or {}
    parts: list[str] = []
    if zcfg.get("enabled"):
        parts.append("Zabbix")
    for tool in TOOL_ORDER:
        cfg = (monitoring or {}).get(tool) or {}
        if isinstance(cfg, dict) and cfg.get("enabled"):
            parts.append(tool_label(tool))
    if not parts:
        return "当前：未启用任何监控工具"
    return "当前已启用：" + "、".join(parts)


def resolve_tool_secret(cfg: dict[str, Any], enc_key: str, env_key: str) -> str:
    """解析监控工具的 Token/密码：环境变量优先，其次本地加密存储。"""
    cfg = cfg or {}
    env_name = str(cfg.get(env_key) or "").strip()
    if env_name:
        val = os.environ.get(env_name, "").strip()
        if val:
            return val
    enc = str(cfg.get(enc_key) or "").strip()
    if enc:
        try:
            from .credstore import decrypt_secret

            return str(decrypt_secret(enc) or "").strip()
        except Exception:  # noqa: BLE001
            return ""
    return ""


def _as_bool(value: Any, default: bool = True) -> bool:
    """把 YAML/GUI 读到的布尔值或字符串（false/0/no/off）统一转换为 bool。"""
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("0", "false", "no", "off", ""):
            return False
        if text in ("1", "true", "yes", "on"):
            return True
        return default
    if value is None:
        return default
    return bool(value)


def _get_json(url: str, cfg: dict[str, Any], timeout: int | None = None,
              extra_headers: dict[str, str] | None = None) -> Any:
    import requests

    headers = {"Accept": "application/json", "User-Agent": "netinspect-monitoring/0.3"}
    token = resolve_tool_secret(cfg, "token_enc", "token_env")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)
    username = str(cfg.get("username") or "").strip()
    password = resolve_tool_secret(cfg, "password_enc", "password_env")
    auth = (username, password) if username and password else None
    verify = _as_bool(cfg.get("verify_ssl", True), True)
    tmo = int(timeout or cfg.get("timeout", 15) or 15)
    tmo = max(1, tmo)
    try:
        # 连接超时与读取超时分开设置，避免不可达地址长时间占用
        resp = requests.get(url, headers=headers, auth=auth, timeout=(min(4, tmo), tmo), verify=verify)
    except Exception as exc:  # noqa: BLE001
        raise MonitorError(f"无法连接 {url}：{type(exc).__name__}: {exc}") from exc
    if resp.status_code >= 400:
        raise MonitorError(f"HTTP {resp.status_code}（{url}）")
    try:
        return resp.json()
    except ValueError as exc:
        raise MonitorError(f"接口返回非 JSON 内容（{url}）") from exc


def _base_url(cfg: dict[str, Any]) -> str:
    return str(cfg.get("url") or "").strip().rstrip("/")


def _url_norm(url: str) -> str:
    raw = str(url or "").strip()
    if raw and not re.match(r"^https?://", raw, re.I):
        raw = "http://" + raw
    return raw


def _base_candidates(url: str, ui_roots: set[str] | tuple[str, ...] = ()) -> list[str]:
    """把用户填写的管理页面地址归一化为若干可能的服务根地址（去页面路径、保留子路径并回退到站点根）。"""
    raw = _url_norm(url)
    if not raw:
        return []
    try:
        p = urlsplit(raw)
    except ValueError:
        return []
    origin = f"{p.scheme}://{p.netloc}"
    segs = [s for s in p.path.split("/") if s]
    if segs and segs[-1].lower().endswith((".html", ".htm", ".php", ".jsp", ".asp", ".aspx")):
        segs = segs[:-1]
    roots = {s.lower() for s in ui_roots}
    if roots:
        for i, seg in enumerate(segs):
            if seg.lower() in roots:
                segs = segs[:i]
                break
    base = origin + ("/" + "/".join(segs) if segs else "")
    out = [base.rstrip("/")]
    if base.rstrip("/") != origin:
        out.append(origin)
    return out


# ---------------------------------------------------------------------------
# Zabbix 地址自动识别（支持填写管理页面地址）
# ---------------------------------------------------------------------------

def zabbix_api_candidates(url: str) -> list[str]:
    """从用户填写的 Zabbix 页面/API 地址推导可能的 api_jsonrpc.php 地址。"""
    raw = _url_norm(url)
    if not raw:
        return []
    try:
        p = urlsplit(raw)
    except ValueError:
        return []
    origin = f"{p.scheme}://{p.netloc}"
    path = p.path.rstrip("/")
    low = path.lower()
    out: list[str] = []

    def add(u: str) -> None:
        u = u.rstrip("/")
        if u and u not in out:
            out.append(u)

    if low.endswith("api_jsonrpc.php"):
        add(origin + path)
        add(origin + "/api_jsonrpc.php")
        add(origin + "/zabbix/api_jsonrpc.php")
    else:
        if segs := [s for s in path.split("/") if s]:
            # 去掉 index.php / 页面文件名，保留子目录（如 /zabbix）
            if segs[-1].lower().endswith((".php", ".html", ".htm")):
                segs = segs[:-1]
            # 若填的是 /zabbix/index.php 之类，segs 为 ["zabbix"]；若填的是 /api_jsonrpc.php 已在上方处理
            base = origin + ("/" + "/".join(segs) if segs else "")
            add(base + "/api_jsonrpc.php")
        add(origin + "/zabbix/api_jsonrpc.php")
        add(origin + "/api_jsonrpc.php")
    return out


def discover_zabbix_api(url: str, cfg: dict[str, Any] | None = None) -> str | None:
    """探测可用的 Zabbix JSON-RPC 接口地址：依次尝试推导出的 api_jsonrpc.php。"""
    cfg = cfg or {}
    try:
        import requests
    except Exception:  # noqa: BLE001
        return None
    timeout = max(1, min(int(cfg.get("timeout", 15) or 15), 6))
    verify = _as_bool(cfg.get("verify_ssl", True), True)
    payload = {"jsonrpc": "2.0", "method": "apiinfo.version", "params": {}, "id": 1}
    for cand in zabbix_api_candidates(url):
        try:
            resp = requests.post(cand, json=payload, timeout=(min(3, timeout), timeout), verify=verify,
                                 headers={"Content-Type": "application/json-rpc", "Accept": "application/json"})
        except Exception:  # noqa: BLE001
            # 连接失败/超时通常意味着主机或端口不可达，同一主机的其他路径也无需继续等待
            break
        if resp.status_code >= 500:
            continue
        try:
            data = resp.json()
        except Exception:  # noqa: BLE001
            continue
        if isinstance(data, dict) and ("jsonrpc" in data or "result" in data or "error" in data):
            return cand
    return None


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _problem(name: str, severity: str = "warning", since: Any = "", detail: str = "") -> dict[str, Any]:
    return {
        "name": str(name or "未命名告警"),
        "severity": severity if severity in ("critical", "warning", "info") else "warning",
        "since": str(since or ""),
        "detail": str(detail or ""),
    }


def _sev_from(value: Any) -> str:
    low = str(value or "").strip().lower()
    if low in ("critical", "disaster", "high", "fatal", "emergency", "alert", "5", "4"):
        return "critical"
    if low in ("info", "information", "low", "none", "1"):
        return "info"
    return "warning"


def _result(tool: str, cfg: dict[str, Any], **kw: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "tool": tool, "label": tool_label(tool), "status": "ok", "message": "",
        "url": _base_url(cfg), "target_count": None, "problem_count": 0, "problems": [],
        "retrieved_at": _now(),
    }
    out.update(kw)
    out["problems"] = list(out.get("problems") or [])
    out["problem_count"] = len(out["problems"]) if kw.get("problem_count") is None else kw.get("problem_count")
    return out


# ---------------------------------------------------------------------------
# Prometheus
# ---------------------------------------------------------------------------

def collect_prometheus(cfg: dict[str, Any]) -> dict[str, Any]:
    raw_url = str(cfg.get("url") or "").strip()
    if not raw_url:
        raise MonitorError("未配置 Prometheus 地址")
    bases = _base_candidates(raw_url, {"graph", "query", "targets", "alerts", "rules", "status",
                                       "tsdb-status", "service-discovery", "new", "classic", "graph.html"})
    last_err = ""
    for base in bases:
        problems: list[dict[str, Any]] = []
        target_count: int | None = None
        errors: list[str] = []
        targets_ok = alerts_ok = False
        try:
            tdata = _get_json(f"{base}/api/v1/targets", cfg)
            active = ((tdata.get("data") or {}).get("activeTargets") if isinstance(tdata, dict) else None)
            if isinstance(tdata, dict) and isinstance(tdata.get("data"), dict):
                targets_ok = True
                active = active or []
                target_count = len(active)
                for t in active:
                    if not isinstance(t, dict):
                        continue
                    if str(t.get("health", "")).lower() != "up":
                        labels = t.get("labels") or {}
                        job = labels.get("job", "")
                        inst = labels.get("instance", "") or t.get("scrapeUrl", "")
                        problems.append(_problem(f"抓取目标异常：{job}/{inst}", "warning", "", t.get("lastError", "")))
            else:
                errors.append(f"{base}/api/v1/targets 返回非 Prometheus 格式")
        except MonitorError as exc:
            errors.append(str(exc))
            if str(exc).startswith("无法连接"):
                last_err = str(exc)
                break
        try:
            adata = _get_json(f"{base}/api/v1/alerts", cfg)
            if isinstance(adata, dict) and isinstance(adata.get("data"), dict) and isinstance(adata["data"].get("alerts"), list):
                alerts_ok = True
                for a in adata["data"]["alerts"]:
                    if not isinstance(a, dict) or str(a.get("state", "")).lower() != "firing":
                        continue
                    labels = a.get("labels") or {}
                    ann = a.get("annotations") or {}
                    name = ann.get("summary") or labels.get("alertname") or "Prometheus 告警"
                    detail = ann.get("description") or labels.get("alertname", "")
                    problems.append(_problem(name, _sev_from(labels.get("severity")), a.get("activeAt", ""), detail))
            else:
                errors.append(f"{base}/api/v1/alerts 返回非 Prometheus 格式")
        except MonitorError as exc:
            errors.append(str(exc))
        if targets_ok or alerts_ok:
            msg = "；".join(errors) if errors else ""
            return _result("prometheus", cfg, target_count=target_count, problems=problems, message=msg, url=base)
        last_err = "；".join(errors) or "无响应"
    raise MonitorError(f"无法访问 Prometheus API（已自动尝试 {len(bases)} 个地址，可填写 Prometheus 首页或服务地址）：{last_err}")


# ---------------------------------------------------------------------------
# Grafana
# ---------------------------------------------------------------------------

def collect_grafana(cfg: dict[str, Any]) -> dict[str, Any]:
    raw_url = str(cfg.get("url") or "").strip()
    if not raw_url:
        raise MonitorError("未配置 Grafana 地址")
    bases = _base_candidates(raw_url, {"login", "d", "explore", "alerting", "dashboards", "admin",
                                       "connections", "org", "profile", "logout", "plugins", "invite"})
    last_err = ""
    for base in bases:
        try:
            health = _get_json(f"{base}/api/health", cfg)
        except MonitorError as exc:
            last_err = str(exc)
            if str(exc).startswith("无法连接"):
                break
            continue
        if not isinstance(health, dict):
            last_err = f"{base}/api/health 返回非 Grafana 格式"
            continue
        version = health.get("version", "")
        target_count: int | None = None
        try:
            dash = _get_json(f"{base}/api/search?type=dash-db&limit=5000", cfg)
            if isinstance(dash, list):
                target_count = len(dash)
        except MonitorError:
            target_count = None
        problems: list[dict[str, Any]] = []
        alerts_err = ""
        try:
            raw = _get_json(f"{base}/api/alertmanager/grafana/api/v2/alerts", cfg)
            entries = raw if isinstance(raw, list) else []
            for a in entries:
                if not isinstance(a, dict):
                    continue
                status = a.get("status") or {}
                state = str((status.get("state") if isinstance(status, dict) else status) or a.get("state") or "").lower()
                if state not in ("active", "firing", "suppressed"):
                    continue
                labels = a.get("labels") or {}
                ann = a.get("annotations") or {}
                problems.append(_problem(
                    labels.get("alertname") or ann.get("summary") or "Grafana 告警",
                    _sev_from(labels.get("severity")), a.get("startsAt", ""),
                    ann.get("summary") or ann.get("description", "")))
        except MonitorError:
            try:
                raw = _get_json(f"{base}/api/alerts", cfg)
                entries = raw if isinstance(raw, list) else []
                for a in entries:
                    if not isinstance(a, dict) or str(a.get("state", "")).lower() != "alerting":
                        continue
                    problems.append(_problem(a.get("name") or "Grafana 告警", _sev_from(a.get("severity")),
                                             a.get("newStateDate", ""), a.get("message", "")))
            except MonitorError as exc:
                alerts_err = str(exc)
        msg = f"Grafana 版本 {version}" if version else ""
        if alerts_err:
            msg = (msg + "；" if msg else "") + f"告警接口不可用：{alerts_err}"
        return _result("grafana", cfg, target_count=target_count, problems=problems, message=msg, url=base)
    raise MonitorError(f"无法访问 Grafana API（已自动尝试 {len(bases)} 个地址，可填写 Grafana 首页地址）：{last_err}")


# ---------------------------------------------------------------------------
# Nagios / Nightingale / WGCLOUD（灵活解析状态 JSON）
# ---------------------------------------------------------------------------

_OK_WORDS = {"0", "ok", "up", "normal", "running", "online", "healthy", "success", "okay", "resolved", "closed", "inactive", "paused", "1"}
_BAD_WORDS = {"2", "3", "4", "5", "down", "critical", "warning", "unknown", "unreachable", "offline", "firing", "alerting",
              "active", "pending", "error", "abnormal", "disaster", "major", "minor", "high", "low"}
_STATE_KEYS = ("current_state", "state", "state_str", "status", "status_str", "level", "severity", "health", "alert_state")
_NAME_KEYS = ("host_name", "hostname", "host", "name", "instance", "target", "service_description", "service", "title", "alertname")


def _extract_entities(data: Any, *, nagios: bool = False) -> tuple[int | None, list[dict[str, Any]]]:
    """在任意 JSON 中寻找最像“主机/服务/告警列表”的字典集合，返回 (总数, 异常项列表)。

    兼容两种常见结构：
    - 数组：{"data": {"list": [ {...}, ... ]}}
    - 以 ID 为键的映射（Nagios Core statusjson.cgi 的 servicelist/hostlist 等）：{"data": {"servicelist": {"1001": {...}, ...}}}
    优先选择同时含名称与状态字段的集合；若列表只有主机名称字段（部分夜莺/WGCLOUD 主机列表无状态字段），仍统计总数。
    nagios=True 时按 Nagios 状态码语义处理：0=OK，1=WARNING，2=CRITICAL，3=UNKNOWN。
    """
    candidates: list[tuple[int, int, list[dict[str, Any]]]] = []

    def consider(dicts: list[dict[str, Any]]) -> None:
        if not dicts:
            return
        need = max(1, (len(dicts) + 1) // 2)
        has_name = sum(1 for x in dicts if any(k in x for k in _NAME_KEYS))
        has_state = sum(1 for x in dicts if any(k in x for k in _STATE_KEYS))
        if has_name < need:
            return
        # 优先级 1：多数条目有状态字段（标准主机/服务/告警列表）；优先级 0：仅名称列表（如部分主机清单接口）
        candidates.append((1 if has_state >= need else 0, len(dicts), dicts))

    def walk(obj: Any) -> None:
        if isinstance(obj, dict):
            dicts = [x for x in obj.values() if isinstance(x, dict)]
            if dicts and len(dicts) >= max(1, (len(obj) + 1) // 2):
                consider(dicts)
            # {"data": {"list": [...]} } 形式
            for v in obj.values():
                walk(v)
        elif isinstance(obj, list):
            dicts = [x for x in obj if isinstance(x, dict)]
            if dicts and len(dicts) >= max(1, (len(obj) + 1) // 2):
                consider(dicts)
            for x in obj:
                walk(x)

    walk(data)
    if not candidates:
        return None, []
    candidates.sort(key=lambda t: (t[0], t[1]), reverse=True)
    _prio, total, entries = candidates[0]
    problems: list[dict[str, Any]] = []
    seen: set[str] = set()
    for e in entries:
        state_val: Any = None
        for k in _STATE_KEYS:
            if k in e and e[k] is not None and str(e[k]).strip() != "":
                state_val = e[k]
                break
        if state_val is None:
            continue
        low = str(state_val).strip().lower()
        if low in _OK_WORDS and not (nagios and low == "1"):
            continue
        if low not in _BAD_WORDS and not any(ch.isdigit() for ch in low):
            continue
        name = ""
        for k in _NAME_KEYS:
            if e.get(k):
                name = str(e[k])
                break
        svc = e.get("service_description") or e.get("service") or e.get("service_name") or ""
        if svc and str(svc) not in name:
            name = f"{name}/{svc}" if name else str(svc)
        name = name or "异常对象"
        if name in seen:
            continue
        seen.add(name)
        if nagios:
            sev = "critical" if low == "2" else "warning"
        else:
            sev = _sev_from(low) if low not in ("1", "warning", "unknown", "pending") else "warning"
        problems.append(_problem(name, sev, e.get("last_state_change") or e.get("since") or "",
                                 f"state={state_val}" + (f" ({e.get('plugin_output')})" if e.get("plugin_output") else "")))
    return total, problems


def _generic_collect(tool: str, cfg: dict[str, Any], default_path: str, require_entity: bool = False,
                     *, nagios: bool = False) -> dict[str, Any]:
    raw_url = str(cfg.get("url") or "").strip()
    if not raw_url:
        raise MonitorError(f"未配置 {tool_label(tool)} 地址")
    ui_roots = {"status.cgi", "statusjson.cgi", "cgi-bin", "index.php", "index.html"} if nagios else {
        "index.html", "index.php", "login", "hosts", "alerts", "targets"}
    bases = _base_candidates(raw_url, ui_roots)
    path = str(cfg.get("status_path") or default_path or "").strip()
    candidate_urls: list[str] = []

    def add(u: str) -> None:
        u = u.strip()
        if u and u not in candidate_urls:
            candidate_urls.append(u)

    if path.startswith(("http://", "https://")):
        add(path)
    else:
        for base in bases:
            if path:
                add(base + path if path.startswith("?") else f"{base}/{path.lstrip('/')}")
            add(base)
        if path:
            add(f"{_url_norm(raw_url).rstrip('/')}/{path.lstrip('/')}")
    extra_headers: dict[str, str] | None = None
    if tool == "nightingale":
        # 夜莺部分版本使用 X-User-Token 认证；同时保留 Authorization: Bearer，兼容不同版本
        tok = resolve_tool_secret(cfg, "token_enc", "token_env")
        if tok:
            extra_headers = {"X-User-Token": tok}
    last_err = ""
    for url in candidate_urls:
        try:
            data = _get_json(url, cfg, extra_headers=extra_headers)
        except MonitorError as exc:
            last_err = str(exc)
            if str(exc).startswith("无法连接"):
                break
            continue
        try:
            total, problems = _extract_entities(data, nagios=nagios)
        except Exception:  # noqa: BLE001
            continue
        if require_entity and total is None:
            last_err = f"{url} 返回内容中未识别到主机/服务/告警列表"
            continue
        note = "" if total is not None else "接口可访问，但未识别到标准主机/告警列表（可按实际版本调整状态接口路径）"
        return _result(tool, cfg, target_count=total, problems=problems, message=note, url=url)
    raise MonitorError(f"无法读取 {tool_label(tool)}（已自动尝试 {len(candidate_urls)} 个接口地址）：{last_err or '无响应'}")


def collect_nagios(cfg: dict[str, Any]) -> dict[str, Any]:
    return _generic_collect("nagios", cfg, "/cgi-bin/statusjson.cgi?query=servicelist&formatoptions=json",
                            require_entity=True, nagios=True)


def collect_nightingale(cfg: dict[str, Any]) -> dict[str, Any]:
    return _generic_collect("nightingale", cfg, "/api/n9e/self/status")


def collect_wgcloud(cfg: dict[str, Any]) -> dict[str, Any]:
    return _generic_collect("wgcloud", cfg, "/api/host/list")


_COLLECTORS = {
    "prometheus": collect_prometheus,
    "grafana": collect_grafana,
    "nagios": collect_nagios,
    "nightingale": collect_nightingale,
    "wgcloud": collect_wgcloud,
}


def collect_monitoring_tool(tool: str, cfg: dict[str, Any]) -> dict[str, Any]:
    fn = _COLLECTORS.get(tool)
    if fn is None:
        raise MonitorError(f"不支持的监控工具：{tool}")
    if not str(cfg.get("url") or "").strip():
        raise MonitorError(f"未配置 {tool_label(tool)} 地址")
    return fn(cfg)


def test_connection(tool: str, cfg: dict[str, Any]) -> dict[str, Any]:
    """测试连接/自动识别接口：不抛异常，返回包含 status/message/resolved_url 的结果。"""
    try:
        if tool == "zabbix":
            raw = str(cfg.get("url") or "").strip()
            if not raw:
                return {"tool": "zabbix", "label": "Zabbix", "status": "error", "message": "未填写 Zabbix 地址", "resolved_url": ""}
            api = discover_zabbix_api(raw, cfg)
            if api:
                return {"tool": "zabbix", "label": "Zabbix", "status": "ok",
                        "message": f"已识别 Zabbix API 地址：{api}", "resolved_url": api}
            tried = "、".join(zabbix_api_candidates(raw))
            return {"tool": "zabbix", "label": "Zabbix", "status": "error",
                    "message": f"未识别到 Zabbix API（已自动尝试：{tried or raw}）。请确认地址可访问，或直接填写完整的 .../api_jsonrpc.php 地址。",
                    "resolved_url": ""}
        res = collect_monitoring_tool(tool, cfg)
        res = dict(res)
        res["resolved_url"] = res.get("url", "")
        return res
    except Exception as exc:  # noqa: BLE001
        return {"tool": tool, "label": tool_label(tool), "status": "error", "message": str(exc), "resolved_url": ""}


def collect_monitoring(monitoring_cfg: dict[str, Any] | None) -> dict[str, Any]:
    """依次读取已启用的其他监控工具（只读 HTTP API），不因单个工具失败影响其他工具。"""
    monitoring_cfg = monitoring_cfg if isinstance(monitoring_cfg, dict) else {}
    results: list[dict[str, Any]] = []
    for tool in TOOL_ORDER:
        cfg = monitoring_cfg.get(tool) or {}
        if not isinstance(cfg, dict) or not cfg.get("enabled"):
            continue
        try:
            results.append(collect_monitoring_tool(tool, cfg))
        except Exception as exc:  # noqa: BLE001
            results.append(_result(tool, cfg, status="error", message=str(exc), problems=[]))
    ok = sum(1 for r in results if r.get("status") == "ok")
    err = sum(1 for r in results if r.get("status") == "error")
    if not results:
        status = "skipped"
        message = "未启用其他监控工具（Prometheus / Grafana / Nagios / Nightingale / WGCLOUD）"
    elif err == 0:
        status = "ok"
        message = ""
    elif ok > 0:
        status = "partial"
        message = f"{ok} 个监控工具读取成功，{err} 个失败"
    else:
        status = "error"
        message = f"{err} 个监控工具读取失败"
    return {
        "status": status, "message": message, "tools": results,
        "enabled_count": len(results), "ok_count": ok, "error_count": err,
        "problem_count": sum(int(r.get("problem_count") or 0) for r in results),
        "retrieved_at": _now(),
    }
