# -*- coding: utf-8 -*-
"""在线检查更新：只读查询 GitHub Releases 最新版本，只提示、不自动下载或执行任何文件。"""
from __future__ import annotations

import re
from typing import Any

from . import APP_NAME, GITHUB_LATEST_API, GITHUB_RELEASES_URL, GITHUB_REPO_URL, __version__


def parse_version(value: object) -> tuple[int, ...]:
    """把 'v0.3.8' / '0.3.10-beta' 等解析为整数元组，便于比较；无法解析返回空元组。"""
    text = str(value or "").strip().lstrip("vV")
    match = re.match(r"^(\d+(?:\.\d+)*)", text)
    if not match:
        return ()
    return tuple(int(part) for part in match.group(1).split("."))


def is_newer(latest: object, current: object = __version__) -> bool:
    """判断 latest 是否比 current 更新（忽略前缀 v 与后缀 -beta 等）。"""
    lv = parse_version(latest)
    cv = parse_version(current)
    if not lv or not cv:
        return False
    size = max(len(lv), len(cv))
    return lv + (0,) * (size - len(lv)) > cv + (0,) * (size - len(cv))


def _result_base() -> dict[str, Any]:
    return {
        "current": __version__,
        "repo_url": GITHUB_REPO_URL,
        "releases_url": GITHUB_RELEASES_URL,
    }


def check_latest_release(timeout: float = 6.0) -> dict[str, Any]:
    """查询 GitHub 最新 Release；始终返回字典而不抛出异常。

    成功：status="ok"，包含 latest（纯数字版本）、tag、url（Release 页面）、name、published_at、update_available；
    失败：status="error"，包含 message（原因）与 releases_url/GitHub 链接供用户手动查看。
    """
    try:
        import requests
    except Exception as exc:  # noqa: BLE001
        return {**_result_base(), "status": "error", "message": f"缺少 requests 依赖：{exc}"}
    try:
        resp = requests.get(
            GITHUB_LATEST_API,
            timeout=timeout,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": f"{APP_NAME}/{__version__} ({GITHUB_REPO_URL})",
            },
        )
    except Exception as exc:  # noqa: BLE001
        return {**_result_base(), "status": "error",
                "message": f"网络不可用或请求超时（{type(exc).__name__}）"}
    if resp.status_code == 404:
        return {**_result_base(), "status": "error", "message": "仓库尚未发布 Release"}
    if resp.status_code != 200:
        return {**_result_base(), "status": "error", "message": f"GitHub API 返回 HTTP {resp.status_code}"}
    try:
        data = resp.json()
    except Exception as exc:  # noqa: BLE001
        return {**_result_base(), "status": "error", "message": f"GitHub API 返回内容无法解析（{type(exc).__name__}）"}
    if not isinstance(data, dict):
        return {**_result_base(), "status": "error", "message": "GitHub API 返回内容格式异常"}
    tag = str(data.get("tag_name") or "")
    parsed = parse_version(tag)
    latest = ".".join(str(x) for x in parsed) if parsed else str(data.get("name") or "")
    url = str(data.get("html_url") or GITHUB_RELEASES_URL)
    return {
        **_result_base(),
        "status": "ok",
        "tag": tag,
        "latest": latest,
        "url": url,
        "name": str(data.get("name") or ""),
        "published_at": str(data.get("published_at") or ""),
        "update_available": is_newer(tag, __version__),
    }
