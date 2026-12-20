"""报告「声称 vs 证据」核对器。

## 为什么需要

审核会拿报告里的每一个手机号 / 身份证号 / 密码哈希 / 表名 / 记录条数，
去要对应的证据截图。对不上就驳回——真实事故：浙大古籍平台那份报告正文声称
「已提取 ums_user 表 5691 条、含 3 个 bcrypt 哈希」，但截图只证明了 1=1 / 1=2，
提取过程一张证据都没有。这种报告写得越漂亮，驳回得越快。

这个模块把 detail_html 里的「可核对项」逐个拿去 finding 的证据池里找：
  · evidence.extracted_data_sample / tool_output / notes
  · description / poc / raw_request / raw_response
找不到的项列出来，让面板标红、让人工补证据或改写措辞。

## 设计原则

- **宁报可疑，不误杀**：数字用包含匹配（证据里 `≈2054562` 能匹配正文 `2054562`）；
  邮箱/手机号/身份证/哈希要求逐字出现。
- **只做提示，不做阻断**：报告是否交出人决定，这里只给"哪句话没有证据支撑"。
- 不解析 HTML 语义，只去标签后做文本比对（够用且不会误判结构）。
"""
from __future__ import annotations

import re
from typing import Any, Iterable

# 允许出现但不需要证据的"通用数字"（列数、行号、HTTP 码、版本号等）
_IGNORE_NUMBERS = {
    "200", "201", "204", "301", "302", "400", "401", "403", "404", "405", "500", "502", "503",
    "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
}

_PATTERNS: dict[str, re.Pattern] = {
    "手机号": re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
    "身份证号": re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)"),
    "邮箱": re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),
    "密码哈希": re.compile(
        r"\$2[aby]?\$\d{2}\$[./A-Za-z0-9]{20,}"      # bcrypt
        r"|\$argon2[^\s\"'<]{10,}"                     # argon2
        r"|(?<![0-9a-f])[a-f0-9]{32}(?![0-9a-f])"      # md5
        r"|(?<![0-9a-f])[a-f0-9]{40}(?![0-9a-f])"      # sha1
        r"|(?<![0-9a-f])[a-f0-9]{64}(?![0-9a-f])"      # sha256
    ),
}

# 数量声明：正文里"5691 条 / 20 名 / 104 个"
_QUANTITY = re.compile(r"(?<![\d.])(\d{2,9})(?:\s*)(条|个|名|位|份|张|台|行|列|次)")

# 表名：from xxx / 表 xxx
_TABLE = re.compile(r"(?:from|FROM|表\s*[:：]?\s*)[`'\"]?([a-zA-Z][a-zA-Z0-9_]{2,40})[`'\"]?")

_TAG = re.compile(r"<[^>]+>")


def _plain(html: str) -> str:
    text = _TAG.sub(" ", str(html or ""))
    text = text.replace("&nbsp;", " ").replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
    return re.sub(r"\s+", " ", text)


def _evidence_pool(finding: Any) -> str:
    """把所有"能当证据的原始材料"拼成一个池子。"""
    ev = getattr(finding, "evidence", None)
    if isinstance(ev, dict):
        parts = [str(ev.get(k) or "") for k in
                 ("extracted_data_sample", "tool_output", "notes", "raw_request", "raw_response")]
    else:
        parts = []
    parts += [
        str(getattr(finding, "description", "") or ""),
        str(getattr(finding, "poc", "") or ""),
        str(getattr(finding, "raw_request", "") or ""),
        str(getattr(finding, "raw_response", "") or ""),
        str(getattr(finding, "affected_scope", "") or ""),
    ]
    return _plain(" ".join(parts))


def check(detail_html: str, finding: Any, *, report: dict | None = None) -> list[dict]:
    """返回核对问题列表。空列表 = 正文里的每个可核对项都能在证据里找到。

    每项：{"kind": 手机号/身份证号/.../数量/表名, "value": 原文, "hint": 处理建议}
    """
    detail = _plain(detail_html)
    pool = _evidence_pool(finding)
    pool_nospace = re.sub(r"\s+", "", pool)
    issues: list[dict] = []

    # 1) 逐字可核对项：手机号 / 身份证 / 邮箱 / 哈希
    for kind, pat in _PATTERNS.items():
        seen: set[str] = set()
        for m in pat.finditer(detail):
            val = m.group(0)
            if val in seen or val in pool:
                continue
            seen.add(val)
            issues.append({
                "kind": kind,
                "value": val,
                "hint": "%s 未出现在证据（evidence / raw_response）里，审核要不到依据" % kind,
            })

    # 2) 数量声明：数字只要在证据池里出现过就算有依据（允许 ≈ / 约 / 空格差异）
    for m in _QUANTITY.finditer(detail):
        num, unit = m.group(1), m.group(2)
        if num in _IGNORE_NUMBERS or num in pool_nospace:
            continue
        # 常见写法差异：证据里 "104 条"、"≈2054562"、"约 5691"
        if num in pool:
            continue
        issues.append({
            "kind": "数量",
            "value": "%s %s" % (num, unit),
            "hint": "正文声称 %s%s，证据里找不到这个数字——要么补提取证据，要么改成实际验证到的范围" % (num, unit),
        })

    # 3) 表名：正文提到表名而证据里完全没有该表名
    seen_tables: set[str] = set()
    for m in _TABLE.finditer(detail):
        name = m.group(1)
        low = name.lower()
        if low in seen_tables or low in ("select", "where", "information_schema", "dual", "table"):
            continue
        seen_tables.add(low)
        if low not in pool.lower():
            issues.append({
                "kind": "表名",
                "value": name,
                "hint": "正文引用了表 %s，但证据里没出现过该表名（可能只是推测）" % name,
            })

    # 去重：同一 (kind, value) 只报一次
    out, seen_keys = [], set()
    for it in issues:
        key = (it["kind"], it["value"])
        if key in seen_keys:
            continue
        seen_keys.add(key)
        out.append(it)
    return out


def warning_lines(issues: Iterable[dict], *, limit: int = 6) -> list[str]:
    """转成人看得懂的 warning 文案（给面板用）。"""
    items = list(issues)
    if not items:
        return []
    lines = ["报告可能有夸大：以下内容在证据里找不到依据（提交前请补证据或改写措辞）"]
    for it in items[:limit]:
        lines.append("· [%s] %s" % (it["kind"], it["value"]))
    if len(items) > limit:
        lines.append("· …另有 %d 项" % (len(items) - limit))
    return lines
