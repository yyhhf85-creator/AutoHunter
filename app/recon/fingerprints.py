"""指纹库规则匹配（CMS / 框架 / 中间件 / 认证 / OA / 教务 / ERP 等）。

规则放在同目录 fingerprint_rules.json，可由环境变量 RECON_FINGERPRINT_FILE 覆盖；
每条规则支持按以下任意条件命中（任一命中即算命中，记录 evidence）：
- keywords: 大小写不敏感子串（在 title/url/body/JS/接口路径/Cookie/响应头合并文本中查）
- regex:    正则（re.I）
- headers:  {响应头名: [子串...]}
- cookies:  [Cookie 子串...]
- paths:    [发现的接口/链接路径前缀或子串...]

新增指纹只需往 JSON 里加规则，不需要改代码。
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

_DEFAULT_PATH = Path(__file__).with_name("fingerprint_rules.json")
_CACHE: dict[str, Any] = {"path": "", "mtime": None, "rules": []}
_MAX_HITS = 12
_CONF_RANK = {"high": 3, "medium": 2, "low": 1}


def _rules_path() -> Path:
    env = (os.environ.get("RECON_FINGERPRINT_FILE") or "").strip()
    return Path(env) if env else _DEFAULT_PATH


def load_rules() -> list[dict[str, Any]]:
    path = _rules_path()
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return []
    if _CACHE["path"] == str(path) and _CACHE["mtime"] == mtime:
        return _CACHE["rules"]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        data = {}
    compiled: list[dict[str, Any]] = []
    for raw in data.get("rules") or []:
        if not isinstance(raw, dict) or not raw.get("id") or not raw.get("name"):
            continue
        regs: list[tuple[str, re.Pattern[str]]] = []
        for pat in raw.get("regex") or []:
            try:
                regs.append((str(pat), re.compile(str(pat), re.I)))
            except re.error:
                continue
        compiled.append({
            "id": str(raw["id"]),
            "name": str(raw["name"]),
            "category": str(raw.get("category") or "other"),
            "score": float(raw.get("score") or 1),
            "confidence": str(raw.get("confidence") or "medium"),
            "management": bool(raw.get("management")),
            "keywords": [str(x).lower() for x in (raw.get("keywords") or []) if str(x)],
            "regex": regs,
            "headers": {
                str(k).lower(): [str(v).lower() for v in (vs or []) if str(v)]
                for k, vs in (raw.get("headers") or {}).items()
            },
            "cookies": [str(x).lower() for x in (raw.get("cookies") or []) if str(x)],
            "paths": [str(x).lower() for x in (raw.get("paths") or []) if str(x)],
        })
    _CACHE.update(path=str(path), mtime=mtime, rules=compiled)
    return compiled


def detect(*, title: str = "", url: str = "", body: str = "", headers: dict[str, Any] | None = None,
           cookies: str = "", js_texts: dict[str, str] | list[str] | None = None,
           api_paths: list[str] | None = None) -> dict[str, Any]:
    """对一个页面/资产做指纹匹配，返回 hits 列表与汇总。"""
    rules = load_rules()
    if not rules:
        return {"hits": [], "names": [], "categories": [], "score_bonus": 0.0, "management": []}

    js_list = list((js_texts or {}).values()) if isinstance(js_texts, dict) else list(js_texts or [])
    paths = [str(p).lower() for p in (api_paths or []) if str(p)]
    hdr: dict[str, str] = {}
    for k, v in (headers or {}).items():
        hdr[str(k).lower()] = str(v)

    parts = [title or "", url or "", body[:150000] if body else ""]
    parts.extend(j[:250000] for j in js_list[:6])
    parts.extend(paths)
    parts.append(cookies or "")
    parts.append(" ".join(f"{k}: {v}" for k, v in hdr.items()))
    combined = "\n".join(parts)
    low = combined.lower()
    cookie_low = (cookies or hdr.get("set-cookie") or "").lower()

    hits: list[dict[str, Any]] = []
    for r in rules:
        evidence: list[str] = []
        for kw in r["keywords"]:
            if kw in low:
                evidence.append(f"keyword:{kw[:80]}")
                break
        for pat, rx in r["regex"]:
            if rx.search(combined):
                evidence.append(f"regex:{pat[:80]}")
                break
        for hname, subs in r["headers"].items():
            val = hdr.get(hname, "")
            if val and any(s in val for s in subs):
                evidence.append(f"header:{hname}")
        for ck in r["cookies"]:
            if ck in cookie_low:
                evidence.append(f"cookie:{ck[:60]}")
                break
        for pk in r["paths"]:
            if any(pk in p for p in paths):
                evidence.append(f"path:{pk[:80]}")
                break
        if not evidence:
            continue
        conf = r["confidence"]
        if conf == "medium" and len(evidence) >= 2:
            conf = "high"
        hits.append({
            "id": r["id"],
            "name": r["name"],
            "category": r["category"],
            "confidence": conf,
            "score": r["score"],
            "management": r["management"],
            "evidence": "；".join(dict.fromkeys(evidence))[:300],
        })

    hits.sort(key=lambda h: (-h["score"], -_CONF_RANK.get(h["confidence"], 0), h["id"]))
    hits = hits[:_MAX_HITS]
    return {
        "hits": hits,
        "names": [h["name"] for h in hits],
        "categories": list(dict.fromkeys(h["category"] for h in hits)),
        "score_bonus": round(sum(h["score"] for h in hits), 2),
        "management": [h["name"] for h in hits if h.get("management")],
    }
