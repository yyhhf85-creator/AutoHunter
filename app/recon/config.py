"""测绘侧配置解析：数据库 recon_config + 环境变量兜底。

Hunter 不再持有/读取任何测绘引擎 Key；这里独立管理每个引擎的 key / base_url /
默认分页。环境变量约定：{ENGINE}_KEY / {ENGINE}_BASE_URL（如 FOFA_KEY、FOFA_BASE_URL）。
"""
from __future__ import annotations

import copy
import os
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.engines import get_default_engine, get_engine, list_engines
from app.recon.models import ReconConfig
from app.settings_service import is_masked_secret, mask_secret

CONFIG_ID = "global"

DEFAULT_CONFIG: dict[str, Any] = {
    "default_engine": get_default_engine(),
    "max_pages": 20,
    "page_size": 100,
    "default_intent_mode": "",     # "" 自动判断 / syntax / intent
    "engines": {},                 # {name: {key, base_url}}
}


def _env_engines() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for eng in list_engines():
        name = eng["name"]
        env_key = name.upper()
        key = os.environ.get(f"{env_key}_KEY", "").strip()
        base_url = os.environ.get(f"{env_key}_BASE_URL", "").strip()
        if key:
            out.setdefault(name, {})["key"] = key
        if base_url:
            out.setdefault(name, {})["base_url"] = base_url
    # FOFA_KEY / FOFA_BASE_URL 与上面 FOFA_KEY 同源，无需重复处理
    return out


def merge_config(stored: dict[str, Any] | None) -> dict[str, Any]:
    stored = stored or {}
    conf = copy.deepcopy(DEFAULT_CONFIG)
    for k in ("default_engine", "max_pages", "page_size", "default_intent_mode"):
        if stored.get(k) not in (None, ""):
            conf[k] = stored[k]
    engines: dict[str, dict[str, Any]] = {}
    env_engines = _env_engines()
    for name in {*env_engines.keys(), *(stored.get("engines") or {}).keys()}:
        eng = {}
        if env_engines.get(name, {}).get("key"):
            eng["key"] = env_engines[name]["key"]
        if env_engines.get(name, {}).get("base_url"):
            eng["base_url"] = env_engines[name]["base_url"]
        for k, v in (stored.get("engines") or {}).get(name, {}).items():
            if v not in (None, ""):
                eng[k] = v
        if eng:
            engines[name] = eng
    conf["engines"] = engines
    try:
        conf["max_pages"] = max(1, min(5000, int(conf["max_pages"])))
        conf["page_size"] = max(1, min(1000, int(conf["page_size"])))
    except (TypeError, ValueError):
        conf["max_pages"], conf["page_size"] = 20, 100
    return conf


async def load_config(session: AsyncSession) -> dict[str, Any]:
    row = await session.get(ReconConfig, CONFIG_ID)
    return merge_config(row.data if row else {})


def public_config(conf: dict[str, Any]) -> dict[str, Any]:
    engines_view = {}
    for meta in list_engines():
        name = meta["name"]
        ecfg = (conf.get("engines") or {}).get(name, {})
        key = str(ecfg.get("key") or "")
        engine = get_engine(name)
        engines_view[name] = {
            "display_name": meta["display_name"],
            "key": mask_secret(key),
            "key_set": bool(key),
            "base_url": str(ecfg.get("base_url") or ""),
            "default_base_url": engine.get_default_base_url() if engine else "",
        }
    return {
        "default_engine": conf.get("default_engine") or get_default_engine(),
        "max_pages": conf.get("max_pages", 20),
        "page_size": conf.get("page_size", 100),
        "default_intent_mode": conf.get("default_intent_mode", ""),
        "engines": engines_view,
        "available_engines": list_engines(),
    }


async def save_config(session: AsyncSession, payload: dict[str, Any]) -> dict[str, Any]:
    row = await session.get(ReconConfig, CONFIG_ID)
    if row is None:
        row = ReconConfig(id=CONFIG_ID, data={})
        session.add(row)
    data = dict(row.data or {})
    for k in ("default_engine", "max_pages", "page_size", "default_intent_mode"):
        if k in payload and payload[k] is not None:
            data[k] = payload[k]
    if "engines" in payload and isinstance(payload["engines"], dict):
        engines = dict(data.get("engines") or {})
        for name, patch in payload["engines"].items():
            if not isinstance(patch, dict):
                continue
            cur = dict(engines.get(name) or {})
            for k, v in patch.items():
                if k == "key":
                    if not str(v or "").strip() or is_masked_secret(str(v)):
                        continue
                if v is not None:
                    cur[k] = v
            if cur:
                engines[name] = cur
        data["engines"] = engines
    row.data = data
    await session.commit()
    return public_config(merge_config(data))


def resolve_engine(conf: dict[str, Any], task) -> dict[str, Any]:
    """返回某测绘任务实际要用的引擎参数。"""
    engine_name = (getattr(task, "engine", "") or "").strip() or conf.get("default_engine") or get_default_engine()
    engine = get_engine(engine_name)
    if engine is None:
        engine_name = get_default_engine()
        engine = get_engine(engine_name)
    ecfg = (conf.get("engines") or {}).get(engine_name, {}) or {}
    return {
        "engine": engine_name,
        "engine_obj": engine,
        "display_name": engine.display_name if engine else engine_name,
        "key": str(ecfg.get("key") or ""),
        "base_url": str(ecfg.get("base_url") or (engine.get_default_base_url() if engine else "")),
        "max_pages": int(getattr(task, "max_pages", 0) or conf.get("max_pages") or 20),
        "page_size": int(getattr(task, "page_size", 0) or conf.get("page_size") or 100),
        "intent_mode": (getattr(task, "intent_mode", "") or conf.get("default_intent_mode") or ""),
    }
