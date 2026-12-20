"""ip138 归属结果的持久化缓存（同步 SQLAlchemy + psycopg，供线程内同步调用）。

背景：`app/tools/edu_ip.py` 原先只在进程内存里缓存 ip138 结果，容器一重启就清零。
于是「复审队列 / 漏洞库 / 待提交」这类**非 compact 全字段列表**会把整页 IP 重新打一遍
ip138（`_MIN_INTERVAL=0.45s` 全局串行节流 + 单条 8s 超时），77 条要 60 秒以上，
直接被网关/Cloudflare 掐断，页面空白。

这里把结果落进 `owner_cache` 表（建表由 `Base.metadata.create_all` 负责）：
- 成功结果 TTL 默认 30 天（`OWNER_CACHE_TTL_DAYS`）；
- 失败结果 TTL 默认 10 分钟（`OWNER_CACHE_FAIL_TTL`），避免死 IP 每次打开都重试；
- 任何异常一律吞掉：缓存只是优化，绝不影响主流程。

调用约定：`lookup_school()` 是同步函数，跑在 `run_in_executor` 的线程里，
所以这里必须用**同步驱动**，不能用 asyncpg。
"""
from __future__ import annotations

import json
import time

from sqlalchemy import insert as sa_insert, select, update as sa_update
from sqlalchemy.exc import IntegrityError

from app.db.models import OwnerCache
from app.db.sync_engine import sync_engine


def get(ip: str, ttl_ok: float, ttl_fail: float) -> tuple[bool, dict | None]:
    """返回 (是否命中窗口, 归属 dict 或 None)。

    命中且 info 为 None 表示「负缓存」：窗口期内该 IP 查过但失败，不要再打网。
    """
    if not ip:
        return False, None
    try:
        with sync_engine().connect() as conn:
            row = conn.execute(
                select(
                    OwnerCache.school,
                    OwnerCache.school_full,
                    OwnerCache.proof,
                    OwnerCache.raw,
                    OwnerCache.ok,
                    OwnerCache.fetched_at,
                ).where(OwnerCache.ip == ip)
            ).first()
    except Exception:
        return False, None
    if not row:
        return False, None

    school, school_full, proof, raw, ok, fetched_at = row
    try:
        age = time.time() - float(fetched_at or 0)
    except (TypeError, ValueError):
        return False, None
    ttl = ttl_ok if ok else ttl_fail
    if age < 0 or age > ttl:
        return False, None
    if not ok:
        return True, None

    info: dict | None = None
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                info = parsed
        except Exception:
            info = None
    if info is None:
        info = {
            "ip": ip,
            "school": school or None,
            "school_full": school_full or None,
            "proof": proof or None,
            "source": "ip138",
        }
    return True, info


def put(ip: str, info: dict | None) -> None:
    """写入/刷新缓存。info=None 记为负缓存（短 TTL）。"""
    if not ip:
        return
    payload = json.dumps(info, ensure_ascii=False) if info else ""
    values = {
        "ip": ip,
        "school": (info or {}).get("school") if info else None,
        "school_full": (info or {}).get("school_full") if info else None,
        "proof": (info or {}).get("proof") if info else None,
        "raw": payload,
        "ok": bool(info),
        "fetched_at": time.time(),
    }
    try:
        with sync_engine().begin() as conn:
            res = conn.execute(
                sa_update(OwnerCache).where(OwnerCache.ip == ip).values(**values)
            )
            if res.rowcount == 0:
                try:
                    conn.execute(sa_insert(OwnerCache).values(**values))
                except IntegrityError:
                    conn.execute(
                        sa_update(OwnerCache).where(OwnerCache.ip == ip).values(**values)
                    )
    except Exception:
        pass
