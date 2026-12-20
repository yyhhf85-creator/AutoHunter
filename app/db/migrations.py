"""启动时幂等数据/索引迁移（PostgreSQL / SQLite 通用）。

把此前临时 SQL 做过的事情固化下来：
- 旧版本可能残留的 recon_assets.pool='hot' 合并为统一待挖池 'standard'；
- 补建大数据量下关键的查询索引（IF NOT EXISTS，可重复执行）。
"""
from __future__ import annotations

import logging
import re

from sqlalchemy import select, text

from app.db.session import SessionLocal, engine

logger = logging.getLogger("autohunter.migrations")

_INDEX_SQLS = (
    "CREATE INDEX IF NOT EXISTS ix_targets_task_status_score "
    "ON targets (task_id, status, priority_score)",
    "CREATE INDEX IF NOT EXISTS ix_recon_assets_pool_taken_score "
    "ON recon_assets (pool, taken_by, score)",
    "CREATE INDEX IF NOT EXISTS ix_recon_assets_recon_task "
    "ON recon_assets (recon_task_id)",
    "CREATE INDEX IF NOT EXISTS ix_task_events_task_ts "
    "ON task_events (task_id, ts)",
)


async def _merge_legacy_hot_pool() -> int:
    from app.recon.models import POOL_STANDARD, ReconAsset

    async with SessionLocal() as session:
        rows = (await session.execute(
            select(ReconAsset).where(ReconAsset.pool == "hot")
        )).scalars().all()
        for a in rows:
            a.pool = POOL_STANDARD
            # 去掉旧阈值括号文案（如“评分 8（≥ 5）· ...”）
            a.pool_reason = re.sub(r"（[≥<]\s*5）", "", a.pool_reason or "")[:600]
        if rows:
            await session.commit()
        return len(rows)


async def run_startup_migrations() -> None:
    """幂等执行；任何一步失败只记日志，不阻塞服务启动。"""
    try:
        merged = await _merge_legacy_hot_pool()
        if merged:
            logger.info("startup migration: merged %d legacy hot assets -> standard", merged)
    except Exception:  # noqa: BLE001
        logger.exception("startup migration: hot pool merge failed")

    try:
        async with engine.begin() as conn:
            for sql in _INDEX_SQLS:
                try:
                    await conn.exec_driver_sql(sql)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("startup migration: index failed (%s): %s", sql[:80], exc)
    except Exception:  # noqa: BLE001
        logger.exception("startup migration: index creation failed")
