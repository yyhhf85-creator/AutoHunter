"""事件表等运行数据保留清理。

task_events 每轮 LLM / 工具调用都会写行，长期挂机会膨胀；定期删掉超过保留期的事件，
默认保留 14 天（`TASK_EVENT_RETENTION_DAYS=0` 关闭，`TASK_EVENT_CLEANUP_INTERVAL_SEC` 调周期）。
"""
from __future__ import annotations

import asyncio
import logging
import os
from datetime import timedelta

from sqlalchemy import delete, select

from app.db.models import TaskEvent
from app.db.session import SessionLocal
from app.timeutil import utcnow_naive

logger = logging.getLogger("autohunter.retention")

TASK_EVENT_RETENTION_DAYS = float(os.environ.get("TASK_EVENT_RETENTION_DAYS", "14") or 0)
TASK_EVENT_CLEANUP_INTERVAL_SEC = max(300, int(os.environ.get("TASK_EVENT_CLEANUP_INTERVAL_SEC", "21600")))
_BATCH = 5000


async def cleanup_old_task_events() -> int:
    if TASK_EVENT_RETENTION_DAYS <= 0:
        return 0
    cutoff = utcnow_naive() - timedelta(days=TASK_EVENT_RETENTION_DAYS)
    total = 0
    try:
        async with SessionLocal() as session:
            while True:
                ids = (await session.execute(
                    select(TaskEvent.id).where(TaskEvent.ts < cutoff).limit(_BATCH)
                )).scalars().all()
                if not ids:
                    break
                await session.execute(delete(TaskEvent).where(TaskEvent.id.in_(ids)))
                await session.commit()
                total += len(ids)
                if len(ids) < _BATCH:
                    break
        if total:
            logger.info("retention: deleted %d task_events older than %.1f days", total, TASK_EVENT_RETENTION_DAYS)
    except Exception:  # noqa: BLE001
        logger.exception("retention: cleanup task_events failed")
    return total


async def run_periodic_event_cleanup() -> None:
    if TASK_EVENT_RETENTION_DAYS <= 0:
        return
    while True:
        await cleanup_old_task_events()
        await asyncio.sleep(TASK_EVENT_CLEANUP_INTERVAL_SEC)
