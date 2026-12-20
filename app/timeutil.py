"""时间工具。

全库时间约定：**DB 列是 `TIMESTAMP WITHOUT TIME ZONE`，里面存 UTC naive 时间**。

历史上各处 `_now()` 都返回 tz-aware（`datetime.now(timezone.utc)`），
SQLite 不校验所以一直没炸；PG/asyncpg 会直接拒收 tz-aware 值
（can't subtract offset-naive and offset-aware datetimes），
所以统一收敛到这里。
"""
from __future__ import annotations

from datetime import datetime, timezone


def utcnow_naive() -> datetime:
    """当前 UTC 时间，去掉 tzinfo（与 DB 列类型一致）。"""
    return datetime.now(timezone.utc).replace(tzinfo=None)
