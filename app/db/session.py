"""异步数据库会话管理（PostgreSQL 生产 / SQLite 本地免依赖模式）。

- 设置 DB_URL 且为 postgresql+asyncpg://... 时走 PostgreSQL（docker compose 默认）。
- 未设置 DB_URL 时默认使用项目目录下 data/autohunter.db（SQLite），便于本机直接
  `python -m app.main` 启动；两种库共用同一套 ORM 模型与索引。
"""
from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.indexes import SECONDARY_INDEXES, UNIQUE_INDEXES
from app.db.models import Base

logger = logging.getLogger("autohunter.db")

ROOT = Path(__file__).resolve().parent.parent.parent


def _default_sqlite_url() -> str:
    db_path = ROOT / "data" / "autohunter.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite+aiosqlite:///{db_path.as_posix()}"


DATABASE_URL = (os.environ.get("DB_URL") or "").strip() or _default_sqlite_url()
IS_SQLITE = DATABASE_URL.startswith("sqlite")

if IS_SQLITE:
    engine = create_async_engine(DATABASE_URL, echo=False, future=True)
else:
    engine = create_async_engine(
        DATABASE_URL,
        echo=False,
        future=True,
        # 20 个 worker + 审核/通杀/深挖 + API/WebSocket 并发使用，
        # 连接池按 10 常驻 + 10 溢出给足余量；PG 后端 max_connections=100。
        pool_size=10,
        max_overflow=10,
        pool_timeout=60,
        pool_pre_ping=True,
        pool_recycle=300,
    )
SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


# 轻量自动迁移：给已存在的 PG 库补列（新库由 create_all 一次建全，走不到这里）。
# (table, column, "PG TYPE DEFAULT ...")
_MIGRATIONS = [
    ("targets", "prefilter_fail_count", "INTEGER DEFAULT 0 NOT NULL"),
    ("targets", "restart_count", "INTEGER DEFAULT 0 NOT NULL"),
    ("targets", "prefilter_retry_at", "TIMESTAMP"),
    ("reviews", "user_status", "VARCHAR(20) DEFAULT 'pending'"),
    ("reviews", "user_severity", "VARCHAR(10)"),
    ("reviews", "user_notes", "TEXT DEFAULT ''"),
    ("reviews", "user_edits", "JSONB DEFAULT '{}'"),
    ("reviews", "submitted", "BOOLEAN DEFAULT false"),
    ("reviews", "user_reviewed_at", "TIMESTAMP"),
    ("targets", "priority_score", "FLOAT DEFAULT 0"),
    ("targets", "priority_reason", "VARCHAR(300) DEFAULT ''"),
    ("reviews", "deepen_directive", "TEXT DEFAULT ''"),
    ("targets", "deepen_context", "JSONB"),
    ("targets", "deepen_count", "INTEGER DEFAULT 0"),
    ("targets", "leaked_creds", "JSONB"),
    ("targets", "dead_reason", "VARCHAR(300) DEFAULT ''"),
    ("targets", "last_error", "VARCHAR(500) DEFAULT ''"),
    ("targets", "school", "VARCHAR(200) DEFAULT ''"),
    ("findings", "owner", "VARCHAR(300) DEFAULT ''"),
    ("findings", "kill_chain", "JSONB"),
    ("findings", "assistant_messages", "JSONB DEFAULT '[]'"),
    ("findings", "llm_model", "VARCHAR(200) DEFAULT ''"),
    ("findings", "llm_base_url", "VARCHAR(300) DEFAULT ''"),
    ("findings", "evidence_cache_keys", "JSONB DEFAULT '[]'"),
    ("killsweeps", "affected_table", "JSONB DEFAULT '[]'"),
    ("system_settings", "engines", "JSONB DEFAULT '{}'"),
    ("tasks", "engine", "VARCHAR(20) DEFAULT ''"),
    ("tasks", "recon_job_id", "VARCHAR(32) DEFAULT ''"),
    ("tasks", "auth_bindings", "JSONB"),
    ("targets", "auth_context", "JSONB"),
    ("targets", "auth_status", "JSONB"),
    ("tasks", "deepen_cap", "INTEGER DEFAULT 2"),
    ("system_settings", "ui", "JSONB DEFAULT '{}'"),
    ("findings", "is_top", "BOOLEAN DEFAULT false NOT NULL"),
    ("targets", "is_top", "BOOLEAN DEFAULT false NOT NULL"),
    ("tasks", "is_top", "BOOLEAN DEFAULT false NOT NULL"),
    ("tasks", "runtime_stats", "JSONB DEFAULT '{}'"),
    ("system_settings", "proxy", "JSONB DEFAULT '{}'"),
    ("tasks", "auto_killsweep", "BOOLEAN DEFAULT true NOT NULL"),
]

_DROP_COLUMNS = [
    ("reviews", ["user_decision"]),
]


async def init_db() -> None:
    # 确保测绘模块的 ORM 模型已经注册到 Base.metadata
    from app.recon import models as _recon_models  # noqa: F401

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        if IS_SQLITE:
            await _ensure_unique_indexes(conn)
            await _ensure_secondary_indexes(conn)
            return
        await _auto_migrate(conn)
        await _ensure_unique_indexes(conn)
        await _ensure_secondary_indexes(conn)


async def _ensure_unique_indexes(conn) -> None:
    for _name, sql in UNIQUE_INDEXES:
        try:
            await conn.exec_driver_sql(sql)
        except Exception as exc:  # noqa: BLE001
            logger.warning("唯一索引建不上，降级为普通索引：%s（%s）", _name, exc)
            await conn.exec_driver_sql(sql.replace("UNIQUE INDEX", "INDEX"))


async def _ensure_secondary_indexes(conn) -> None:
    for _name, sql in SECONDARY_INDEXES:
        try:
            await conn.exec_driver_sql(sql)
        except Exception as exc:  # noqa: BLE001
            if not IS_SQLITE:
                raise
            logger.warning("索引建立失败（SQLite 跳过）：%s（%s）", _name, exc)


async def _existing_columns(conn, table: str) -> set[str]:
    rows = await conn.execute(
        text(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = :t"
        ),
        {"t": table},
    )
    return {r[0] for r in rows.fetchall()}


async def _auto_migrate(conn) -> None:
    for table, col, decl in _MIGRATIONS:
        existing = await _existing_columns(conn, table)
        if col not in existing:
            await conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")

    for table, cols in _DROP_COLUMNS:
        existing = await _existing_columns(conn, table)
        for col in cols:
            if col in existing:
                await conn.exec_driver_sql(f"ALTER TABLE {table} DROP COLUMN {col}")


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    async with SessionLocal() as session:
        yield session
