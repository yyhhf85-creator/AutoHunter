"""同步数据库引擎（PostgreSQL 用 psycopg / SQLite 用内置同步驱动）。

用途：给**同步上下文**用 —— owner_cache（跑在 run_in_executor 线程里）等。
异步主链路一律走 app.db.session.engine。
"""
from __future__ import annotations

import os
import threading
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

_LOCK = threading.Lock()
_ENGINE: Engine | None = None
ROOT = Path(__file__).resolve().parent.parent.parent


def _default_sqlite_sync_url() -> str:
    db_path = ROOT / "data" / "autohunter.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{db_path.as_posix()}"


def sync_url() -> str:
    """把异步连接串换成同步驱动（asyncpg → psycopg；sqlite+aiosqlite → sqlite）。"""
    explicit = os.environ.get("DB_URL_SYNC")
    if explicit:
        return explicit
    url = (os.environ.get("DB_URL") or "").strip()
    if not url:
        return _default_sqlite_sync_url()
    if url.startswith("sqlite+aiosqlite://"):
        return url.replace("sqlite+aiosqlite://", "sqlite://")
    return url.replace("postgresql+asyncpg://", "postgresql+psycopg://")


def sync_engine() -> Engine:
    global _ENGINE
    if _ENGINE is None:
        with _LOCK:
            if _ENGINE is None:
                url = sync_url()
                if url.startswith("sqlite"):
                    _ENGINE = create_engine(
                        url, echo=False, future=True, connect_args={"check_same_thread": False}
                    )
                else:
                    _ENGINE = create_engine(
                        url,
                        echo=False,
                        future=True,
                        pool_size=4,
                        max_overflow=4,
                        pool_timeout=30,
                        pool_pre_ping=True,
                        pool_recycle=300,
                    )
    return _ENGINE
