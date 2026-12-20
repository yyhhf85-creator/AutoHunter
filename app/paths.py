"""运行期数据目录。

数据库迁到 PostgreSQL 后，`/app/data` 不再放 DB 文件，但仍承载取证产物、
壁纸、备份等运行期文件。统一在这里取，避免各处再拿 DB 路径反推目录。
"""
from __future__ import annotations

import os
from pathlib import Path


def data_dir() -> Path:
    return Path(os.environ.get("DATA_DIR") or "/app/data")
