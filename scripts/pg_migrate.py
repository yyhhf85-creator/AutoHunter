"""SQLite → PostgreSQL 一次性数据迁移。

用法（在能同时访问两头的地方跑，通常是容器内或本机）：

    python scripts/pg_migrate.py \
        --sqlite /app/data/autohunter.db \
        --pg "postgresql+psycopg://ah:PASSWORD@postgres:5432/autohunter"

流程：
1. 目标库先 `create_all` 建表（session.init_db 同款逻辑）
2. 按表逐条搬运，按模型列类型做转换（JSON 空串→NULL、布尔 0/1→bool、时间串→datetime）
3. 搬完建唯一索引 / 普通索引
4. 校验：每表行数、主键集合、随机 3 行全字段比对

幂等性：默认拒绝往非空表里灌（--truncate 可先清空）。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import Boolean, DateTime, Integer, JSON, create_engine, insert, text  # noqa: E402
from sqlalchemy.engine import Engine  # noqa: E402

from app.db import models as m  # noqa: E402

# 建表顺序：先父后子（本库无外键，仅按体量从小到大便于观察进度）
TABLE_ORDER = [
    m.Task, m.Target, m.Finding, m.Review, m.Killsweep,
    m.Intel, m.SystemSettings, m.OwnerCache, m.TaskEvent,
]

BATCH = 500


def _conv(col, value: Any) -> Any:
    """按模型列类型把 SQLite 里的裸值转成 PG 能收的值。"""
    if value is None:
        return None
    t = col.type
    if isinstance(t, JSON):
        if isinstance(value, (bytes, bytearray)):
            value = value.decode("utf-8", "replace")
        if isinstance(value, str):
            s = value.strip()
            if not s:
                return None          # 历史坑：空串不是合法 JSON
            try:
                return json.loads(s)
            except (ValueError, TypeError):
                return None
        return value
    if isinstance(t, Boolean):
        if isinstance(value, str):
            return value.strip().lower() in {"1", "true", "t", "yes", "y"}
        return bool(value)
    if isinstance(t, DateTime):
        if isinstance(value, datetime):
            return value
        if isinstance(value, str) and value.strip():
            s = value.strip().replace("T", " ")
            for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
                try:
                    return datetime.strptime(s, fmt)
                except ValueError:
                    continue
            try:
                return datetime.fromisoformat(s)
            except ValueError:
                return None
        if isinstance(value, (int, float)):
            return datetime.utcfromtimestamp(value)
        return None
    return value


def _canon(value: Any) -> str:
    """字段比对用的规范化：JSONB 会重排 key，必须按 canonical 形式比。"""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def _md5_row(cols, row) -> str:
    payload = json.dumps([str(row.get(c.name)) for c in cols], ensure_ascii=False)
    return hashlib.md5(payload.encode("utf-8")).hexdigest()


def _sync_sequences(pg: Engine, log=print) -> None:
    """整型自增主键迁移后必须把 PG 序列推到 max(id)。

    否则第一条新事件插入就会撞主键（SQLite 的 AUTOINCREMENT 不会带过来）。
    """
    with pg.begin() as conn:
        for model in TABLE_ORDER:
            table = model.__table__
            pk = list(table.primary_key.columns)[0]
            if not isinstance(pk.type, Integer):
                continue
            max_id = conn.execute(text(f"SELECT max({pk.name}) FROM {table.name}")).scalar()
            if max_id is None:
                continue
            seq = conn.execute(
                text("SELECT pg_get_serial_sequence(:t, :c)"),
                {"t": table.name, "c": pk.name},
            ).scalar()
            if not seq:
                log(f"[{table.name}] 无序列（非自增），跳过")
                continue
            conn.execute(
                text("SELECT setval(:seq, :v, true)"),
                {"seq": seq, "v": int(max_id)},
            )
            log(f"[{table.name}] 序列已推进到 {max_id}")


def _preflight_lengths(src: sqlite3.Connection, log=print) -> list[str]:
    """迁移前检查 SQLite 里的实际值有没有超出模型声明的 VARCHAR 长度。

    SQLite 不校验长度，PG 会直接报 StringDataRightTruncation——提前查出来，
    报清楚是哪个表哪个列，别让它在批量插入里炸成一大坨 SQL。
    """
    problems: list[str] = []
    for model in TABLE_ORDER:
        table = model.__table__
        for col in table.columns:
            t = col.type
            limit = getattr(t, "length", None)
            if not limit:
                continue
            row = src.execute(
                f"SELECT max(length(CAST({col.name} AS TEXT))) FROM {table.name}"
            ).fetchone()
            maxlen = int((row or [0])[0] or 0)
            if maxlen > int(limit):
                sample = src.execute(
                    f"SELECT substr(CAST({col.name} AS TEXT), 1, 60) FROM {table.name} "
                    f"WHERE length(CAST({col.name} AS TEXT)) > {int(limit)} LIMIT 1"
                ).fetchone()
                problems.append(
                    f"{table.name}.{col.name} 声明 {limit}，实际最长 {maxlen}（样本：{sample[0] if sample else ''}）"
                )
    return problems


def migrate(sqlite_path: Path, pg: Engine, truncate: bool = False, log=print) -> int:
    if not sqlite_path.is_file():
        raise SystemExit(f"SQLite 文件不存在: {sqlite_path}")

    m.Base.metadata.create_all(pg)

    src = sqlite3.connect(str(sqlite_path))
    src.row_factory = sqlite3.Row
    total = 0
    try:
        problems = _preflight_lengths(src)
        if problems:
            for p in problems:
                log("[长度超限] " + p)
            raise SystemExit("迁移中止：上列字段长度超过模型声明，先修模型再迁（SQLite 不校验长度，PG 会报错）")
        for model in TABLE_ORDER:
            table = model.__table__
            name = table.name
            cols = list(table.columns)
            names = [c.name for c in cols]

            rows = src.execute(f"SELECT {', '.join(names)} FROM {name}").fetchall()
            log(f"[{name}] 读出 {len(rows)} 行")

            with pg.begin() as conn:
                exists = conn.execute(text(f"SELECT count(*) FROM {name}")).scalar() or 0
            if exists:
                if not truncate:
                    raise SystemExit(
                        f"目标表 {name} 已有 {exists} 行。加 --truncate 清空重建，或换一个空库。"
                    )
                with pg.begin() as conn:
                    conn.execute(text(f"TRUNCATE TABLE {name} CASCADE"))
                log(f"[{name}] 已清空 {exists} 行")

            payload: list[dict[str, Any]] = []
            for r in rows:
                item = {}
                for c in cols:
                    item[c.name] = _conv(c, r[c.name])
                payload.append(item)
                if len(payload) >= BATCH:
                    with pg.begin() as conn:
                        conn.execute(insert(table), payload)
                    total += len(payload)
                    payload = []
            if payload:
                with pg.begin() as conn:
                    conn.execute(insert(table), payload)
                total += len(payload)
    finally:
        src.close()

    # 建索引（唯一索引放最后，避免脏数据中断搬运）
    from app.db.indexes import SECONDARY_INDEXES, UNIQUE_INDEXES

    with pg.begin() as conn:
        for _n, sql in UNIQUE_INDEXES:
            conn.execute(text(sql))
        for _n, sql in SECONDARY_INDEXES:
            conn.execute(text(sql))

    log(f"搬运完成，共 {total} 行；索引已建")
    _sync_sequences(pg, log=log)
    return total


def verify(sqlite_path: Path, pg: Engine, log=print) -> bool:
    src = sqlite3.connect(str(sqlite_path))
    src.row_factory = sqlite3.Row
    all_ok = True
    try:
        for model in TABLE_ORDER:
            table = model.__table__
            name = table.name
            cols = list(table.columns)
            names = [c.name for c in cols]

            src_rows = src.execute(f"SELECT {', '.join(names)} FROM {name}").fetchall()
            with pg.connect() as conn:
                pg_count = conn.execute(text(f"SELECT count(*) FROM {name}")).scalar() or 0
            ok_count = len(src_rows) == pg_count

            src_ids = sorted(str(r[cols[0].name]) for r in src_rows)
            with pg.connect() as conn:
                pg_ids = sorted(
                    str(r[0]) for r in conn.execute(text(f"SELECT {cols[0].name} FROM {name}")).fetchall()
                )
            ok_ids = src_ids == pg_ids

            sample_ok = True
            sample_detail = ""
            if src_rows:
                picks = src_rows[:1] + src_rows[len(src_rows) // 2: len(src_rows) // 2 + 1] + src_rows[-1:]
                for pick in picks:
                    pk = pick[cols[0].name]
                    with pg.connect() as conn:
                        row = conn.execute(
                            text(f"SELECT {', '.join(names)} FROM {name} WHERE {cols[0].name} = :pk"),
                            {"pk": pk},
                        ).fetchone()
                    if row is None:
                        sample_ok = False
                        sample_detail = f"主键 {pk} 在 PG 里找不到"
                        break
                    src_norm = [_conv(c, pick[c.name]) for c in cols]
                    pg_norm = list(row)
                    if [_canon(x) for x in src_norm] != [_canon(x) for x in pg_norm]:
                        sample_ok = False
                        sample_detail = f"主键 {pk} 字段不一致"
                        break

            flag = "OK " if (ok_count and ok_ids and sample_ok) else "BAD"
            log(f"[{flag}] {name}: 行数 {len(src_rows)}/{pg_count} ids={ok_ids} sample={sample_ok} {sample_detail}")
            all_ok = all_ok and ok_count and ok_ids and sample_ok
    finally:
        src.close()
    return all_ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sqlite", default="/app/data/autohunter.db")
    ap.add_argument("--pg", default="")
    ap.add_argument("--truncate", action="store_true")
    ap.add_argument("--verify-only", action="store_true")
    args = ap.parse_args()

    url = args.pg or __import__("os").environ.get("DB_URL_SYNC") or ""
    if not url:
        raise SystemExit("必须给 --pg 或设 DB_URL_SYNC")
    pg = create_engine(url, future=True, pool_pre_ping=True)
    src_path = Path(args.sqlite)

    if not args.verify_only:
        migrate(src_path, pg, truncate=args.truncate)
    ok = verify(src_path, pg)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
