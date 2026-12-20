"""PostgreSQL 备份 / 恢复 / 导出。

原实现基于 SQLite 的 `.backup` API 与文件替换；迁到 PG 后改为标准工具链：
- 快照：`pg_dump -Fc`（custom 格式，本身已压缩）
- 校验收：`pg_restore --list`
- 恢复：`pg_restore --clean --if-exists --no-owner --single-transaction`
- 导出包：tar.gz 内放 `manifest.json` + `db/autohunter.dump`（可选 work/）

对外 API 与原版保持一致：`snapshot_now / list_snapshots / snapshot_file /
create_archive / inspect_archive / restore_archive / backup_status / staging_dir`。
"""
from __future__ import annotations

import io
import json
import logging
import os
import shutil
import subprocess
import tarfile
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import unquote, urlparse

logger = logging.getLogger("autohunter.backup")

MAGIC = "autohunter-backup"
FORMAT_VERSION = 1

SNAPSHOT_PREFIX = "autohunter-"
LATEST_NAME = "autohunter-latest.dump"
PRE_RESTORE_NAME = "autohunter-pre-restore.dump"
DUMP_MEMBER = "db/autohunter.dump"

_op_lock = threading.Lock()

PROTECTED_DIR_NAMES = {".git", "__pycache__", "node_modules"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


def backup_interval_seconds() -> float:
    hours = float(_env_int("AUTOHUNTER_BACKUP_INTERVAL_HOURS", 24))
    return max(0.0, hours) * 3600.0


def backup_keep() -> int:
    return max(0, _env_int("AUTOHUNTER_BACKUP_KEEP", 1))


def work_backup_max_bytes() -> int:
    return max(0, _env_int("AUTOHUNTER_BACKUP_WORK_MAX_MB", 2048)) * 1024 * 1024


def reserve_bytes() -> int:
    return max(0, _env_int("AUTOHUNTER_BACKUP_RESERVE_MB", 256)) * 1024 * 1024


# ---------------------------------------------------------------------------
# 连接串 / pg 工具
# ---------------------------------------------------------------------------
def dsn() -> str:
    return os.environ.get("DB_URL") or "postgresql+asyncpg://ah:ah@postgres:5432/autohunter"


def _pg_env() -> dict[str, str]:
    """把 SQLAlchemy 异步 URL 拆成 libpq 需要的环境变量。"""
    raw = dsn().replace("postgresql+asyncpg://", "postgresql://").replace(
        "postgresql+psycopg://", "postgresql://"
    )
    parsed = urlparse(raw)
    env = dict(os.environ)
    env["PGHOST"] = parsed.hostname or "postgres"
    env["PGPORT"] = str(parsed.port or 5432)
    env["PGUSER"] = unquote(parsed.username or "ah")
    env["PGPASSWORD"] = unquote(parsed.password or "")
    env["PGDATABASE"] = (parsed.path or "/autohunter").lstrip("/") or "autohunter"
    env.pop("PGPASSFILE", None)
    return env


def _run_pg(args: list[str], what: str) -> str:
    try:
        proc = subprocess.run(
            args, env=_pg_env(), capture_output=True, text=True, timeout=1800
        )
    except FileNotFoundError as exc:  # 镜像里没装 postgresql-client
        raise RuntimeError(f"{what}失败：找不到 {args[0]}（镜像需装 postgresql-client）") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"{what}失败：{proc.stderr.strip()[:400]}")
    return proc.stdout


def dump_database(dest: str | Path) -> Path:
    """`pg_dump -Fc` 到 dest（原子替换）。失败不覆盖旧文件。"""
    dest_path = Path(dest)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest_path.with_name(dest_path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    _run_pg(["pg_dump", "-Fc", "-f", str(tmp)], "数据库备份")
    if not tmp.is_file() or tmp.stat().st_size < 100:
        tmp.unlink(missing_ok=True)
        raise RuntimeError("数据库备份失败：产物为空")
    os.replace(tmp, dest_path)
    return dest_path


def integrity_check(path: str | Path) -> tuple[bool, str]:
    """用 `pg_restore --list` 校验归档可读。"""
    p = Path(path)
    if not p.is_file():
        return False, "文件不存在"
    if p.stat().st_size < 100:
        return False, "文件过小，不像有效备份"
    try:
        _run_pg(["pg_restore", "--list", str(p)], "备份校验")
        return True, "ok"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def restore_database(dump_file: str | Path) -> None:
    """用 pg_restore 覆盖当前库（--clean --if-exists）。"""
    _run_pg(
        [
            "pg_restore",
            "--clean",
            "--if-exists",
            "--no-owner",
            "--no-comments",
            "--single-transaction",
            "-d",
            _pg_env()["PGDATABASE"],
            str(dump_file),
        ],
        "数据库恢复",
    )


# ---------------------------------------------------------------------------
# 目录 / 空间
# ---------------------------------------------------------------------------
def backups_dir() -> Path:
    env = os.environ.get("AUTOHUNTER_BACKUP_DIR")
    if env:
        return Path(env)
    return Path("/app/data/backups")


def staging_dir() -> Path:
    d = backups_dir() / ".staging"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _human_size(n: int | float) -> str:
    size = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.1f}{unit}"
        size /= 1024
    return f"{size:.1f}TB"


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size if path.is_file() else 0
    except OSError:
        return 0


def disk_info(path: Path | None = None) -> dict[str, Any]:
    target = path or backups_dir()
    try:
        usage = shutil.disk_usage(str(target))
        return {
            "total": usage.total,
            "used": usage.used,
            "free": usage.free,
            "free_human": _human_size(usage.free),
        }
    except OSError as exc:
        return {"error": str(exc)}


def assert_free_space(needed: int, path: Path | None = None, what: str = "备份") -> None:
    info = disk_info(path)
    free = int(info.get("free") or 0)
    if free and free < int(needed):
        raise RuntimeError(
            f"{what}空间不足：需要 {_human_size(needed)}，可用 {_human_size(free)}"
        )


def _iter_snapshot_files(d: Path) -> list[Path]:
    out: list[Path] = []
    if not d.is_dir():
        return out
    for p in d.iterdir():
        if not p.is_file():
            continue
        if p.name.startswith(SNAPSHOT_PREFIX) and p.name.endswith(".dump"):
            out.append(p)
    return out


def rotate_snapshots(keep: int | None = None) -> list[str]:
    """本地只留 latest + 一份恢复前快照，清掉旧的。"""
    n = backup_keep() if keep is None else max(0, int(keep))
    d = backups_dir()
    if not d.is_dir():
        return []
    keep_names = {PRE_RESTORE_NAME}
    if n > 0:
        keep_names.add(LATEST_NAME)
    deleted: list[str] = []
    for extra in _iter_snapshot_files(d):
        if extra.name in keep_names:
            continue
        try:
            extra.unlink()
            deleted.append(extra.name)
        except OSError as exc:
            logger.warning("删除备份失败 %s: %s", extra, exc)
    for extra in d.glob("*.tmp"):
        try:
            extra.unlink()
            deleted.append(extra.name)
        except OSError:
            pass
    return deleted


# ---------------------------------------------------------------------------
# 快照
# ---------------------------------------------------------------------------
def snapshot_now() -> dict[str, Any]:
    """覆盖写入 backups/autohunter-latest.dump。KEEP=0 时拒绝。"""
    if backup_keep() <= 0:
        raise RuntimeError("本地快照已关闭（AUTOHUNTER_BACKUP_KEEP=0），请用导出把备份下载带走。")
    dest_dir = backups_dir()
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / LATEST_NAME
    assert_free_space(reserve_bytes(), dest_dir, "本地快照")
    with _op_lock:
        dump_database(dest)
        deleted = rotate_snapshots()
    logger.info("本地快照 %s (%s)", dest.name, _human_size(_file_size(dest)))
    return {
        "ok": True,
        "name": dest.name,
        "path": str(dest),
        "bytes": _file_size(dest),
        "human": _human_size(_file_size(dest)),
        "rotated": deleted,
        "overwritten": True,
    }


def list_snapshots() -> list[dict[str, Any]]:
    d = backups_dir()
    items = []
    for p in sorted(_iter_snapshot_files(d), key=lambda x: x.stat().st_mtime, reverse=True):
        st = p.stat()
        items.append({
            "name": p.name,
            "bytes": st.st_size,
            "human": _human_size(st.st_size),
            "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
            "slot": "latest" if p.name == LATEST_NAME else (
                "pre-restore" if p.name == PRE_RESTORE_NAME else "leftover"
            ),
        })
    return items


def snapshot_file(name: str) -> Path:
    """只允许 backups/ 下 autohunter-*.dump，拒绝路径穿越。"""
    if "/" in name or "\\" in name or name in {".", ".."}:
        raise ValueError("非法快照名")
    if not name.startswith(SNAPSHOT_PREFIX) or ".." in name:
        raise ValueError("非法快照名")
    if not name.endswith(".dump"):
        raise ValueError("非法快照名")
    path = (backups_dir() / name).resolve()
    if path.parent != backups_dir().resolve() or not path.is_file():
        raise FileNotFoundError("快照不存在")
    return path


# ---------------------------------------------------------------------------
# work 目录
# ---------------------------------------------------------------------------
def _work_root() -> Path | None:
    env = os.environ.get("WORKER_WORK_ROOT")
    return Path(env) if env else None


def _iter_work_files(root: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [
            n for n in dirnames
            if n not in PROTECTED_DIR_NAMES and not (Path(dirpath) / n).is_symlink()
        ]
        for name in filenames:
            p = Path(dirpath) / name
            if p.is_symlink() or not p.is_file():
                continue
            yield p


def _work_bytes(root: Path, cap: int) -> int:
    total = 0
    for p in _iter_work_files(root):
        try:
            total += p.stat().st_size
        except OSError:
            continue
        if cap and total > cap:
            return total
    return total


# ---------------------------------------------------------------------------
# 导出 / 恢复归档
# ---------------------------------------------------------------------------
def create_archive(dest: str | Path, include_work: bool = False) -> dict[str, Any]:
    """生成可下载/迁移的 tar.gz：manifest.json + db/autohunter.dump (+ work/)。"""
    dest_path = Path(dest)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    work_root = _work_root() if include_work else None
    work_bytes = 0
    if include_work:
        if work_root is None or not work_root.is_dir():
            raise RuntimeError("工作目录不可用，无法打包 work")
        cap = work_backup_max_bytes()
        work_bytes = _work_bytes(work_root, cap)
        if cap and work_bytes > cap:
            raise RuntimeError(
                f"工作目录约 {_human_size(work_bytes)}，超过上限 {_human_size(cap)}。"
                "请先清理工作目录，或提高 AUTOHUNTER_BACKUP_WORK_MAX_MB。"
            )

    stage = staging_dir()
    assert_free_space(reserve_bytes() + work_bytes, stage, "导出备份")

    with tempfile.TemporaryDirectory(prefix="ah-bak-", dir=str(stage)) as td:
        tmp_dump = Path(td) / "autohunter.dump"
        with _op_lock:
            dump_database(tmp_dump)
        dump_bytes = _file_size(tmp_dump)
        manifest = {
            "magic": MAGIC,
            "version": FORMAT_VERSION,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "include_work": bool(include_work),
            "db_bytes": dump_bytes,
            "db_format": "pg_dump-custom",
            "work_bytes": work_bytes if include_work else 0,
            "integrity": "ok",
        }
        tmp_tar = Path(td) / "archive.tar.gz"
        with tarfile.open(tmp_tar, "w:gz") as tar:
            info = tarfile.TarInfo("manifest.json")
            payload = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
            info.size = len(payload)
            tar.addfile(info, fileobj=io.BytesIO(payload))
            tar.add(tmp_dump, arcname=DUMP_MEMBER)
            if include_work and work_root is not None:
                for p in _iter_work_files(work_root):
                    rel = p.relative_to(work_root).as_posix()
                    tar.add(p, arcname=f"work/{rel}", recursive=False)
        os.replace(tmp_tar, dest_path)

    return {
        **manifest,
        "archive_bytes": _file_size(dest_path),
        "archive_human": _human_size(_file_size(dest_path)),
        "path": str(dest_path),
    }


def _read_manifest(tar: tarfile.TarFile) -> dict[str, Any]:
    try:
        member = tar.getmember("manifest.json")
    except KeyError as exc:
        raise ValueError("不是 AutoHunter 备份：缺少 manifest.json") from exc
    if not member.isfile() or member.size > 64 * 1024:
        raise ValueError("manifest.json 异常")
    raw = tar.extractfile(member)
    if raw is None:
        raise ValueError("无法读取 manifest.json")
    try:
        data = json.loads(raw.read().decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError("manifest.json 不是合法 JSON") from exc
    if data.get("magic") != MAGIC:
        raise ValueError("不是 AutoHunter 备份包")
    if int(data.get("version") or 0) != FORMAT_VERSION:
        raise ValueError(f"不支持的备份版本: {data.get('version')}")
    return data


def _safe_member_name(name: str) -> str:
    n = name.replace("\\", "/").lstrip("/")
    if not n or n.endswith("/"):
        return n
    parts = [p for p in n.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"备份包含非法路径: {name}")
    return "/".join(parts)


def inspect_archive(archive: str | Path) -> dict[str, Any]:
    with tarfile.open(archive, "r:gz") as tar:
        return _read_manifest(tar)


def restore_archive(
    archive: str | Path,
    include_work: bool = False,
    live_db: str | Path | None = None,
    work_root: str | Path | None = None,
) -> dict[str, Any]:
    """校验归档并覆盖当前 PG 库（可选 work）。调用方负责随后重启进程。"""
    archive_path = Path(archive)
    with tarfile.open(archive_path, "r:gz") as tar:
        manifest = _read_manifest(tar)
        try:
            dump_member = tar.getmember(DUMP_MEMBER)
        except KeyError as exc:
            raise ValueError(f"备份缺少 {DUMP_MEMBER}") from exc
        if not dump_member.isfile() or dump_member.size < 100:
            raise ValueError("备份中的数据库无效")

        work_files = 0
        if include_work:
            dest_work = Path(work_root) if work_root else _work_root()
            if dest_work is None:
                raise RuntimeError("工作目录不可用，无法恢复 work")
            dest_work.mkdir(parents=True, exist_ok=True)
            dest_resolved = dest_work.resolve()
            for member in tar.getmembers():
                name = _safe_member_name(member.name)
                if not name.startswith("work/"):
                    continue
                rel = name[len("work/"):]
                if not rel or member.isdir() or not member.isfile():
                    continue
                target = (dest_work / rel).resolve()
                try:
                    target.relative_to(dest_resolved)
                except ValueError as exc:
                    raise ValueError(f"备份包含越界路径: {member.name}") from exc
                target.parent.mkdir(parents=True, exist_ok=True)
                blob = tar.extractfile(member)
                if blob is None:
                    continue
                target.write_bytes(blob.read())
                work_files += 1

        with tempfile.TemporaryDirectory(prefix="ah-restore-") as td:
            extracted = Path(td) / "autohunter.dump"
            src = tar.extractfile(dump_member)
            if src is None:
                raise ValueError("无法读取备份数据库")
            extracted.write_bytes(src.read())
            ok, msg = integrity_check(extracted)
            if not ok:
                raise ValueError(f"备份数据库损坏: {msg}")

            # 恢复前先给当前库做一份 pg_dump，失败也继续（备份已校验过）
            pre = None
            pre_dir = backups_dir()
            pre_dir.mkdir(parents=True, exist_ok=True)
            pre = pre_dir / PRE_RESTORE_NAME
            try:
                with _op_lock:
                    dump_database(pre)
            except Exception as exc:  # noqa: BLE001
                logger.warning("恢复前快照失败（将继续覆盖）: %s", exc)
                pre = None

            with _op_lock:
                restore_database(extracted)
                rotate_snapshots()

    return {
        "ok": True,
        "manifest": manifest,
        "include_work": bool(include_work),
        "work_files": work_files if include_work else 0,
        "pre_restore": pre.name if pre else None,
        "db_path": dsn().split("@")[-1],
    }


def backup_status() -> dict[str, Any]:
    work = _work_root()
    work_bytes = _work_bytes(work, 0) if work and work.is_dir() else 0
    interval = backup_interval_seconds()
    snaps = list_snapshots()
    snap_bytes = sum(int(s.get("bytes") or 0) for s in snaps)
    return {
        "db_path": dsn().split("@")[-1],
        "db_exists": True,
        "db_bytes": _file_size(Path(backups_dir() / LATEST_NAME)),
        "db_human": _human_size(_file_size(Path(backups_dir() / LATEST_NAME))),
        "wal_bytes": 0,
        "shm_bytes": 0,
        "snapshots": snaps,
        "last_snapshot": snaps[0] if snaps else None,
        "snapshots_bytes": snap_bytes,
        "snapshots_human": _human_size(snap_bytes),
        "disk": disk_info(backups_dir()),
        "reserve_human": _human_size(reserve_bytes()),
        "auto_backup": {
            "enabled": interval > 0 and backup_keep() > 0,
            "interval_hours": interval / 3600 if interval else 0,
            "keep": backup_keep(),
        },
        "work": {
            "root": str(work) if work else "",
            "bytes": work_bytes,
            "human": _human_size(work_bytes),
            "max_human": _human_size(work_backup_max_bytes()),
        },
    }


async def run_periodic_backup() -> None:
    """启动时清掉多出来的旧快照；interval=0 则不再自动打新的。"""
    import asyncio

    try:
        from app.db.session import IS_SQLITE
        if IS_SQLITE:
            # 本地 SQLite 模式没有 pg_dump，直接跳过周期备份（生产 Docker 走 PG）
            logger.info("SQLite 本地模式：跳过 PostgreSQL 自动备份")
            return
    except Exception:
        pass

    try:
        deleted = rotate_snapshots()
        if deleted:
            logger.info("已清理过期本地快照: %s", ", ".join(deleted))
    except Exception:
        logger.exception("清理过期快照失败")

    interval = backup_interval_seconds()
    if interval <= 0 or backup_keep() <= 0:
        logger.info("自动备份已关闭（AUTOHUNTER_BACKUP_INTERVAL_HOURS=0 或 KEEP=0），请用设置页导出带走")
        return

    async def _once(reason: str) -> None:
        loop = asyncio.get_running_loop()
        try:
            result = await loop.run_in_executor(None, snapshot_now)
            logger.info("自动备份完成 (%s): %s", reason, result.get("name"))
        except Exception:
            logger.exception("自动备份失败 (%s)", reason)

    snaps = list_snapshots()
    due = True
    if snaps:
        try:
            last = datetime.fromisoformat(snaps[0]["mtime"])
            due = (datetime.now(timezone.utc) - last).total_seconds() >= interval
        except Exception:
            due = True
    if due:
        await _once("startup")

    while True:
        await asyncio.sleep(interval)
        await _once("interval")
