"""Hunter 的目标接入层（只负责「拿目标去挖」，不做任何资产测绘）。

资产测绘已拆分为独立 Agent（app/recon）：多引擎搜集、探活画像、静态两轮快测、
评分、归属标注、hot/standard/pending_audit/rejected 分流全部在测绘侧完成。

Hunter 这里只做三件事：
1. 从资产测绘库（recon_assets）的待挖池（pool=standard）按评分降序取资产 → 写成 Target；
2. 手动清单（manual / both）与单站协作（site）保留原行为；
3. 不再调用 FOFA 或任何测绘引擎，不再消费/存储任何测绘 Key。
"""
from __future__ import annotations

import asyncio
import os
from collections.abc import Awaitable, Callable

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents import auth_bootstrap, prefilter, site_collab
from app.agents.manual_targets import parse_manual_targets
from app.db.models import Target, Task
from app.queue_policy import ready_queue_clause
from app.recon.models import POOL_STANDARD, ReconAsset
from app.timeutil import utcnow_naive
from app.urlnorm import ensure_scheme, is_unusable_host, normalize_host as _norm_host

ProgressCallback = Callable[[str, str, dict], Awaitable[None]]
ProgressReporter = Callable[..., Awaitable[None]]

# 大批量入队时分批 commit，避免一次 flush 上万行把 SQLite/PG 冲垮。
_ENQUEUE_COMMIT_BATCH = max(50, int(os.environ.get("ENQUEUE_COMMIT_BATCH", "200")))
# 每次从资产库最多取多少个目标入队（队列水位低时补充）
_POOL_REFILL_LIMIT = max(10, int(os.environ.get("RECON_POOL_REFILL_LIMIT", "80")))
# 手动清单跨任务 host 去重（默认开；任务 fofa_config.allow_duplicate_hosts=true 可强制覆盖）
CROSS_TASK_HOST_DEDUP = os.environ.get("CROSS_TASK_HOST_DEDUP", "1").lower() not in {"0", "false", "no"}


def _auth_context_for(task: Task, url: str) -> dict | None:
    """入队时按 Task.auth_bindings 匹配目标；无凭据区则返回 None（不写字段）。"""
    bindings = getattr(task, "auth_bindings", None) or []
    if not auth_bootstrap.has_any_bindings(bindings):
        return None
    manual = [item["url"] for item in parse_manual_targets(task.manual_targets or [])]
    return auth_bootstrap.resolve_auth_context_for_target(bindings, url, manual)


def normalize_host(url_or_host: str) -> str:
    """归一化为 host（去协议、去末尾/、小写）。裸 IPv6 走安全解析，避免 .port 抛错。"""
    return _norm_host(url_or_host)


def _is_unusable(raw: str, host: str) -> bool:
    return is_unusable_host(raw) or is_unusable_host(host)


def _is_loopback_asset(host: str, url: str = "", ip: str = "") -> bool:
    return (
        prefilter.is_loopback_target(host)
        or prefilter.is_loopback_target(url)
        or prefilter.is_loopback_ip(ip)
    )


def _ensure_url(host: str) -> str:
    return ensure_scheme(host)


async def _existing_hosts(session: AsyncSession, task_id: str) -> set[str]:
    rows = await session.execute(select(Target.host).where(Target.task_id == task_id))
    return {r[0] for r in rows.all()}


def _mark_site_collect_idle(task: Task) -> None:
    cfg = dict(task.fofa_config or {})
    phase = str(cfg.get("collector_phase") or "")
    text = str(cfg.get("collector_phase_text") or "")
    if phase == "enrich" or "补充泄露凭据" in text or "凭据库" in text or "待查凭据库" in text:
        cfg["collector_phase"] = "idle"
        cfg["collector_phase_text"] = "单站路线已齐，搜集待命"
        task.fofa_config = cfg


async def refill(session: AsyncSession, task: Task, low_watermark: int = 5,
                 batch_pages: int = 1,
                 progress_cb: ProgressCallback | None = None,
                 on_provider_failure=None) -> int:
    """补充目标：从资产测绘库待挖池按评分降序取资产（或手动清单 / 单站协作）。返回新入队数量。"""
    queued = (await session.execute(
        select(func.count()).select_from(Target).where(
            Target.task_id == task.id, ready_queue_clause())
    )).scalar() or 0
    if queued >= low_watermark:
        cfg = dict(task.fofa_config or {})
        phase = str(cfg.get("collector_phase") or "")
        text = str(cfg.get("collector_phase_text") or "")
        if phase in ("enrich", "dispatch") and "正在入队" in text:
            cfg["collector_phase"] = "idle"
            cfg["collector_phase_text"] = f"队列充足（queued={queued}），测绘库待命"
            task.fofa_config = cfg
            await session.commit()
        return 0

    async def progress(phase: str, text: str, *, persist: bool = True, **payload) -> None:
        cfg = dict(task.fofa_config or {})
        cfg.update(collector_phase=phase, collector_phase_text=text, collector_phase_payload=payload)
        task.fofa_config = cfg
        if progress_cb:
            await progress_cb(phase, text, {**payload, "_persist": persist})

    seen = await _existing_hosts(session, task.id)
    added = 0
    # 结束读事务，避免探活/批量写入期间快照钉住 WAL
    await session.commit()

    # 单站协作：同一个真实 host 按路线拆成多个 worker，不走测绘库
    if task.target_source == "site":
        added += await _site_collect(session, task, progress)
        if added == 0:
            _mark_site_collect_idle(task)
        await session.commit()
        return added

    # 1) 手动清单：清理分析（去备注/括号 IP/补协议/保路径）后入队
    if task.target_source in ("manual", "both") and task.manual_targets:
        parsed = parse_manual_targets(task.manual_targets)
        # 跨任务 host 去重：其他任务已在挖/已测过的目标不重复消耗 worker。
        # 覆盖方式：任务 fofa_config.allow_duplicate_hosts=true（或全局 CROSS_TASK_HOST_DEDUP=0）。
        occupied: set[str] = set()
        if CROSS_TASK_HOST_DEDUP and not bool((task.fofa_config or {}).get("allow_duplicate_hosts")):
            try:
                other_rows = (await session.execute(
                    select(Target.host, Target.status, Target.task_id, Task.status)
                    .join(Task, Task.id == Target.task_id)
                    .where(Target.task_id != task.id)
                )).all()
                active_other = {str(tid) for _h, _st, tid, ts in other_rows if ts in ("running", "idle")}
                for h, st, tid, _ts in other_rows:
                    if not h:
                        continue
                    hs = str(h).strip().lower()
                    if st in ("assigned", "scanning", "done", "dead") or (
                        st == "queued" and str(tid) in active_other
                    ):
                        occupied.add(hs)
            except Exception:  # noqa: BLE001
                occupied = set()
        cross_dup_skipped = 0
        pending: list[dict] = []
        for item in parsed:
            host = item.get("host") or ""
            url = item.get("url") or ""
            if not host or host in seen:
                continue
            seen.add(host)
            if occupied and host.strip().lower() in occupied:
                cross_dup_skipped += 1
                continue
            if _is_unusable(url, host):
                continue
            if prefilter.is_sensitive_host(host) or prefilter.is_sensitive_host(url):
                session.add(Target(
                    task_id=task.id, url=url or _ensure_url(host), host=host,
                    source="manual", status="skipped",
                    verdict="skip_sensitive",
                    dead_reason=prefilter._SENSITIVE_SKIP_REASON,
                ))
                continue
            if _is_loopback_asset(host, url):
                session.add(Target(
                    task_id=task.id, url=url or _ensure_url(host), host=host,
                    source="manual", status="skipped",
                    verdict="skip_loopback",
                    dead_reason=prefilter.LOOPBACK_SKIP_REASON,
                ))
                continue
            pending.append({"url": url or _ensure_url(host), "host": host})
        if pending:
            dup_note = f"，跨任务去重跳过 {cross_dup_skipped} 个" if cross_dup_skipped else ""
            await progress(
                "dispatch",
                f"手动清单：清理后 {len(pending)} 个目标{dup_note}，正在入队",
                candidates=len(parsed), survivors=len(pending),
                cross_task_dup_skipped=cross_dup_skipped,
            )
            manual_added = 0
            for i, c in enumerate(pending, 1):
                url = c["url"]
                session.add(Target(
                    task_id=task.id, url=url, host=c["host"],
                    source="manual", status="queued",
                    leaked_creds=c.get("leaked_creds") or None,
                    auth_context=_auth_context_for(task, url),
                ))
                manual_added += 1
                added += 1
                if i % _ENQUEUE_COMMIT_BATCH == 0:
                    await session.commit()
                    await progress(
                        "enrich",
                        f"手动清单：补充凭据完成，正在入队 {i}/{len(pending)}",
                        survivors=len(pending), enqueued=i, persist=False,
                    )
                    await asyncio.sleep(0)
            if manual_added % _ENQUEUE_COMMIT_BATCH != 0:
                await session.commit()
            await progress(
                "idle",
                f"手动清单：入队完成 {manual_added}/{len(pending)}"
                + (f"（跨任务去重跳过 {cross_dup_skipped} 个）" if cross_dup_skipped else ""),
                survivors=len(pending), enqueued=manual_added,
                cross_task_dup_skipped=cross_dup_skipped,
            )

    # 2) 资产测绘库：取 hot / standard 池里尚未被取走的资产
    if task.target_source in ("pool", "fofa", "both"):
        added += await _pool_collect(session, task, seen, progress)

    await session.commit()
    return added


async def _pool_collect(session: AsyncSession, task: Task, seen: set[str],
                        progress: ProgressReporter) -> int:
    """从 recon_assets 待挖池取目标：按 score 降序（高分优先）；取走后标记 taken_by 防重复分派。"""
    batch_limit = _POOL_REFILL_LIMIT
    filters = [
        ReconAsset.pool == POOL_STANDARD,
        ReconAsset.taken_by == "",
    ]
    recon_job_id = (getattr(task, "recon_job_id", "") or "").strip()
    if recon_job_id:
        filters.append(ReconAsset.recon_task_id == recon_job_id)

    rows = (await session.execute(
        select(ReconAsset)
        .where(*filters)
        .order_by(ReconAsset.score.desc(), ReconAsset.created_at.asc())
        .limit(batch_limit * 2)
    )).scalars().all()
    if not rows:
        await progress(
            "idle",
            "资产测绘库暂无待挖资产（待挖池为空），等待测绘 Agent 产出",
            remaining=0,
        )
        return 0

    added = 0
    now = utcnow_naive()
    skipped_dup = 0
    for asset in rows:
        if added >= batch_limit:
            break
        host = (asset.host or "").strip()
        if not host:
            continue
        if host in seen:
            # 该任务已有这个 host（之前入过队/打过），标成已取走，避免反复被挑出来
            if not asset.taken_by:
                asset.taken_by = task.id
                asset.taken_at = now
                skipped_dup += 1
            continue
        url = asset.url or _ensure_url(host)
        score = float(asset.score or 0.0)
        reason = (asset.reason or asset.pool_reason or "测绘库资产")[:300]
        session.add(Target(
            task_id=task.id, url=url, host=host,
            ip=asset.ip or "", org=asset.org or "", title=(asset.title or "")[:500],
            source="recon", status="queued",
            is_edu=asset.is_edu, school=(asset.school or "")[:200],
            priority_score=score, priority_reason=reason,
            leaked_creds=None,
            auth_context=_auth_context_for(task, url),
        ))
        asset.taken_by = task.id
        asset.taken_at = now
        seen.add(host)
        added += 1
        if added % 20 == 0:
            await session.commit()
            await asyncio.sleep(0)

    cfg = dict(task.fofa_config or {})
    cfg.update(
        collector_phase="idle",
        collector_phase_text=(
            f"资产测绘库：本轮入队 {added} 个（按评分降序，高分优先）"
            + (f"，跳过已挖过 {skipped_dup} 个" if skipped_dup else "")
        ),
        last_pool_added=added,
        last_skipped_low=0,
        last_skipped_cluster=0,
        last_skipped_filter=0,
        last_dropped_out_of_scope=0,
    )
    task.fofa_config = cfg
    await progress(
        "idle",
        f"资产测绘库：本轮入队 {added} 个目标（按评分降序）" + (f"（跳过已挖过 {skipped_dup} 个）" if skipped_dup else ""),
        added=added, skipped_dup=skipped_dup,
    )
    return added


# ── 单站协作（保留原行为，不依赖 FOFA） ─────────────────────────
async def _site_hosts_missing_routes(session: AsyncSession, task_id: str,
                                     work: list[dict], routes: list) -> list[dict]:
    if not work or not routes:
        return []
    hosts = [c["host"] for c in work]
    rows = (await session.execute(
        select(Target.host, Target.source).where(
            Target.task_id == task_id, Target.host.in_(hosts))
    )).all()
    have: dict[str, set[str]] = {}
    for host, source in rows:
        have.setdefault(host, set()).add(source)
    pending: list[dict] = []
    for item in work:
        missing = [route for route in routes if route.source not in have.get(item["host"], set())]
        if not missing:
            continue
        item["missing_routes"] = missing
        pending.append(item)
    return pending


async def _site_collect(session: AsyncSession, task: Task,
                        progress: ProgressReporter | None = None) -> int:
    """把用户给的单站目标拆成多条协作路线入队（与资产测绘无关）。"""
    parsed = parse_manual_targets(task.manual_targets or [])
    if not parsed:
        return 0
    work: list[dict] = []
    for item in parsed:
        host = item.get("host") or ""
        url = item.get("url") or ""
        if not host:
            continue
        if _is_unusable(url, host):
            continue
        if prefilter.is_sensitive_host(host) or prefilter.is_sensitive_host(url):
            existing = (await session.execute(
                select(Target.source).where(Target.task_id == task.id, Target.host == host)
            )).all()
            if not existing:
                session.add(Target(
                    task_id=task.id, url=url or _ensure_url(host), host=host,
                    source="site", status="skipped", verdict="skip_sensitive",
                    dead_reason=prefilter._SENSITIVE_SKIP_REASON,
                ))
            continue
        if _is_loopback_asset(host, url):
            existing = (await session.execute(
                select(Target.source).where(Target.task_id == task.id, Target.host == host)
            )).all()
            if not existing:
                session.add(Target(
                    task_id=task.id, url=url or _ensure_url(host), host=host,
                    source="site", status="skipped", verdict="skip_loopback",
                    dead_reason=prefilter.LOOPBACK_SKIP_REASON,
                ))
            continue
        work.append({"url": url or _ensure_url(host), "host": host})

    routes = list(site_collab.initial_routes_for(task))
    pending = await _site_hosts_missing_routes(session, task.id, work, routes)
    if not pending:
        return 0
    added = 0
    for c in pending:
        host = c["host"]
        url = c["url"]
        leaked = c.get("leaked_creds") or None
        for route in c.get("missing_routes") or routes:
            session.add(Target(
                task_id=task.id, url=url, host=host, source=route.source, status="queued",
                priority_score=route.priority, priority_reason=site_collab.route_reason(route),
                leaked_creds=leaked, auth_context=_auth_context_for(task, url),
            ))
            added += 1
        await session.commit()
    return added
