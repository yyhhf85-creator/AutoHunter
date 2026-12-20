"""资产测绘 Agent HTTP API（/api/recon/*）。"""
from __future__ import annotations

from collections import Counter
from datetime import timedelta
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Task as HuntTask, Target as HuntTarget, TaskEvent, to_cst_iso
from app.db.session import get_session
from app.engines import get_engine, list_engines
from app.recon import config as recon_config
from app.recon import service
from app.recon.models import (
    POOL_AUDIT,
    POOL_REJECTED,
    POOL_STANDARD,
    POOL_UNREACHABLE,
    POOLS,
    ReconAsset,
    ReconTask,
)
from app.settings_service import mask_secret
from app.timeutil import utcnow_naive

router = APIRouter(prefix="/api/recon", tags=["recon"])


# ── 配置 ───────────────────────────────────────────────────────
class ReconConfigUpdate(BaseModel):
    default_engine: Optional[str] = None
    max_pages: Optional[int] = None
    page_size: Optional[int] = None
    default_intent_mode: Optional[str] = None
    engines: Optional[dict[str, dict[str, Any]]] = None


@router.get("/config")
async def get_recon_config(session: AsyncSession = Depends(get_session)):
    conf = await recon_config.load_config(session)
    out = recon_config.public_config(conf)
    return out


@router.put("/config")
async def put_recon_config(req: ReconConfigUpdate, session: AsyncSession = Depends(get_session)):
    payload = req.model_dump(exclude_unset=True)
    if "default_engine" in payload and payload["default_engine"]:
        if not any(e["name"] == payload["default_engine"] for e in list_engines()):
            raise HTTPException(400, "未知的测绘引擎")
    return await recon_config.save_config(session, payload)


# ── 测绘任务 ───────────────────────────────────────────────────
class ReconTaskCreate(BaseModel):
    name: str = ""
    src_type: str = "edusrc"
    engine: str = ""
    query: str = ""
    intent_mode: str = ""
    max_pages: Optional[int] = None
    page_size: Optional[int] = None
    auto_start: bool = True


class ReconTaskUpdate(BaseModel):
    name: Optional[str] = None
    src_type: Optional[str] = None
    engine: Optional[str] = None
    query: Optional[str] = None
    intent_mode: Optional[str] = None
    max_pages: Optional[int] = None
    page_size: Optional[int] = None


@router.get("/tasks")
async def list_recon_tasks(session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(
        select(ReconTask).order_by(ReconTask.created_at.desc())
    )).scalars().all()
    items = []
    for t in rows:
        d = service.task_to_dict(t)
        d["running"] = service.manager.is_running(t.id)
        items.append(d)
    return {"items": items, "active": service.manager.snapshot()}


@router.post("/tasks")
async def create_recon_task(req: ReconTaskCreate, session: AsyncSession = Depends(get_session)):
    conf = await recon_config.load_config(session)
    engine_name = (req.engine or "").strip() or conf.get("default_engine", "fofa")
    if not any(e["name"] == engine_name for e in list_engines()):
        raise HTTPException(400, "未知的测绘引擎")
    src_type = "enterprise" if (req.src_type or "").lower() in ("enterprise", "企业", "企业src") else "edusrc"
    query = (req.query or "").strip()
    if not query:
        raise HTTPException(400, "请填写测绘语法或搜集意图")
    intent_mode = (req.intent_mode or "").strip().lower()
    if intent_mode not in ("", "syntax", "intent"):
        raise HTTPException(400, "intent_mode 只能是 syntax / intent / 留空")
    max_pages = req.max_pages if req.max_pages is not None else int(conf.get("max_pages", 20))
    page_size = req.page_size if req.page_size is not None else int(conf.get("page_size", 100))
    max_pages = max(1, min(5000, int(max_pages)))
    page_size = max(1, min(1000, int(page_size)))
    name = (req.name or "").strip()[:190] or f"{'企业' if src_type == 'enterprise' else 'Edu'}测绘 · {query[:40]}"
    task = ReconTask(
        name=name, src_type=src_type, engine=engine_name, query=query,
        intent_mode=intent_mode, max_pages=max_pages, page_size=page_size,
        status="created", state={}, progress_text="等待启动",
    )
    session.add(task)
    await session.commit()
    await session.refresh(task)
    if req.auto_start:
        task.status = "running"
        task.progress_text = "启动中…"
        task.last_run_at = utcnow_naive()
        await session.commit()
        await service.manager.start(task.id)
    out = service.task_to_dict(task)
    out["running"] = service.manager.is_running(task.id)
    return out


@router.get("/tasks/{task_id}")
async def get_recon_task(task_id: str, session: AsyncSession = Depends(get_session)):
    task = await session.get(ReconTask, task_id)
    if not task:
        raise HTTPException(404, "测绘任务不存在")
    out = service.task_to_dict(task)
    out["running"] = service.manager.is_running(task_id)
    return out


@router.post("/tasks/{task_id}/start")
async def start_recon_task(task_id: str, session: AsyncSession = Depends(get_session)):
    task = await session.get(ReconTask, task_id)
    if not task:
        raise HTTPException(404, "测绘任务不存在")
    if task.status == "running" and service.manager.is_running(task_id):
        return service.task_to_dict(task)
    if task.status == "done":
        task.state = {}
        task.pages_fetched = 0
        task.total_candidates = 0
        task.total_new = 0
    else:
        st = dict(task.state or {})
        st["retry_after"] = 0
        st["error_count"] = 0
        st.pop("last_error", None)
        task.state = st
    task.status = "running"
    task.progress_text = "启动中…"
    task.last_run_at = utcnow_naive()
    await session.commit()
    await service.manager.start(task_id)
    out = service.task_to_dict(task)
    out["running"] = True
    return out


@router.patch("/tasks/{task_id}")
async def update_recon_task(task_id: str, req: ReconTaskUpdate,
                            session: AsyncSession = Depends(get_session)):
    task = await session.get(ReconTask, task_id)
    if not task:
        raise HTTPException(404, "测绘任务不存在")
    patch = req.model_dump(exclude_unset=True)
    running = service.manager.is_running(task_id)
    # 查询/引擎/每页条数在运行中修改会造成翻页偏移或语法跳变，必须先暂停（值未变则忽略）
    running_heavy_changed = False
    if "query" in patch and patch["query"] is not None:
        if str(patch["query"]).strip() != (task.query or ""):
            running_heavy_changed = True
    if "page_size" in patch and patch["page_size"] is not None:
        if max(1, min(1000, int(patch["page_size"]))) != int(task.page_size or 0):
            running_heavy_changed = True
    if "src_type" in patch and patch["src_type"] is not None:
        raw_st = str(patch["src_type"]).strip().lower()
        st_val = "enterprise" if raw_st in ("enterprise", "企业", "企业src") else "edusrc"
        if raw_st not in ("edusrc", "enterprise", "企业", "企业src"):
            raise HTTPException(400, "src_type 只能是 edusrc / enterprise")
        if st_val != (task.src_type or "edusrc"):
            running_heavy_changed = True
    if "engine" in patch and patch["engine"] is not None:
        ev = str(patch["engine"]).strip()
        if ev and not any(e["name"] == ev for e in list_engines()):
            raise HTTPException(400, "未知的测绘引擎")
        if ev and ev != (task.engine or ""):
            running_heavy_changed = True
    if "intent_mode" in patch and patch["intent_mode"] is not None:
        iv = str(patch["intent_mode"]).strip().lower()
        if iv not in ("", "syntax", "intent"):
            raise HTTPException(400, "intent_mode 只能是 syntax / intent / 留空")
        if iv != (task.intent_mode or ""):
            running_heavy_changed = True
    if running and running_heavy_changed:
        raise HTTPException(400, "任务运行中，请先暂停后再修改查询语法/引擎/每页条数")
    if "name" in patch and patch["name"] is not None:
        nm = str(patch["name"]).strip()[:190]
        if nm:
            task.name = nm
    if "max_pages" in patch and patch["max_pages"] is not None:
        task.max_pages = max(1, min(5000, int(patch["max_pages"])))
    if "src_type" in patch and patch["src_type"] is not None:
        raw = str(patch["src_type"]).strip().lower()
        if raw not in ("edusrc", "enterprise", "企业", "企业src"):
            raise HTTPException(400, "src_type 只能是 edusrc / enterprise")
        task.src_type = "enterprise" if raw in ("enterprise", "企业", "企业src") else "edusrc"
    if "engine" in patch and patch["engine"] is not None:
        eng_name = str(patch["engine"]).strip()
        if eng_name and not any(e["name"] == eng_name for e in list_engines()):
            raise HTTPException(400, "未知的测绘引擎")
        if eng_name:
            task.engine = eng_name
    if "intent_mode" in patch and patch["intent_mode"] is not None:
        im = str(patch["intent_mode"]).strip().lower()
        if im not in ("", "syntax", "intent"):
            raise HTTPException(400, "intent_mode 只能是 syntax / intent / 留空")
        task.intent_mode = im
    reset_search = False
    if "query" in patch and patch["query"] is not None:
        q = str(patch["query"]).strip()
        if not q:
            raise HTTPException(400, "查询语法/意图不能为空")
        if q != (task.query or ""):
            task.query = q
            reset_search = True
    if "page_size" in patch and patch["page_size"] is not None:
        ps = max(1, min(1000, int(patch["page_size"])))
        if ps != int(task.page_size or 0):
            task.page_size = ps
            reset_search = True
    if reset_search:
        st = dict(task.state or {})
        st.update(cursor=0, current_query="", history=[], empty_streak=0,
                  empty_query_streak=0, exhausted=False, retry_after=0, error_count=0,
                  last_error="")
        st.pop("pending_page", None)
        task.state = st
        task.pages_fetched = 0
        task.total_candidates = 0
        task.total_new = 0
        task.progress_text = "任务配置已修改，从第 1 页重新开始"
    await session.commit()
    await session.refresh(task)
    out = service.task_to_dict(task)
    out["running"] = service.manager.is_running(task_id)
    return out


@router.post("/tasks/{task_id}/pause")
async def pause_recon_task(task_id: str, session: AsyncSession = Depends(get_session)):
    task = await session.get(ReconTask, task_id)
    if not task:
        raise HTTPException(404, "测绘任务不存在")
    task.status = "paused"
    task.progress_text = "已暂停"
    await session.commit()
    await service.manager.stop(task_id)
    out = service.task_to_dict(task)
    out["running"] = False
    return out


@router.delete("/tasks/{task_id}")
async def delete_recon_task(task_id: str, session: AsyncSession = Depends(get_session)):
    task = await session.get(ReconTask, task_id)
    if not task:
        raise HTTPException(404, "测绘任务不存在")
    await service.manager.stop(task_id)
    # 该任务发现且尚未被 Hunter 取走的资产一并删除；已被取走的保留（Hunter 侧还要看来源）
    await session.execute(
        delete(ReconAsset).where(ReconAsset.recon_task_id == task_id, ReconAsset.taken_by == "")
    )
    await session.delete(task)
    await session.commit()
    return {"ok": True}


# ── 运行健康指标 ───────────────────────────────────────────────
@router.get("/health")
async def recon_health(session: AsyncSession = Depends(get_session)):
    """轻量可观测指标：池子/任务/目标状态 + 最近 15 分钟 LLM 轮次与错误率。"""
    pool_rows = (await session.execute(
        select(ReconAsset.pool, func.count()).group_by(ReconAsset.pool)
    )).all()
    pools = {p: 0 for p in POOLS}
    for pool, cnt in pool_rows:
        key = POOL_STANDARD if pool in ("hot", POOL_STANDARD) else pool
        if key in pools:
            pools[key] += int(cnt)
    task_rows = (await session.execute(
        select(ReconTask.status, func.count()).group_by(ReconTask.status)
    )).all()
    recon_tasks = {str(st): int(c) for st, c in task_rows}
    hunt_rows = (await session.execute(
        select(HuntTask.status, func.count()).group_by(HuntTask.status)
    )).all()
    hunt_tasks = {str(st): int(c) for st, c in hunt_rows}
    tgt_rows = (await session.execute(
        select(HuntTarget.status, func.count()).group_by(HuntTarget.status)
    )).all()
    targets = {str(st): int(c) for st, c in tgt_rows}

    window_min = 15
    cutoff = utcnow_naive() - timedelta(minutes=window_min)
    events = (await session.execute(
        select(TaskEvent.kind, TaskEvent.message).where(TaskEvent.ts >= cutoff)
    )).all()
    kind_counts: Counter = Counter()
    quota_errors = 0
    for kind, msg in events:
        k = str(kind or "")
        kind_counts[k] += 1
        if k in ("llm_error", "llm_provider_failed", "llm_soft_retry"):
            low = str(msg or "").lower()
            if any(w in low for w in ("额度", "余额", "insufficient", "balance", "quota")):
                quota_errors += 1
    rounds = int(kind_counts.get("llm_round_start", 0))
    errors = int(kind_counts.get("llm_provider_failed", 0) + kind_counts.get("llm_error", 0))
    error_rate = round(min(1.0, errors / max(1, rounds)), 3) if rounds else 0.0
    warnings: list[str] = []
    if quota_errors > 0:
        warnings.append(f"最近 {window_min} 分钟出现 {quota_errors} 次模型额度/余额错误，请检查 API Key 余额")
    elif error_rate >= 0.2 and errors >= 3:
        warnings.append(f"最近 {window_min} 分钟模型错误率 {round(error_rate * 100)}%，建议降低并发或更换端点")
    return {
        "pools": pools,
        "recon_tasks": recon_tasks,
        "hunt_tasks": hunt_tasks,
        "targets": targets,
        "llm": {
            "window_minutes": window_min,
            "rounds": rounds,
            "errors": errors,
            "quota_errors": quota_errors,
            "error_rate": error_rate,
            "provider_failed": int(kind_counts.get("llm_provider_failed", 0)),
            "forced_finish": int(kind_counts.get("worker_forced_finish", 0)),
        },
        "warnings": warnings,
    }


# ── 资产库 ─────────────────────────────────────────────────────
@router.get("/overview")
async def recon_overview(session: AsyncSession = Depends(get_session)):
    pool_counts = {p: 0 for p in POOLS}
    rows = (await session.execute(
        select(ReconAsset.pool, func.count()).group_by(ReconAsset.pool)
    )).all()
    for pool, cnt in rows:
        key = POOL_STANDARD if pool in ("hot", POOL_STANDARD) else pool  # 兼容历史 hot 数据
        if key in pool_counts:
            pool_counts[key] += int(cnt)
    total = sum(pool_counts.values())
    taken = (await session.execute(
        select(func.count()).select_from(ReconAsset).where(ReconAsset.taken_by != "")
    )).scalar() or 0
    audit_pending = (await session.execute(
        select(func.count()).select_from(ReconAsset).where(
            ReconAsset.pool == POOL_AUDIT, ReconAsset.audit_status == "pending")
    )).scalar() or 0
    task_rows = (await session.execute(
        select(ReconTask.status, func.count()).group_by(ReconTask.status)
    )).all()
    task_counts = {str(s): int(c) for s, c in task_rows}
    return {
        "total": int(total),
        "taken": int(taken),
        "available": int(total - taken),
        "pools": pool_counts,
        "audit_pending": int(audit_pending),
        "tasks": task_counts,
        "running_tasks": len(service.manager.snapshot().get("active") or []),
    }


@router.get("/assets")
async def list_recon_assets(
    pool: str = Query("", description="hot/standard/pending_audit/rejected；空=全部"),
    q: str = Query("", description="按 host/title/org/school/原因 模糊搜索"),
    task_id: str = Query("", description="按首个发现它的测绘任务过滤"),
    site_type: str = Query(""),
    taken: str = Query("", description="1=已被 Hunter 取走；0=未取走"),
    sort: str = Query("score", description="score / created / updated"),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
):
    stmt = select(ReconAsset)
    if pool:
        if pool not in POOLS:
            raise HTTPException(400, "未知的资产池")
        stmt = stmt.where(ReconAsset.pool == pool)
    if task_id:
        stmt = stmt.where(ReconAsset.recon_task_id == task_id)
    if site_type:
        stmt = stmt.where(ReconAsset.site_type == site_type)
    if taken == "1":
        stmt = stmt.where(ReconAsset.taken_by != "")
    elif taken == "0":
        stmt = stmt.where(ReconAsset.taken_by == "")
    if q.strip():
        kw = f"%{q.strip()}%"
        stmt = stmt.where(or_(
            ReconAsset.host.ilike(kw), ReconAsset.url.ilike(kw), ReconAsset.title.ilike(kw),
            ReconAsset.org.ilike(kw), ReconAsset.school.ilike(kw), ReconAsset.reason.ilike(kw),
            ReconAsset.pool_reason.ilike(kw),
        ))
    total = (await session.execute(
        select(func.count()).select_from(stmt.subquery())
    )).scalar() or 0
    if sort == "created":
        stmt = stmt.order_by(ReconAsset.created_at.desc())
    elif sort == "updated":
        stmt = stmt.order_by(ReconAsset.updated_at.desc())
    else:
        stmt = stmt.order_by(ReconAsset.score.desc(), ReconAsset.created_at.desc())
    rows = (await session.execute(stmt.offset((page - 1) * limit).limit(limit))).scalars().all()
    return {
        "total": int(total), "page": page, "limit": limit,
        "items": [service.asset_to_dict(a, brief=True) for a in rows],
    }


@router.get("/assets/{asset_id}")
async def get_recon_asset(asset_id: str, session: AsyncSession = Depends(get_session)):
    asset = await session.get(ReconAsset, asset_id)
    if not asset:
        raise HTTPException(404, "资产不存在")
    return service.asset_to_dict(asset)


class AuditRequest(BaseModel):
    action: str = Field(..., description="standard（兼容 hot）/ reject / reopen")
    note: str = ""


def _apply_audit(asset: ReconAsset, action: str, note: str) -> None:
    note = (note or "").strip()[:500]
    now = utcnow_naive()
    old = asset.pool
    if action in ("standard", "hot", "pool"):
        # hot 仅作旧客户端兼容，映射到统一待挖池（按评分排序）
        asset.pool = POOL_STANDARD
        asset.audit_status = "accepted"
        asset.pool_reason = f"人工审计通过 → 待挖池{'：' + note if note else ''}（原池 {old}）"
    elif action == "reject":
        asset.pool = POOL_REJECTED
        asset.audit_status = "rejected"
        asset.pool_reason = f"人工审计淘汰{'：' + note if note else ''}（原池 {old}）"
    elif action == "reopen":
        asset.pool = POOL_AUDIT
        asset.audit_status = "pending"
        asset.pool_reason = f"人工重新放回待审计{'：' + note if note else ''}（原池 {old}）"
    else:
        raise HTTPException(400, "action 只能是 standard（兼容 hot）/ reject / reopen")
    asset.audit_note = note
    asset.audited_at = now


@router.post("/assets/{asset_id}/audit")
async def audit_recon_asset(asset_id: str, req: AuditRequest, session: AsyncSession = Depends(get_session)):
    asset = await session.get(ReconAsset, asset_id)
    if not asset:
        raise HTTPException(404, "资产不存在")
    _apply_audit(asset, req.action.strip().lower(), req.note)
    await session.commit()
    await session.refresh(asset)
    return service.asset_to_dict(asset)


class BatchAuditRequest(BaseModel):
    ids: list[str] = Field(default_factory=list)
    action: str = "standard"
    note: str = ""


@router.post("/assets/batch_audit")
async def batch_audit_recon_assets(req: BatchAuditRequest, session: AsyncSession = Depends(get_session)):
    ids = [str(i).strip() for i in (req.ids or []) if str(i).strip()]
    if not ids:
        raise HTTPException(400, "ids 不能为空")
    action = (req.action or "").strip().lower()
    ok = 0
    for aid in ids:
        asset = await session.get(ReconAsset, aid)
        if not asset:
            continue
        _apply_audit(asset, action, req.note)
        ok += 1
    await session.commit()
    return {"ok": True, "success_count": ok}


class ResetTakenRequest(BaseModel):
    ids: list[str] = Field(default_factory=list)


@router.post("/assets/release")
async def release_recon_assets(req: ResetTakenRequest, session: AsyncSession = Depends(get_session)):
    """把已被 Hunter 取走但需要重新挖掘的资产放回可用状态（人工维护用）。"""
    ok = 0
    for aid in req.ids or []:
        asset = await session.get(ReconAsset, aid)
        if asset and asset.taken_by:
            asset.taken_by = ""
            asset.taken_at = None
            ok += 1
    await session.commit()
    return {"ok": True, "success_count": ok}
