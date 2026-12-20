"""用修正后的静态快测重新评估某个池里的资产（脚本可重复运行，默认 pending_audit）。

背景：此前 WAF/挑战页判定把「React/Vue SPA 壳里的 noscript: enable JavaScript」
误判成挑战页，导致身份认证平台、管理系统等非静态资产落入待审计。
现在只重新测绘 pending_audit 池，按新结论迁移到 hot/standard/unreachable/rejected；
仍是 pending_audit 的保持人工待审计状态。
"""
from __future__ import annotations

import asyncio
import os
import sys
from collections import Counter

from sqlalchemy import select

from app.db.session import SessionLocal
from app.recon.models import POOL_AUDIT, POOL_UNREACHABLE, ReconAsset, ReconTask
from app.recon.service import analyze_candidate, finalize_asset_fields


async def main() -> None:
    from_pool = (sys.argv[1] if len(sys.argv) > 1 else os.environ.get("RECON_REEVAL_POOL") or POOL_AUDIT).strip()
    async with SessionLocal() as session:
        task_src = {t.id: (t.src_type or "edusrc") for t in (await session.execute(select(ReconTask))).scalars()}
        rows = (await session.execute(
            select(ReconAsset).where(ReconAsset.pool == from_pool)
        )).scalars().all()
        snapshots = [{
            "id": a.id, "task_id": a.recon_task_id, "host": a.host, "url": a.url,
            "ip": a.ip or "", "org": a.org or "", "title": a.title or "",
            "is_edu": a.is_edu, "school": a.school or "",
            "signals": dict(a.signals or {}),
        } for a in rows]
    print(f"{from_pool} to re-evaluate: {len(snapshots)}")

    sem = asyncio.Semaphore(6)
    loop = asyncio.get_running_loop()

    async def one(snap: dict):
        async with sem:
            src_type = task_src.get(snap["task_id"], "edusrc")
            try:
                item = await loop.run_in_executor(
                    None,
                    lambda: analyze_candidate(
                        snap["host"], snap["url"], ip=snap["ip"], org=snap["org"],
                        title=snap["title"], src_type=src_type,
                    ),
                )
            except Exception as exc:  # noqa: BLE001
                print(f"  re-eval failed {snap['host']}: {exc}")
                return None
            try:
                fields = finalize_asset_fields(item, verdict=None, llm_considered=False)
            except Exception as exc:  # noqa: BLE001
                print(f"  finalize failed {snap['host']}: {exc}")
                return None
            return snap, fields

    results = [r for r in await asyncio.gather(*[one(s) for s in snapshots]) if r]
    moves: Counter = Counter()
    async with SessionLocal() as session:
        for snap, fields in results:
            asset = await session.get(ReconAsset, snap["id"])
            if not asset or asset.pool != from_pool:
                continue  # 期间被人工处理过就不动
            old_pool = asset.pool
            new_pool = fields["pool"]
            signals = dict(fields.get("signals") or {})
            old_sig = snap.get("signals") or {}
            if old_sig.get("discovered_via"):
                signals["discovered_via"] = old_sig["discovered_via"]
            signals["reeval"] = {
                "from_pool": old_pool,
                "to_pool": new_pool,
                "fixed": "reevaluated" if new_pool != from_pool else "still_same",
            }
            asset.title = (fields.get("title") or snap["title"] or "")[:300]
            asset.score = float(fields.get("score") or 0.0)
            asset.reason = (fields.get("reason") or "")[:900]
            asset.site_type = fields.get("site_type") or ""
            asset.confidence = fields.get("confidence") or ""
            asset.pool = new_pool
            asset.pool_reason = (fields.get("pool_reason") or "")[:600]
            asset.static_verdict = fields.get("static_verdict") or ""
            asset.signals = signals
            if fields.get("is_edu") is not None:
                asset.is_edu = fields.get("is_edu")
            if fields.get("school"):
                asset.school = str(fields.get("school"))[:200]
            if new_pool != POOL_AUDIT:
                if from_pool == POOL_AUDIT:
                    asset.audit_status = ""
                    asset.audit_note = ""
                    asset.audited_at = None
            elif from_pool == POOL_AUDIT:
                asset.audit_status = asset.audit_status or "pending"
            moves[f"{old_pool} -> {new_pool}"] += 1
        await session.commit()

    print("moves:")
    for k, v in moves.most_common():
        print(f"  {k}: {v}")
    print("done")


if __name__ == "__main__":
    asyncio.run(main())
