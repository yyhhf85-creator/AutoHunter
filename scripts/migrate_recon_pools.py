"""一次性迁移：把历史 pending_audit 资产按新规则重分流（可重复执行，幂等）。

规则：
- 探测阶段网络失败/无响应（signals.fetch.error 非空 或 status=0）→ 单独进 unreachable（不可达）池
- 命中「管理系统 / 登录 / 认证 / 教务 / 学工 ...」等动态业务特征 → 不算疑似静态，
  按评分保留进待挖池（standard，按评分排序）
- 其余仍留在 pending_audit（疑似静态，等人工确认）
"""
from __future__ import annotations

import asyncio

from sqlalchemy import select

from app.db.session import SessionLocal
from app.recon.models import (
    POOL_AUDIT,
    POOL_STANDARD,
    POOL_UNREACHABLE,
    ReconAsset,
)
from app.recon.service import _management_hint


async def main() -> None:
    async with SessionLocal() as session:
        rows = (await session.execute(
            select(ReconAsset).where(ReconAsset.pool == POOL_AUDIT)
        )).scalars().all()
        moved_unreach = moved_std = 0
        for a in rows:
            sig = dict(a.signals or {})
            fetch = sig.get("fetch") or {}
            err = str(fetch.get("error") or "")
            status = int(fetch.get("status") or 0)
            if err or status == 0:
                a.pool = POOL_UNREACHABLE
                a.pool_reason = f"站点不可达/探测失败：{(err or '无响应')[:140]}"
                a.audit_status = ""
                moved_unreach += 1
                continue
            r1 = sig.get("round1") or {}
            hint = _management_hint(
                " ".join([str(a.title or ""), str(r1.get("title") or "")]),
                " ".join([str(r1.get("text_sample") or ""), " ".join(r1.get("api_paths") or [])]),
            )
            is_spa = (a.site_type == "spa")
            if not hint and not is_spa:
                continue
            surfaces = list(sig.get("surface_signals") or [])
            if hint:
                if not any(isinstance(s, dict) and s.get("type") == "management_keyword" for s in surfaces):
                    surfaces.append({
                        "type": "management_keyword",
                        "detail": f"命中动态业务特征「{hint}」，判定为管理系统/动态站，不按疑似静态处理",
                    })
                a.site_type = "dynamic_app"
                keep_note = f"命中动态业务特征「{hint}」，按动态管理系统保留（非疑似静态）"
            else:
                if not any(isinstance(s, dict) and s.get("type") == "spa_frontend" for s in surfaces):
                    surfaces.append({
                        "type": "spa_frontend",
                        "detail": "检测到 SPA 前端应用壳，不是纯静态展示页，按分保留",
                    })
                keep_note = "SPA 前端应用（非纯静态），按分保留"
            sig["surface_signals"] = surfaces
            a.signals = sig
            pool = POOL_STANDARD
            a.pool = pool
            a.audit_status = ""
            a.confidence = "medium"
            a.static_verdict = "surface"
            a.pool_reason = f"评分 {float(a.score or 0):g} · {keep_note}（待挖池按评分排序，高分优先）"
            moved_std += 1
        await session.commit()
        print(
            f"pending_audit total={len(rows)} -> unreachable={moved_unreach}, "
            f"standard={moved_std}, "
            f"remain={len(rows) - moved_unreach - moved_std}"
        )


if __name__ == "__main__":
    asyncio.run(main())
