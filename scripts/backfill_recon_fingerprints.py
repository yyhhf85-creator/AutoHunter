"""离线回填已有测绘资产的指纹库命中（不重新发包）。

用库中已保存的 title/url/text_sample/api_paths/server/powered_by 跑
app.recon.fingerprints.detect；只处理 signals.round1 中还没有 fingerprints 字段的旧资产。
命中后写入 fingerprints/frameworks，并把指纹加分（封顶 +6）补到 score 与 reason。

用法：python scripts/backfill_recon_fingerprints.py [--dry]
"""
from __future__ import annotations

import asyncio
import re
import sys

from sqlalchemy import select

from app.db.session import SessionLocal
from app.recon import fingerprints
from app.recon.models import ReconAsset
from app.timeutil import utcnow_naive


async def main() -> None:
    dry = "--dry" in sys.argv
    scanned = 0
    marked_only = 0
    scored = 0
    async with SessionLocal() as session:
        rows = (await session.execute(select(ReconAsset))).scalars().all()
        for a in rows:
            sig = dict(a.signals or {})
            r1 = dict(sig.get("round1") or {})
            if "fingerprints" in r1:
                continue
            scanned += 1
            title = str(r1.get("title") or a.title or "")
            headers: dict[str, str] = {}
            if r1.get("server"):
                headers["server"] = str(r1.get("server"))
            if r1.get("powered_by"):
                headers["x-powered-by"] = str(r1.get("powered_by"))
            res = fingerprints.detect(
                title=title,
                url=str(a.url or ""),
                body=str(r1.get("text_sample") or ""),
                headers=headers,
                cookies="",
                js_texts=[],
                api_paths=list(r1.get("api_paths") or []),
            )
            hits = res.get("hits") or []
            r1["fingerprints"] = hits
            if hits:
                fw = list(r1.get("frameworks") or [])
                for name in res.get("names") or []:
                    if name not in fw:
                        fw.append(name)
                r1["frameworks"] = fw
                bonus = min(6.0, sum(float(h.get("score") or 0) for h in hits))
                if bonus > 0 and "指纹:" not in (a.reason or ""):
                    old_score = float(a.score or 0.0)
                    new_score = round(old_score + bonus, 2)
                    names = ",".join(str(h.get("name")) for h in hits[:3])
                    a.score = new_score
                    a.reason = f"{a.reason or ''} · +{bonus:g} 指纹:{names}"[:900]
                    if a.pool_reason:
                        a.pool_reason = re.sub(
                            r"^评分\s*[-+0-9.]+", f"评分 {new_score:g}", a.pool_reason, count=1
                        )[:600]
                    sig["fingerprint_backfill"] = {
                        "bonus": bonus,
                        "names": res.get("names") or [],
                        "at": utcnow_naive().isoformat(),
                    }
                    scored += 1
                else:
                    marked_only += 1
            else:
                marked_only += 1
            sig["round1"] = r1
            a.signals = sig
        if not dry:
            await session.commit()
    print(
        f"backfill scanned={scanned} scored={scored} marked_only={marked_only} dry={dry}"
    )


if __name__ == "__main__":
    asyncio.run(main())
