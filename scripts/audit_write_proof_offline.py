#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""写/删闸门改造的**离线回放**验收（零 LLM token、可反复跑）。

用途：改 `app/agents/write_proof.py` 的分类逻辑后，拿库里的存量 finding 跑一遍
「旧逻辑 vs 新逻辑」，确认只有该放开的读类洞被放开、写类半成品一条都没被放松。

用法（容器内）：  docker exec -w /app autohunter python /app/scripts/audit_write_proof_offline.py
不加 --diff 只打汇总；--diff 逐条打变化的洞。
"""
from __future__ import annotations

import json
import re
import sqlite3
import sys

sys.path.insert(0, "/app")

from app.agents import write_proof as wp  # noqa: E402

DB = "/app/data/autohunter.db"

# ---- 旧逻辑原样复制（2026-11-06 之前的实现），只用于对照 ----
_OLD_TYPE_MARKERS = ("unauthorized", "idor", "auth", "access", "越权", "未授权")
_OLD_TEXT_MARKERS = (
    "updatedel", "delete", "remove", "update", "modify", "edit", "save",
    "insert", "create", "删除", "修改", "更新", "写操作", "新增", "重置密码",
)


class Row:
    pass


def load_rows():
    c = sqlite3.connect(DB)
    sql = """
        select f.id, f.vuln_type, f.title, f.target_url, f.description, f.poc,
               f.raw_request, f.raw_response, f.evidence, f.severity_claimed,
               r.verdict, r.score, r.severity_final, r.user_status
          from findings f left join reviews r on r.finding_id = f.id
         order by f.created_at
    """
    for raw in c.execute(sql):
        f = Row()
        f.id, f.vuln_type, f.title, f.target_url = raw[0], raw[1], raw[2], raw[3]
        f.description, f.poc, f.raw_request, f.raw_response = raw[4], raw[5], raw[6], raw[7]
        try:
            f.evidence = json.loads(raw[8] or "{}")
        except Exception:
            f.evidence = {}
        f.severity_claimed = raw[9]
        yield f, {"verdict": raw[10], "score": raw[11],
                  "severity_final": raw[12], "user_status": raw[13]}


def old_is_write(f) -> bool:
    vt = str(getattr(f, "vuln_type", "")).lower()
    if not any(m in vt for m in _OLD_TYPE_MARKERS):
        return False
    low = wp.finding_blob(f).lower()
    return any(m in low for m in _OLD_TEXT_MARKERS)


def main() -> int:
    show_diff = "--diff" in sys.argv
    total = 0
    flipped_to_write = []
    flipped_to_read = []
    field_only = 0
    for f, rev in load_rows():
        total += 1
        blob = wp.finding_blob(f)
        o = old_is_write(f)
        n = wp.is_write_finding(f)
        if o and not n:
            flipped_to_read.append((f, rev, blob))
        elif n and not o:
            flipped_to_write.append((f, rev, blob))
        # 旧判定成立、但剥掉字段名后就不成立 → 纯靠 createTime/updateBy 撑起来的误判
        if o:
            stripped = wp._strip_field_names(blob).lower()
            if not any(m in stripped for m in _OLD_TEXT_MARKERS):
                field_only += 1

    print("=" * 78)
    print("存量 finding 总数：%d" % total)
    print("旧逻辑判为写类 → 新逻辑判为读类（应放开）：%d" % len(flipped_to_read))
    print("旧读 → 新写（新增误判风险，必须为 0 或有解释）：%d" % len(flipped_to_write))
    print("旧判定完全靠 JSON 字段名(createTime/updateBy…)撑起来的：%d" % field_only)
    print("=" * 78)

    if flipped_to_write:
        print("\n!!! 新增写类判定（需人工确认是否合理）:")
        for f, rev, _ in flipped_to_write:
            print("  - %s | %s | claimed=%s | verdict=%s score=%s"
                  % (f.id[:8], f.title[:44], f.severity_claimed, rev["verdict"], rev["score"]))

    if show_diff:
        print("\n---- 由写类放开为读类（逐条）----")
        for f, rev, blob in flipped_to_read:
            fields = sorted(set(m.group(0) for m in wp._FIELD_NAME_RE.finditer(blob)))
            print("-" * 78)
            print("id=%s  claimed=%s  review=%s/%s  user=%s"
                  % (f.id[:8], f.severity_claimed, rev["verdict"], rev["score"], rev["user_status"]))
            print("title=%s" % f.title[:70])
            print("url=%s" % (f.target_url or "")[:70])
            print("旧>字段名命中=%s" % (", ".join(fields[:6]) or "(无)"))
            print("新 classify=%s | should_skip_replay=%s"
                  % (wp.classify_write_proof(f), wp.should_skip_live_replay(f, f.poc)))
            print("新指令类别=%s" % ("读类·鉴权对照" if wp.is_read_harm(f) else "写类·哨兵"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
