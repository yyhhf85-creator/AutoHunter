"""资产测绘 Agent 数据模型。

与 Hunter 的 Task/Target 完全解耦：
- ReconTask   一次测绘任务（引擎/语法或意图/翻页状态）
- ReconAsset  盘点出来的资产（跨测绘任务共享的资产库，按 host 全局唯一）
- ReconConfig 测绘侧配置（各引擎 Key/base_url、默认页数等；与 Hunter 设置分离）

资产池（pool）：
- standard      待挖资产池（原 hot/standard 合并）：按评分降序排队，高分优先挖
- pending_audit 疑似静态、画像无法确定的资产，纯人工审计（不自动复测）
- unreachable   网站不可达（连接失败/超时/DNS 失败），单独归档
- rejected      两轮静态快测确认「一定纯静态且无任何攻击面」，直接淘汰
                （若页面含跳转到其他网站的线索，会自动把跳转目标作为一跳候选继续评估）
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models import Base, JSON, _now, _uuid

POOL_STANDARD = "standard"      # 待挖资产池（按 score 降序，高分优先）
POOL_AUDIT = "pending_audit"
POOL_UNREACHABLE = "unreachable"
POOL_REJECTED = "rejected"
POOLS = (POOL_STANDARD, POOL_AUDIT, POOL_UNREACHABLE, POOL_REJECTED)


class ReconTask(Base):
    __tablename__ = "recon_tasks"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), default="")
    src_type: Mapped[str] = mapped_column(String(20), default="edusrc")   # edusrc / enterprise
    engine: Mapped[str] = mapped_column(String(20), default="fofa")      # fofa/quake/hunter/zoomeye/shodan/censys
    query: Mapped[str] = mapped_column(Text, default="")                 # 用户给的语法或自然语言意图
    intent_mode: Mapped[str] = mapped_column(String(20), default="")     # syntax / intent / ""(自动判断)
    max_pages: Mapped[int] = mapped_column(Integer, default=20)
    page_size: Mapped[int] = mapped_column(Integer, default=100)
    # created / running / paused / done
    status: Mapped[str] = mapped_column(String(20), default="created", index=True)
    progress_text: Mapped[str] = mapped_column(String(500), default="")
    # 翻页/演化状态：current_query/history/cursor/empty_streak/empty_query_streak/exhausted/retry_after/last_error
    state: Mapped[dict] = mapped_column(JSON, default=dict)
    pages_fetched: Mapped[int] = mapped_column(Integer, default=0)
    total_candidates: Mapped[int] = mapped_column(Integer, default=0)
    total_new: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class ReconAsset(Base):
    __tablename__ = "recon_assets"
    __table_args__ = (
        Index("ux_recon_assets_host", "host", unique=True),
        Index("ix_recon_assets_pool_score", "pool", "score"),
        Index("ix_recon_assets_job_pool", "recon_task_id", "pool"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    recon_task_id: Mapped[str] = mapped_column(String(32), default="", index=True)  # 首个发现它的测绘任务
    host: Mapped[str] = mapped_column(String(255), default="")
    url: Mapped[str] = mapped_column(String(500), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    port: Mapped[str] = mapped_column(String(16), default="")
    title: Mapped[str] = mapped_column(String(500), default="")
    org: Mapped[str] = mapped_column(String(300), default="")
    domain: Mapped[str] = mapped_column(String(255), default="")
    engine: Mapped[str] = mapped_column(String(20), default="")

    is_edu: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    school: Mapped[str] = mapped_column(String(200), default="")

    score: Mapped[float] = mapped_column(Float, default=0.0)
    reason: Mapped[str] = mapped_column(Text, default="")
    site_type: Mapped[str] = mapped_column(String(40), default="")       # static_showcase/spa/dynamic_app/exposed/unknown
    confidence: Mapped[str] = mapped_column(String(20), default="")      # high/medium/low
    # hot / standard / pending_audit / rejected
    pool: Mapped[str] = mapped_column(String(20), default="standard", index=True)
    pool_reason: Mapped[str] = mapped_column(Text, default="")
    # surface / pure_static / uncertain
    static_verdict: Mapped[str] = mapped_column(String(20), default="")
    # 探测详情：fetch / round1 / round2 / confirmed_hits / surface_signals / uncertain_reason
    signals: Mapped[dict] = mapped_column(JSON, default=dict)

    # 待审计人工处置：pending / accepted / rejected
    audit_status: Mapped[str] = mapped_column(String(20), default="")
    audit_note: Mapped[str] = mapped_column(Text, default="")
    audited_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    # 已被 Hunter 某任务取走挖掘（资产库到 Hunter 的消费标记）
    taken_by: Mapped[str] = mapped_column(String(32), default="")
    taken_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now)


class ReconConfig(Base):
    """测绘侧独立配置（单行 id=global）：引擎 key/base_url/默认分页/LLM 判定。"""
    __tablename__ = "recon_config"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default="global")
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now)
