"""资产测绘 Agent 运行时：测绘任务执行、分层评估、静态两轮快测、资产池分流。

流程（每个测绘任务独立异步 runner）：
  语法/意图生成(可演化) → 引擎翻页 → host 归一/去重/敏感与回环跳过
  → 单资产评估（探活 + 两轮静态快测 + 评分 + 归属规则）
  → 批量 LLM 归属判定（拿不准的 → 待审计）
  → 分流：hot / standard / pending_audit / rejected
所有结果写入 recon_assets（跨测绘任务共享的资产库），Hunter 从该库按 pool 取目标。
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents import collector_llm
from app.agents import prefilter, scorer
from app.agents.prompts import is_enterprise_src
from app.agents.scope_anchors import extract_enterprise_domains, extract_scope_anchors
from app.db.models import Target, to_cst_iso  # noqa: F401  (确保模型注册顺序一致)
from app.db.session import SessionLocal
from app.engines import get_engine, list_engines
from app.engines.translator import (
    looks_like_fofa_syntax,
    looks_like_native_syntax,
    looks_like_query_syntax,
)
from app.recon import config as recon_config
from app.recon.models import (
    POOL_AUDIT,
    POOL_REJECTED,
    POOL_STANDARD,
    POOL_UNREACHABLE,
    ReconAsset,
    ReconTask,
)
from app.recon.probe import probe_site
from app.settings_service import llm_client_for_task_optional, resolve_engine_name
from app.tools.netguard import is_loopback_ip, is_loopback_target
from app.urlnorm import ensure_scheme, is_unusable_host, normalize_host

logger = logging.getLogger("autohunter.recon")

RECON_EVAL_CONCURRENCY = max(1, int(os.environ.get("RECON_EVAL_CONCURRENCY", "6")))
RECON_EMPTY_STREAK_STOP = max(1, int(os.environ.get("RECON_EMPTY_STREAK_STOP", "3")))
RECON_EMPTY_QUERY_STOP = max(1, int(os.environ.get("RECON_EMPTY_QUERY_STOP", "2")))
RECON_MAX_QUERY_ROUNDS = max(1, int(os.environ.get("RECON_MAX_QUERY_ROUNDS", "5")))
RECON_ERROR_PAUSE_THRESHOLD = max(1, int(os.environ.get("RECON_ERROR_PAUSE_THRESHOLD", "5")))
# 已淘汰静态页的「跳转跟进」：每个测绘任务最多跟进多少个跳转目标（一跳，不递归）
RECON_MAX_JUMP_PER_TASK = max(0, int(os.environ.get("RECON_MAX_JUMP_PER_TASK", "60")))
_RECON_MAX_JUMP_BATCH = 20

_EDUSRC_ORG_FILTER = 'org="China Education and Research Network Center"'
_EDU_ORG_KEYWORDS = ("大学", "学院", "教育", "学校", "中学", "小学", "教育局", "教育厅",
                     "科学院", "研究所", "education", "university", "college", "school")
_NON_EDU_ORG_KEYWORDS = ("公司", "集团", "有限", "科技", "医院", "银行", "政府", "委员会",
                         "局", "厅", "委", "办公室", "co.,", "ltd", "inc.", "corp")

# 静态快测确认命中的加分（按 key）——确证暴露点优先级抬升
_HIT_BONUS = {
    "git_leak": 5, "env_leak": 5, "svn_leak": 5, "backup_leak": 5, "sql_leak": 5,
    "sourcemap_leak": 2, "config_leak": 4, "api_docs": 4, "actuator": 4,
    "actuator_env": 4, "druid": 4, "nacos": 4, "server_status": 3,
    "phpinfo": 3, "server_info": 3,
}

# 疑似动态业务站（管理系统等）特征：用于把「画像不确定但明显是后台/管理系统」的资产保留下来，
# 不再归入 pending_audit（待审计只留疑似静态的）。
_MANAGEMENT_TITLE_KEYWORDS = (
    "管理系统", "管理平台", "管理后台", "后台管理", "管理中心", "控制台", "登录", "登陆",
    "统一身份认证", "统一认证", "认证平台", "教务", "学工", "办事大厅", "信息门户", "办公",
    "平台", "系统", "admin", "login", "console", "portal", "dashboard", "manager", "sso", "cas",
)
_MANAGEMENT_TEXT_KEYWORDS = (
    "管理系统", "管理平台", "管理后台", "后台管理", "统一身份认证", "统一认证", "认证平台",
    "教务系统", "学工系统", "网上办事", "办事大厅", "智慧校园", "数字化校园", "信息门户",
    "办公自动化", "用户登录", "请登录", "账号登录", "密码登录", "身份认证", "身份认证平台",
    "认证中心", "单点登录", "caslogin", "authentication", "authserver",
)
# 认证类域名前缀：auth.xxx / sso.xxx / cas.xxx 等，通常是统一身份认证平台，值得挖
_AUTH_HOST_PREFIXES = ("auth", "sso", "cas", "passport", "iam", "uc", "login", "ids")


def _management_hint(title: str, text: str, host: str = "") -> str:
    t = (title or "").lower()
    for kw in _MANAGEMENT_TITLE_KEYWORDS:
        if kw.lower() in t:
            return kw
    body = text or ""
    for kw in _MANAGEMENT_TEXT_KEYWORDS:
        if kw in body:
            return kw
    hp = (host or "").split(":")[0].split(".")[0].lower()
    if hp in _AUTH_HOST_PREFIXES:
        return f"认证类域名 {hp}.*"
    return ""


# ── 查询范围约束（与 Hunter 原 collector 同思路，测绘侧自持） ──────────
def _apply_scope_filter(query: str, *, engine_name: str, src_type: str, raw: str,
                        is_intent: bool) -> str:
    q = (query or "").strip()
    if not q:
        return q
    if (engine_name or "fofa").strip().lower() not in ("", "fofa"):
        return q  # 非 FOFA 引擎原样使用，不套 FOFA 语法
    if looks_like_native_syntax(engine_name, q) and not looks_like_fofa_syntax(q):
        return q
    if is_enterprise_src(src_type):
        domains = extract_enterprise_domains(raw)
        if domains:
            scope = " || ".join(f'domain="{d}"' for d in domains)
            scope = f"({scope})"
            if scope.lower() not in q.lower():
                return f"{scope} && ({q})"
    if looks_like_query_syntax(engine_name, raw):
        anchors = extract_scope_anchors(raw)
        parts = [f'domain="{d}"' for d in (anchors.get("domains") or [])]
        parts += [f'cert.subject.org="{o}"' for o in (anchors.get("cert_orgs") or [])]
        if parts:
            scope = f"({' || '.join(parts)})"
            if scope.lower() not in q.lower():
                return f"{scope} && ({q})"
    if is_intent and "edusrc" in (src_type or "").lower():
        if "china education and research network center" not in q.lower():
            return f"({q}) && {_EDUSRC_ORG_FILTER}"
    return q


def _task_is_intent(task: ReconTask, engine_name: str) -> bool:
    raw = (task.query or "").strip()
    mode = (task.intent_mode or "").strip()
    if mode == "intent":
        return True
    if mode == "syntax":
        return False
    if not raw:
        return True
    return not looks_like_query_syntax(engine_name, raw)


# ── 归属规则 ───────────────────────────────────────────────────
def edu_rule(host: str, org: str) -> bool | None:
    """规则判定教育归属：True / False（明确非教育）/ None（拿不准，交 LLM/人工）。"""
    h = (host or "").lower()
    if ".edu.cn" in h or ".edu." in h or h.endswith(".edu"):
        return True
    o = (org or "").strip()
    if o:
        low = o.lower()
        if any(k.lower() in low for k in _EDU_ORG_KEYWORDS):
            return True
        if any(k.lower() in low for k in _NON_EDU_ORG_KEYWORDS):
            return False
    return None


# ── 单资产评估（同步，在线程池里跑：HTTP 探针 + 静态快测 + 评分） ──────
def analyze_candidate(host: str, url: str, *, ip: str = "", org: str = "", title: str = "",
                      src_type: str = "edusrc") -> dict[str, Any]:
    """对一个候选资产做完整探测+评分。返回中间结果，不含归属结论。"""
    probe = probe_site(host, url, title_hint=title)
    sig = probe.get("signals") or {}
    r1 = sig.get("round1") or {}
    fetch = sig.get("fetch") or {}
    final_title = (fetch.get("title") or title or r1.get("title") or "").strip()[:300]
    server = fetch.get("server", "") or r1.get("server", "")
    text_sample = r1.get("text_sample", "") or ""

    score, reason = scorer.score_target(
        url, final_title, server, text_sample, False, 3.0, src_type,
    )
    extra_bits: list[str] = []
    confirmed = sig.get("confirmed_hits") or []
    if confirmed:
        bonus = min(10.0, float(sum(_HIT_BONUS.get(c.get("type", ""), 3) for c in confirmed)))
        score += bonus
        labels = list(dict.fromkeys(c.get("label", c.get("type", "")) for c in confirmed))[:3]
        extra_bits.append(f"+{bonus:g} 静态快测命中:{','.join(labels)}")
    # 指纹库规则命中加分（按规则 score 累加，封顶 +6；CMS/框架/中间件/认证/OA/教务/ERP 等）
    fp_hits = r1.get("fingerprints") or []
    if fp_hits:
        fp_bonus = min(6.0, sum(float(h.get("score") or 0) for h in fp_hits))
        if fp_bonus > 0:
            score += fp_bonus
            fp_names = ",".join(str(h.get("name")) for h in fp_hits[:3])
            extra_bits.append(f"+{fp_bonus:g} 指纹:{fp_names}")
    surfaces = sig.get("surface_signals") or []
    if surfaces and not confirmed:
        if r1.get("api_paths_count", 0) >= 3:
            score += 2
            extra_bits.append("+2 多接口路径")
        elif r1.get("api_paths_count", 0) > 0:
            score += 1
            extra_bits.append("+1 接口路径")
        if r1.get("forms", 0) or r1.get("password_inputs", 0):
            score += 1
            extra_bits.append("+1 表单/登录入口")
    if extra_bits:
        reason = (reason + " · " + " · ".join(extra_bits))[:900]

    return {
        "host": host,
        "url": url,
        "ip": ip,
        "org": org,
        "title": final_title,
        "probe": probe,
        "score": round(float(score), 2),
        "reason": reason,
        "src_type": src_type,
        "edu_rule": edu_rule(host, org),
    }


def finalize_asset_fields(item: dict[str, Any], *, verdict: dict | None = None,
                          llm_considered: bool = False) -> dict[str, Any]:
    """结合探测结论 + AI 归属结论，决定资产落哪个池。

    verdict: {is_edu: bool|None, school: str} 或 None（LLM 未给出/未调用）。
    """
    probe = item["probe"]
    sig = probe.get("signals") or {}
    host = item["host"]
    org = item.get("org") or ""
    src_type = item.get("src_type") or "edusrc"
    enterprise = is_enterprise_src(src_type)

    # 归属
    attribution_uncertain = False
    if enterprise:
        is_edu = False
        school = (org or item.get("title") or "").strip()[:200]
    else:
        rule = item.get("edu_rule")
        if rule is True:
            is_edu, school = True, (org or "").strip()[:200]
        elif rule is False:
            is_edu, school = False, (org or "").strip()[:200]
        else:
            if verdict and isinstance(verdict, dict) and verdict.get("is_edu") is not None:
                is_edu = bool(verdict.get("is_edu"))
                school = str(verdict.get("school") or org or "").strip()[:200]
            else:
                is_edu = None
                school = (org or "").strip()[:200]
                attribution_uncertain = True

    verdict_name = probe.get("verdict", "uncertain")
    vreason = probe.get("verdict_reason", "")
    score = float(item.get("score", 0))
    sig = dict(sig)
    fetch = sig.get("fetch") or {}
    r1 = sig.get("round1") or {}
    fetch_err = str(fetch.get("error") or "")
    fetch_status = int(fetch.get("status") or 0)
    # 连接失败/超时/DNS/5xx/网关拒绝（400/404/405/408/410/429）都归「不可达」，不混进疑似静态待审计
    # 403 = WAF/鉴权直接拦截首页，无法探测；与 4xx/5xx/超时 一起归「不可达」
    _UNREACHABLE_STATUS = {400, 403, 404, 405, 406, 408, 410, 429}
    unreachable = (bool(fetch_err) or fetch_status == 0 or fetch_status >= 500
                   or fetch_status in _UNREACHABLE_STATUS)
    site_type = probe.get("site_type", "")
    confidence = probe.get("confidence", "")
    static_verdict = verdict_name
    pool = POOL_STANDARD
    pool_reason = ""
    audit_status = ""

    def _by_score(extra: str = "") -> tuple[str, str]:
        note = f"评分 {score:g} · {vreason}（待挖池按评分排序，高分优先）"
        return POOL_STANDARD, note + (f"；{extra}" if extra else "")

    if verdict_name == "pure_static":
        pool = POOL_REJECTED
        pool_reason = vreason
    elif unreachable:
        # 网站不可达（连接失败 / 超时 / DNS 失败 / 5xx 网关异常）单独放「不可达」池，不混进待审计
        pool = POOL_UNREACHABLE
        if fetch_err:
            pool_reason = f"站点不可达/探测失败：{fetch_err[:140]}"
        elif fetch_status == 403:
            pool_reason = "站点拒绝访问：HTTP 403（WAF/鉴权拦截，不可测）"
        elif fetch_status == 429:
            pool_reason = "站点限流拒绝：HTTP 429（请求过多，暂不可测）"
        elif fetch_status >= 500:
            pool_reason = f"站点暂时不可用：HTTP {fetch_status}（5xx 网关/服务异常）"
        else:
            pool_reason = f"站点不可访问：HTTP {fetch_status}（方法不允许/资源不存在，非可测页面）"
    elif verdict_name == "uncertain":
        mgmt_hit = _management_hint(
            " ".join([str(item.get("title") or ""), str(r1.get("title") or "")]),
            " ".join([str(r1.get("text_sample") or ""), " ".join(r1.get("api_paths") or [])]),
            str(item.get("host") or ""),
        )
        if not mgmt_hit:
            for fh in (r1.get("fingerprints") or []):
                if fh.get("management"):
                    mgmt_hit = f"指纹:{fh.get('name')}"
                    break
        is_spa = (probe.get("site_type") == "spa")
        probe_blocked = bool(sig.get("probe_blocked"))
        if mgmt_hit or is_spa or probe_blocked:
            # 管理系统 / SPA 前端 / 探测被 WAF 拦截或预算耗尽：都不能算「疑似静态」，
            # 保留在 standard/hot 按评分排序（低分只是排后面，不会被淘汰）。
            surfaces_list = list(sig.get("surface_signals") or [])
            if mgmt_hit:
                surfaces_list.append({
                    "type": "management_keyword",
                    "detail": f"命中动态业务特征「{mgmt_hit}」，判定为管理系统/动态站，不按疑似静态处理",
                })
                site_type = "dynamic_app"
                keep_note = f"命中动态业务特征「{mgmt_hit}」，按动态管理系统保留（非疑似静态）"
            elif is_spa:
                surfaces_list.append({
                    "type": "spa_frontend",
                    "detail": "检测到 SPA 前端应用壳，不是纯静态展示页，按分保留",
                })
                keep_note = "SPA 前端应用（非纯静态），按分保留"
            else:
                surfaces_list.append({
                    "type": "probe_blocked",
                    "detail": f"{sig.get('uncertain_reason') or '部分探测被站点拦截/未完成'}；不能确认纯静态，按非静态保留",
                })
                keep_note = "敏感路径探测被拦截/未完成，不能确认纯静态 → 按非静态保留"
            sig["surface_signals"] = surfaces_list
            confidence = "medium"
            static_verdict = "surface" if (mgmt_hit or is_spa) else "unconfirmed"
            pool = POOL_STANDARD
            pool_reason = f"评分 {score:g} · {keep_note}（待挖池按评分排序，高分优先）"
        else:
            pool = POOL_AUDIT
            audit_status = "pending"
            pool_reason = vreason or "画像无法确定（疑似静态，待人工确认）"
    else:
        pool, pool_reason = _by_score("")

    # 归属拿不准不再进待审计：保留在正常池（is_edu 留空），只做标注
    if attribution_uncertain and pool == POOL_STANDARD:
        pool_reason += "；归属待定（规则与 AI 均未确认，已保留）"

    signals = dict(sig)
    signals["pool_decision"] = {
        "pool": pool,
        "reason": pool_reason,
        "attribution_source": ("enterprise" if enterprise else
                               "rule" if item.get("edu_rule") is not None else
                               ("llm" if verdict else "none")),
        "llm_considered": bool(llm_considered),
    }
    return {
        "host": host,
        "url": item["url"],
        "ip": item.get("ip", ""),
        "title": item.get("title", ""),
        "org": org,
        "is_edu": is_edu,
        "school": school,
        "score": score,
        "reason": item.get("reason", ""),
        "site_type": site_type,
        "confidence": confidence,
        "pool": pool,
        "pool_reason": pool_reason,
        "static_verdict": static_verdict,
        "signals": signals,
        "audit_status": audit_status,
    }


# ── 任务序列化 ─────────────────────────────────────────────────
def task_to_dict(task: ReconTask) -> dict[str, Any]:
    state = task.state or {}
    return {
        "id": task.id,
        "name": task.name,
        "src_type": task.src_type,
        "engine": task.engine,
        "query": task.query,
        "intent_mode": task.intent_mode,
        "max_pages": task.max_pages,
        "page_size": task.page_size,
        "status": task.status,
        "progress_text": task.progress_text,
        "current_query": state.get("current_query", ""),
        "history": state.get("history") or [],
        "cursor": int(state.get("cursor", 0) or 0),
        "pages_fetched": task.pages_fetched or 0,
        "total_candidates": task.total_candidates or 0,
        "total_new": task.total_new or 0,
        "last_error": state.get("last_error", ""),
        "created_at": to_cst_iso(task.created_at),
        "updated_at": to_cst_iso(task.updated_at),
        "last_run_at": to_cst_iso(task.last_run_at),
    }


def asset_to_dict(a: ReconAsset, *, brief: bool = False) -> dict[str, Any]:
    out = {
        "id": a.id,
        "recon_task_id": a.recon_task_id,
        "host": a.host,
        "url": a.url,
        "ip": a.ip,
        "port": a.port,
        "title": a.title,
        "org": a.org,
        "domain": a.domain,
        "engine": a.engine,
        "is_edu": a.is_edu,
        "school": a.school,
        "score": a.score,
        "reason": a.reason,
        "site_type": a.site_type,
        "confidence": a.confidence,
        "pool": a.pool,
        "pool_reason": a.pool_reason,
        "static_verdict": a.static_verdict,
        "audit_status": a.audit_status,
        "audit_note": a.audit_note,
        "taken_by": a.taken_by,
        "created_at": to_cst_iso(a.created_at),
        "updated_at": to_cst_iso(a.updated_at),
    }
    if not brief:
        out["signals"] = a.signals or {}
        out["audited_at"] = to_cst_iso(a.audited_at)
    return out


# ── 运行时管理 ─────────────────────────────────────────────────
class ReconRunner:
    def __init__(self, task_id: str):
        self.task_id = task_id
        self._stop = asyncio.Event()
        self.task: asyncio.Task | None = None

    def stop(self) -> None:
        self._stop.set()
        if self.task and not self.task.done():
            self.task.cancel()

    async def run(self) -> None:
        try:
            await _run_task(self.task_id, self._stop)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.exception("ReconRunner[%s] crashed", self.task_id)
            try:
                async with SessionLocal() as session:
                    task = await session.get(ReconTask, self.task_id)
                    if task and task.status == "running":
                        task.status = "paused"
                        task.progress_text = "运行异常已暂停，可重新启动"
                        await session.commit()
            except Exception:  # noqa: BLE001
                pass


class ReconManager:
    def __init__(self) -> None:
        self._runners: dict[str, ReconRunner] = {}
        self._lock = asyncio.Lock()

    def is_running(self, task_id: str) -> bool:
        r = self._runners.get(task_id)
        return bool(r and r.task and not r.task.done())

    async def start(self, task_id: str) -> bool:
        async with self._lock:
            if self.is_running(task_id):
                return True
            self._runners[task_id] = ReconRunner(task_id)
            self._runners[task_id].task = asyncio.create_task(self._runners[task_id].run())
            return True

    async def stop(self, task_id: str) -> None:
        r = self._runners.pop(task_id, None)
        if r:
            r.stop()
            try:
                await r.task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass

    async def shutdown(self) -> None:
        for tid in list(self._runners.keys()):
            await self.stop(tid)

    async def restore_on_startup(self) -> None:
        async with SessionLocal() as session:
            rows = (await session.execute(
                select(ReconTask.id).where(ReconTask.status == "running")
            )).scalars().all()
        for tid in rows:
            await self.start(tid)

    def snapshot(self) -> dict[str, Any]:
        return {"active": [tid for tid in self._runners if self.is_running(tid)]}


manager = ReconManager()


async def _save_task(session: AsyncSession, task: ReconTask, **fields: Any) -> None:
    for k, v in fields.items():
        setattr(task, k, v)
    await session.commit()


async def _load_task(session: AsyncSession, task_id: str) -> ReconTask | None:
    return await session.get(ReconTask, task_id)


async def _resolve_query(task: ReconTask, conf: dict[str, Any], eng: dict[str, Any],
                         history: list[str], llm, *, is_intent: bool) -> tuple[str, str]:
    """确定本轮查询：语法直用，意图交 LLM 生成并逐轮演化；均套范围硬约束。"""
    raw = (task.query or "").strip()
    engine_name = eng["engine"]
    if not is_intent and raw:
        return _apply_scope_filter(raw, engine_name=engine_name, src_type=task.src_type,
                                   raw=raw, is_intent=False), "用户指定语法"
    if llm is None:
        return "", "未配置 LLM，无法把自然语言意图转成测绘语法（请在设置页配置模型，或改用语法模式）"
    intent_text = raw or "寻找有攻击面的教育/企业资产"
    loop = asyncio.get_running_loop()
    try:
        gen = await loop.run_in_executor(
            None,
            lambda: collector_llm.generate_query(llm, intent_text, [], history, task.src_type),
        )
    except Exception as exc:  # noqa: BLE001
        return "", f"LLM 生成查询语法失败：{type(exc).__name__}: {str(exc)[:160]}"
    if gen and gen.get("query") and gen["query"] not in history:
        q = _apply_scope_filter(gen["query"], engine_name=engine_name, src_type=task.src_type,
                                raw=gen["query"], is_intent=True)
        return q, str(gen.get("reason") or "LLM 生成")
    return "", "LLM 未能生成新的查询语法"


def _port_from_host(host: str) -> str:
    h = host or ""
    if h.count(":") == 1:
        _left, right = h.rsplit(":", 1)
        if right.isdigit():
            return right[:8]
    return ""


async def _evaluate_and_save(task_id: str, src_type: str, engine_name: str,
                             candidates: list[dict[str, Any]], llm, stop_event: asyncio.Event,
                             *, allow_expand: bool = True) -> tuple[int, list[dict[str, Any]]]:
    """并发评估一批候选（探针/快测/评分/归属）→ 写 recon_assets 并分流。

    返回 (新入库数量, 可跟进的跳转候选列表)。只有 allow_expand=True 且该资产是
    「纯静态淘汰」时，才把它页面里的跳转目标（一跳）吐出来继续跟进。
    """
    if not candidates:
        return 0, []
    sem = asyncio.Semaphore(RECON_EVAL_CONCURRENCY)
    loop = asyncio.get_running_loop()

    async def one(c: dict[str, Any]):
        async with sem:
            if stop_event.is_set():
                return None
            try:
                return await loop.run_in_executor(
                    None,
                    lambda: analyze_candidate(
                        c["host"], c["url"], ip=str(c.get("ip") or ""),
                        org=str(c.get("org") or ""), title=str(c.get("title") or ""),
                        src_type=src_type,
                    ),
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("analyze_candidate(%s) failed: %s", c.get("host"), exc)
                return {
                    "host": c["host"], "url": c["url"], "ip": c.get("ip", ""), "org": c.get("org", ""),
                    "title": c.get("title", ""), "score": 0.0,
                    "reason": f"评估异常: {type(exc).__name__}", "src_type": src_type, "edu_rule": None,
                    "probe": {"site_type": "unknown", "verdict": "uncertain", "confidence": "low",
                              "verdict_reason": "评估过程异常 → 待审计",
                              "signals": {"fetch": {"error": f"eval:{type(exc).__name__}", "status": 0},
                                          "round1": {}, "round2": {}, "confirmed_hits": [],
                                          "surface_signals": [], "uncertain_reason": "eval_error"}},
                }

    analyzed_raw = await asyncio.gather(*[one(c) for c in candidates])
    analyzed = [a for a in analyzed_raw if a]
    meta_by_host = {c["host"]: c for c in candidates}

    verdicts: dict[int, dict] = {}
    pending_idx = [
        i for i, a in enumerate(analyzed)
        if not is_enterprise_src(src_type) and a.get("edu_rule") is None and llm is not None
    ]
    if pending_idx:
        batch_in = [{"host": analyzed[i]["host"], "ip": analyzed[i].get("ip", ""),
                     "org": analyzed[i].get("org", ""), "title": analyzed[i].get("title", "")}
                    for i in pending_idx]
        try:
            res_v = await loop.run_in_executor(None, lambda: collector_llm.judge_edu_batch(llm, batch_in))
            for k, idx in enumerate(pending_idx):
                if isinstance(res_v, dict) and k in res_v:
                    verdicts[idx] = res_v[k]
        except Exception as exc:  # noqa: BLE001
            logger.warning("judge_edu_batch failed: %s", exc)

    saved = 0
    jumps_out: list[dict[str, Any]] = []
    async with SessionLocal() as session:
        for i, item in enumerate(analyzed):
            if stop_event.is_set():
                break
            fields_out = finalize_asset_fields(item, verdict=verdicts.get(i), llm_considered=(i in pending_idx))
            meta = meta_by_host.get(item["host"], {})
            signals = dict(fields_out["signals"] or {})
            if meta.get("jump_from"):
                signals["discovered_via"] = f"jump:{meta['jump_from']}"
            asset = ReconAsset(
                recon_task_id=task_id, host=fields_out["host"], url=fields_out["url"],
                ip=fields_out["ip"], port=str(meta.get("port") or _port_from_host(fields_out["host"])),
                title=fields_out["title"], org=fields_out["org"], domain=meta.get("domain", ""),
                engine=engine_name, is_edu=fields_out["is_edu"], school=fields_out["school"],
                score=fields_out["score"], reason=fields_out["reason"], site_type=fields_out["site_type"],
                confidence=fields_out["confidence"], pool=fields_out["pool"],
                pool_reason=fields_out["pool_reason"], static_verdict=fields_out["static_verdict"],
                signals=signals, audit_status=fields_out["audit_status"],
            )
            session.add(asset)
            try:
                await session.commit()
                saved += 1
            except IntegrityError:
                await session.rollback()
                continue
            except Exception as exc:  # noqa: BLE001
                await session.rollback()
                logger.warning("save recon asset %s failed: %s", fields_out["host"], exc)
                continue
            # 已淘汰的纯静态页：把页面里的跳转目标（外链/meta refresh/JS 跳转/302）作为一跳候选吐出
            if allow_expand and fields_out["pool"] == POOL_REJECTED and int(meta.get("jump_depth") or 0) == 0:
                r1 = signals.get("round1") or {}
                for jc in (r1.get("jump_candidates") or [])[:15]:
                    jhost = str(jc.get("host") or "").strip().lower()
                    jurl = str(jc.get("url") or "")
                    if not jhost or not jurl:
                        continue
                    jumps_out.append({
                        "host": jhost, "url": jurl, "ip": "", "org": str(meta.get("org") or ""),
                        "title": "", "domain": "", "port": _port_from_host(jhost),
                        "jump_depth": 1, "jump_from": item["host"],
                    })
    return saved, jumps_out


async def _run_task(task_id: str, stop_event: asyncio.Event) -> None:
    llm = None
    try:
        llm = llm_client_for_task_optional(None)
    except Exception:  # noqa: BLE001
        llm = None

    while not stop_event.is_set():
        async with SessionLocal() as session:
            task = await _load_task(session, task_id)
            if not task or task.status != "running":
                return
            conf = await recon_config.load_config(session)
            eng = recon_config.resolve_engine(conf, task)
            state = dict(task.state or {})
            now = time.time()
            retry_after = float(state.get("retry_after") or 0)
            if retry_after > now:
                wait = min(30.0, retry_after - now)
                task.progress_text = f"引擎限流/错误冷却中（{int(max(1, retry_after - now))} 秒后重试）"
                await session.commit()
                await asyncio.sleep(wait)
                continue
            history: list[str] = list(state.get("history") or [])
            cur_query = str(state.get("current_query") or "")
            cursor = int(state.get("cursor") or 0)
            empty_streak = int(state.get("empty_streak") or 0)
            empty_q_streak = int(state.get("empty_query_streak") or 0)
            max_pages = int(eng["max_pages"])
            page_size = int(eng["page_size"])
            engine_name = eng["engine"]
            is_intent = _task_is_intent(task, engine_name)

        # 是否需要换/生成新语法
        if not cur_query or cursor >= max_pages:
            # 结束旧语法时判断是否停止
            if cur_query and cursor >= max_pages:
                if not is_intent:
                    async with SessionLocal() as session:
                        task = await _load_task(session, task_id)
                        if not task:
                            return
                        state = dict(task.state or {})
                        state.update(current_query=cur_query, history=history, cursor=max_pages,
                                     empty_query_streak=empty_q_streak)
                        await _save_task(session, task, status="done", state=state,
                                         progress_text=f"语法翻页完成（{cursor} 页），测绘结束")
                    return
                if len(history) >= RECON_MAX_QUERY_ROUNDS or empty_q_streak >= RECON_EMPTY_QUERY_STOP:
                    async with SessionLocal() as session:
                        task = await _load_task(session, task_id)
                        if not task:
                            return
                        state = dict(task.state or {})
                        state.update(current_query=cur_query, history=history, cursor=max_pages,
                                     empty_query_streak=empty_q_streak, exhausted=True)
                        await _save_task(session, task, status="done", state=state,
                                         progress_text="意图演化收敛，测绘结束")
                    return
            async with SessionLocal() as session:
                task = await _load_task(session, task_id)
                if not task:
                    return
                new_q, reason = await _resolve_query(task, conf, eng, history, llm, is_intent=is_intent)
                if not new_q:
                    state = dict(task.state or {})
                    state.update(last_error=reason)
                    await _save_task(session, task, status="paused", state=state,
                                     progress_text=reason[:490])
                    return
                if new_q in history and cur_query:
                    state = dict(task.state or {})
                    state.update(exhausted=True, last_error="无法生成新的查询语法")
                    await _save_task(session, task, status="done", state=state,
                                     progress_text="无法换出新语法，测绘结束")
                    return
                cur_query = new_q
                if new_q not in history:
                    history.append(new_q)
                cursor = 0
                state = dict(task.state or {})
                state.update(current_query=cur_query, history=history, cursor=0, empty_streak=0)
                task.state = state
                task.progress_text = f"开始搜索：{cur_query[:160]}（{reason}）"
                await session.commit()

        # 翻页拉取
        next_page = cursor + 1
        engine_obj = eng["engine_obj"]
        try:
            res = await engine_obj.search(
                eng["key"], cur_query, page=next_page, page_size=page_size,
                base_url=eng["base_url"] or None,
            )
        except Exception as exc:  # noqa: BLE001
            err = f"{type(exc).__name__}: {str(exc)[:240]}"
            async with SessionLocal() as session:
                task = await _load_task(session, task_id)
                if not task:
                    return
                state = dict(task.state or {})
                cnt = int(state.get("error_count") or 0) + 1
                state["error_count"] = cnt
                state["last_error"] = err
                low = str(exc).lower()
                backoff = 60 if any(k in low for k in ("rate", "limit", "too many", "频繁", "速度过快", "45012", "429")) else 20
                state["retry_after"] = time.time() + backoff
                if cnt >= RECON_ERROR_PAUSE_THRESHOLD:
                    state["error_count"] = 0
                    await _save_task(session, task, status="paused", state=state,
                                     progress_text=f"引擎连续报错已暂停：{err[:300]}")
                else:
                    await _save_task(session, task, state=state,
                                     progress_text=f"第 {next_page} 页拉取失败（第 {cnt} 次）：{err[:240]}")
            await asyncio.sleep(1.0)
            continue

        # 重置错误计数
        rows = list(getattr(res, "results", None) or [])
        fields = list(getattr(res, "fields", None) or [])
        if not rows:
            # 空页 → 结束当前语法
            async with SessionLocal() as session:
                task = await _load_task(session, task_id)
                if not task:
                    return
                state = dict(task.state or {})
                state["empty_streak"] = RECON_EMPTY_STREAK_STOP
                state["empty_query_streak"] = int(state.get("empty_query_streak") or 0) + 1
                state.update(current_query=cur_query, history=history, cursor=max_pages, error_count=0,
                             last_error="")
                await _save_task(session, task, state=state, progress_text=(
                    f"第 {next_page} 页无结果，结束当前语法（连续空语法 {state['empty_query_streak']}/"
                    f"{RECON_EMPTY_QUERY_STOP}）"
                ))
            continue

        # 解析本页候选
        async with SessionLocal() as session:
            existing_rows = (await session.execute(select(ReconAsset.host))).scalars().all()
            seen_hosts: set[str] = set(existing_rows)
            task = await _load_task(session, task_id)
            if not task:
                return
            task_src_type = (task.src_type or "edusrc")
            new_candidates: list[dict[str, Any]] = []
            for row in rows:
                rec = dict(zip(fields, row)) if isinstance(row, (list, tuple)) else (row if isinstance(row, dict) else {})
                raw_host = rec.get("host") or rec.get("domain") or rec.get("ip") or ""
                if not raw_host:
                    continue
                try:
                    host = normalize_host(raw_host)
                except Exception:
                    continue
                if not host or host in seen_hosts:
                    continue
                if is_unusable_host(raw_host) or is_unusable_host(host):
                    seen_hosts.add(host)
                    continue
                if prefilter.is_sensitive_host(host):
                    seen_hosts.add(host)
                    continue
                ip = str(rec.get("ip") or "")
                if is_loopback_target(host) or is_loopback_ip(ip):
                    seen_hosts.add(host)
                    continue
                seen_hosts.add(host)
                try:
                    url = ensure_scheme(rec.get("host") or host)
                except Exception:
                    url = f"http://{host}"
                new_candidates.append({
                    "host": host, "url": url, "ip": ip,
                    "org": str(rec.get("org") or "")[:300],
                    "title": str(rec.get("title") or "")[:300],
                    "domain": str(rec.get("domain") or "")[:255],
                    "port": str(rec.get("port") or "")[:16],
                })
            total_rows = len(rows)
            # 游标只在整页评估（含跳转跟进）完成后推进：暂停/取消时本页会重新拉取，
            # 已入库 host 自动跳过，不会丢掉尚未评估的候选。
            state = dict(task.state or {})
            state.update(current_query=cur_query, history=history, cursor=cursor,
                         pending_page=next_page, error_count=0, last_error="", retry_after=0)
            task.state = state
            task.progress_text = (
                f"第 {next_page}/{max_pages} 页：返回 {total_rows} 条，新候选 {len(new_candidates)} 个，"
                f"评估中…"
            )
            await session.commit()

        # 并发评估新候选（探针/快测/评分在线程池里）→ 落库并分流
        saved, jump_out = await _evaluate_and_save(
            task_id, task_src_type, engine_name, new_candidates, llm, stop_event,
            allow_expand=True,
        )

        # 已淘汰的纯静态页可能「跳转到其他网站」：把跳转目标作为一跳新候选继续评估入池
        jump_saved = 0
        jump_done = 0
        jump_seen: set[str] = {c["host"] for c in new_candidates}
        jump_queue: list[dict[str, Any]] = list(jump_out)
        while jump_queue and jump_done < RECON_MAX_JUMP_PER_TASK and not stop_event.is_set():
            raw_batch = jump_queue[:_RECON_MAX_JUMP_BATCH]
            jump_queue = jump_queue[_RECON_MAX_JUMP_BATCH:]
            async with SessionLocal() as session:
                have = set((await session.execute(select(ReconAsset.host))).scalars().all())
            batch: list[dict[str, Any]] = []
            for c in raw_batch:
                if jump_done + len(batch) >= RECON_MAX_JUMP_PER_TASK:
                    break
                host = str(c.get("host") or "")
                if not host or host in have or host in jump_seen:
                    continue
                if is_unusable_host(host) or prefilter.is_sensitive_host(host):
                    continue
                if is_loopback_target(host):
                    continue
                jump_seen.add(host)
                batch.append(c)
            if not batch:
                continue
            jump_done += len(batch)
            js, _ = await _evaluate_and_save(
                task_id, task_src_type, engine_name, batch, llm, stop_event,
                allow_expand=False,
            )
            jump_saved += js
        saved_total = saved + jump_saved

        async with SessionLocal() as session:
            task = await _load_task(session, task_id)
            if task:
                task.pages_fetched = int(task.pages_fetched or 0) + 1
                task.total_candidates = int(task.total_candidates or 0) + total_rows
                task.total_new = int(task.total_new or 0) + saved_total
                state = dict(task.state or {})
                state["cursor"] = next_page
                state.pop("pending_page", None)
                # 注意：翻页结果全是已入库 host（例如改大 page_size 后重跑前面的页）时，
                # saved_total=0 但页内有数据且新候选可能已评估；不能当成空页结束当前语法。
                had_new = saved_total > 0 or bool(new_candidates)
                new_streak = 0 if had_new else int(state.get("empty_streak") or 0) + 1
                state["empty_streak"] = new_streak
                if had_new:
                    state["empty_query_streak"] = 0
                task.state = state
                if saved_total == 0 and not new_candidates and new_streak >= RECON_EMPTY_STREAK_STOP:
                    state["cursor"] = int(eng["max_pages"])
                    state["empty_query_streak"] = int(state.get("empty_query_streak") or 0) + 1
                    task.state = state
                extra_jump = f"（含跳转跟进 {jump_saved} 个）" if jump_saved else ""
                task.progress_text = (
                    f"第 {next_page}/{max_pages} 页完成：新入库 {saved_total} 个{extra_jump}"
                    f"（候选 {len(new_candidates)}，累计入库 {task.total_new}）"
                )
                await session.commit()

        # 让出事件循环，避免连续页占满
        await asyncio.sleep(0.2 if saved_total else 0.05)


async def reset_stuck_running() -> None:
    """服务启动时把上次进程残留的 running 状态统一交给 restore 重新拉起（无操作占位）。"""
    return None


__all__ = [
    "manager", "ReconTask", "ReconAsset", "task_to_dict", "asset_to_dict",
    "analyze_candidate", "finalize_asset_fields", "edu_rule", "probe_site",
]
