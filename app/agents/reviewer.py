"""Reviewer Agent：极理性审核 + EduSRC 评级 + 垃圾洞过滤。

输入：worker 提交的 Finding（独立审核，不看 worker 挖掘过程）。
流程（对应设计文档 §7）：
  阶段① 规则匹配（快速过滤明显忽略项）— 由 LLM 在提示词内完成
  阶段② 证据链审查（LLM 核心）
  阶段③ 复现验证（仅当评定为 严重/高危 时触发，重新发包）
输出：Review 结论。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from typing import Any, Callable, Optional

from pydantic import ValidationError

from app.agents.backdoor_proof import WEAK_BACKDOOR_REASON, looks_like_weak_backdoor
from app.agents.edu_scope import BOMBING_BLOCK_REASON, looks_like_edu_bombing
from app.agents.prompts import normalize_src_type, reviewer_system_prompt
from app.agents.write_proof import (
    AUTHZ_READ_PROTOCOL,
    HARMLESS_PROTOCOL,
    STRONG_KINDS,
    classify_write_proof,
    has_strong_write_proof,
    is_read_harm,
    is_write_finding,
    should_skip_live_replay,
)
from app.agents.write_proof import _UNSAFE_REPLAY_RE
from app.llm.client import LLMClient, LLMError, _is_forced_tool_choice_unsupported
from app.schemas import Confidence, Finding, Review, ReviewVerdict, Severity
from app.tools.executor import ToolExecutor, evidence_cache_dir
from app.tools.schemas import REVIEWER_TOOL_SCHEMAS

# 触发复现验证的等级
_HIGH_VALUE = {Severity.critical, Severity.high}
_REVIEW_TEXT_LIMITS = {
    "description": 1800,
    "poc": 1800,
    "raw_request": 1800,
    "raw_response": 3200,
    "affected_scope": 1000,
    "owner": 500,
}

_REVIEW_STATIC_PREFIX = (
    "下一条是 Finding JSON。只按真实请求/响应/PoC/证据/自检审核；证据不足但可打穿则 deepen，垃圾 ignored。"
)

_REVIEW_NEVER_DEEPEN_MARKERS = (
    "反射型xss", "反射 xss", "self-xss", "self xss", "用户名枚举",
    "phpinfo", "拒绝服务", "dos",
    "短信轰炸", "邮箱轰炸", "邮件轰炸", "验证码轰炸", "sms bomb", "email bomb",
    "非教育", "不在范围", "钓鱼", "中间人", "mitm", "本就公开", "公开展示", "公开接口",
)
_REVIEW_CAPTCHA_ONLY_IGNORE_MARKERS = ("图形验证码", "算术验证码")


def _review_text(finding: Finding, review: Review) -> str:
    parts: list[str] = [
        finding.vuln_type,
        finding.title,
        finding.target_url,
        finding.description,
        finding.poc,
        finding.raw_request,
        finding.raw_response,
        finding.affected_scope,
        json.dumps(finding.evidence.model_dump(mode="json"), ensure_ascii=False),
        json.dumps([s.model_dump(mode="json") for s in finding.kill_chain], ensure_ascii=False),
        " ".join(review.ignore_reasons or []),
        " ".join(review.downgrade_reasons or []),
        review.reviewer_notes,
    ]
    return "\n".join(str(p or "") for p in parts).lower()


def _has_any(text: str, markers: tuple[str, ...]) -> bool:
    return any(m.lower() in text for m in markers)


def _ignored_deepen_directive(finding: Finding, review: Review, src_type: str) -> str:
    """把少数“真实入口但未打穿”的 ignored 兜底转成 deepen。

    这不是放宽 accepted 口径，只是避免 reviewer 把已有价值线索直接归档；
    真正垃圾/公开展示/图形验证码/反射 XSS 仍保持 ignored。
    """
    if review.verdict != ReviewVerdict.ignored or review.is_duplicate or not review.in_scope:
        return ""

    sc = finding.self_check
    rce_type = (finding.vuln_type or "").strip().lower() in {
        "rce", "command_injection", "command_exec", "code_injection", "ssti", "deserialization",
    }
    if sc.is_reflected_xss or sc.needs_admin_login or sc.needs_mitm:
        return ""
    # 盲打/无回显 RCE 常由扫描器时间盲模板发现、worker 给不出回显 PoC 时会置 scanner_only_no_poc，
    # 正是值得定向深挖坐实的线索，不因这个标记就完全不救（对应问题：无回显 RCE 被丢）。
    if sc.scanner_only_no_poc and not rce_type:
        return ""

    text = _review_text(finding, review)
    register_like = _has_any(text, ("注册", "register", "signup"))
    never_markers = _REVIEW_NEVER_DEEPEN_MARKERS
    if register_like:
        never_markers = tuple(m for m in never_markers if m not in {"本就公开", "公开接口"})
    if (
        _has_any(text, never_markers)
        or (_has_any(text, _REVIEW_CAPTCHA_ONLY_IGNORE_MARKERS) and not register_like)
    ):
        return ""

    auth_signal = _has_any(text, (
        "未授权", "无需登录", "无鉴权", "未鉴权", "unauthorized", "without auth", "no auth",
    ))
    config_signal = _has_any(text, (
        "系统配置", "配置项", "系统参数", "configkey", "initpassword", "init password",
        "sys.user.initpassword", "/config", "appconfig", "setting",
    ))
    register_signal = register_like and _has_any(text, (
        "注册", "批量注册", "无验证码", "免验证码", "register", "signup", "captcha",
    ))
    secret_context = _has_any(text, ("泄露", "硬编码", "暴露", "明文", "返回", "前端", "js", "配置", "config"))
    strong_secret_signal = _has_any(text, (
        "secret", "appsecret", "clientsecret", "api key", "apikey", "accesskey",
        "私钥", "密钥", "签名密钥",
    ))
    bearer_secret_signal = _has_any(text, ("token", "jwt", "session")) and secret_context
    secret_signal = strong_secret_signal or bearer_secret_signal
    upload_signal = _has_any(text, (
        "上传", "upload", "savefile", "fileupload", "multipart/form-data",
    ))
    write_signal = _has_any(text, (
        "修改", "删除", "新增", "保存", "重置", "update", "delete", "remove", "save", "reset",
    ))
    rce_signal = rce_type or _has_any(text, (
        "rce", "命令执行", "命令注入", "command inject", "远程代码", "代码执行", "code execution",
        "ssti", "模板注入", "反序列化", "deserial",
    ))
    side_channel = _has_any(text, (
        "时间盲", "time-based", "time based", "sleep(", "延时", "响应时间", "响应延迟", "延迟",
        "dnslog", "oast", "带外", "ceye", "interactsh", "burpcollaborator", "回连", "外连",
        "落地文件", "写入文件", "结果写入", "outfile", "tee ", "touch ",
    ))

    # 无回显/盲打 RCE：有稳定侧信道证据(时间盲/带外/落地回读)但缺直接回显，不当垃圾丢，回炉坐实。
    if rce_signal and side_channel:
        return (
            "这是疑似盲打/无回显 RCE/命令执行/SSTI/反序列化：已有侧信道线索但缺直接回显。"
            "沿同一注入点把命令结果坐实——用稳定 time-based(sleep 递增验证时间差线性)、"
            "DNS/HTTP 带外回连(dnslog/interactsh/ceye)、或把命令输出写入可回读的业务字段/落地文件后访问，"
            "拿到明确执行结果证据。确认时间差不稳定或无任何侧信道差异才 finish no_vuln。"
        )

    if config_signal and (auth_signal or secret_signal):
        return (
            "不要再把“配置项泄露”当最终成果提交；沿已证实的配置接口继续深挖："
            "枚举更多配置 key/接口地址，提取 token、secret、默认口令或后台路径，并实证能否登录后台、"
            "调用受限 API、读取死规矩敏感数据或执行敏感写操作。只拿到默认值/普通配置则 finish no_vuln。"
        )

    if register_signal:
        return (
            "基于已证实的注册入口继续深挖，不要把“可批量注册”单独当洞："
            "注册低影响测试账号后登录拿 token/session，枚举表单/用户/导出/后台 API，"
            "验证是否能读取或修改他人数据、批量导出、越权访问管理接口，或链到短信/改密/账号接管。"
            "若只能注册空账号且无下游危害，finish no_vuln。"
        )

    if secret_signal:
        return (
            "沿已发现的 key/secret/token 继续深挖：确认它是否可用，尝试伪造签名或携带凭证调用受限 API，"
            "必须打出读取敏感数据、后台权限、配额盗刷或敏感写操作的实证；仅证明字符串存在不要再提交。"
        )

    if upload_signal and auth_signal:
        return (
            "沿未授权上传入口继续深挖：验证可上传的扩展名、落点路径和访问方式，"
            "优先证明脚本可解析执行/可覆盖敏感文件/可读取敏感数据；只能上传并访问 txt 则 finish no_vuln。"
        )

    if write_signal and auth_signal:
        return (
            "沿未授权写接口继续深挖，但禁止删改真实/他人数据。"
            + HARMLESS_PROTOCOL
        )

    if src_type == "enterprise" and auth_signal:
        return (
            "该未授权线索尚未打出企业可收影响；继续验证是否能读取客户/员工/订单/审批/财务等受限数据，"
            "或执行权限、配置、业务状态类敏感写操作。无实际影响则 finish no_vuln。"
        )

    return ""


def _maybe_reject_edu_bombing(finding: Finding, review: Review, src_type: str) -> bool:
    """EduSRC 不收短信/邮箱轰炸；LLM 误收或误打回深挖时改判 ignored。"""
    if normalize_src_type(src_type) != "edusrc":
        return False
    if not looks_like_edu_bombing(finding):
        return False
    review.verdict = ReviewVerdict.ignored
    review.confidence = Confidence.likely
    review.severity_final = None
    review.score = min(float(review.score or 0), 1.5)
    reasons = list(review.ignore_reasons or [])
    if "EduSRC不收短信/邮箱轰炸" not in reasons:
        reasons.append("EduSRC不收短信/邮箱轰炸")
    review.ignore_reasons = reasons
    review.reviewer_notes = (
        (review.reviewer_notes or "").strip()
        + "\n[系统改判] "
        + BOMBING_BLOCK_REASON
    ).strip()
    return True


def _maybe_reject_weak_backdoor(finding: Finding, review: Review) -> bool:
    """图床/CDN/无页面替换实锤的「疑似被黑」改判 ignored。"""
    if not looks_like_weak_backdoor(finding):
        return False
    review.verdict = ReviewVerdict.ignored
    review.confidence = Confidence.likely
    review.severity_final = None
    review.score = min(float(review.score or 0), 1.5)
    reasons = list(review.ignore_reasons or [])
    if "图床/CDN不是被黑" not in reasons:
        reasons.append("图床/CDN不是被黑")
    review.ignore_reasons = reasons
    review.reviewer_notes = (
        (review.reviewer_notes or "").strip()
        + "\n[系统改判] "
        + WEAK_BACKDOOR_REASON
    ).strip()
    return True


def _maybe_accept_write_proof(finding: Finding, review: Review) -> bool:
    """无害写/删证据已经齐时，不允许因「没破坏真实数据」被 ignored/deepen。"""
    if review.verdict not in {ReviewVerdict.ignored, ReviewVerdict.deepen}:
        return False
    if review.is_duplicate or not review.in_scope:
        return False
    kind = classify_write_proof(finding)
    if kind not in STRONG_KINDS:
        return False
    review.verdict = ReviewVerdict.accepted
    review.confidence = Confidence.likely
    if review.severity_final is None:
        review.severity_final = finding.severity_claimed or Severity.medium
    # 原实现 min(max(score, 5.0), 7.4) 把改判洞一刀封顶 7.4：3 万条身份证也进不了严重档。
    # 改判只该「托底」，不该「封顶」——上限交回 LLM 给的 score 与定级。
    _sev = str(getattr(review.severity_final, "value", review.severity_final) or "")
    _floor = 8.5 if "严重" in _sev else (7.0 if "高危" in _sev else 5.0)
    review.score = max(review.score, _floor)
    review.ignore_reasons = []
    review.reviewer_notes = (
        (review.reviewer_notes or "").strip()
        + f"\n[系统改判] 写/删证据属于无害证法（{kind}），不得因未破坏真实数据驳回或打回深挖。"
    ).strip()
    return True


def _maybe_deepen_ignored(finding: Finding, review: Review, src_type: str) -> bool:
    directive = _ignored_deepen_directive(finding, review, normalize_src_type(src_type))
    if not directive:
        return False
    review.verdict = ReviewVerdict.deepen
    review.confidence = Confidence.uncertain
    review.severity_final = None
    review.score = min(max(review.score, 2.5), 3.9)
    review.deepen_directive = review.deepen_directive or directive
    review.reviewer_notes = (
        (review.reviewer_notes or "").strip()
        + "\n[系统改判] 该 Finding 不够 accepted，但属于“入口真实、下一步明确”的半成品；已从 ignored 改为 deepen，要求 worker 定向补链。"
    ).strip()
    return True


def _is_thinking_tool_choice_error(err: LLMError) -> bool:
    """强制指定 submit_review 的 tool_choice 不被模型/网关接受时的兜底判定。

    复用 client 层的宽判定：既覆盖 DeepSeek thinking 的明确报错，也覆盖部分代理网关
    (GLM/Qwen/Gemini)对 forced tool_choice 直接返回 400(如 code=1210 "API 调用参数有误")
    的情况——这些模型仍支持 tools+auto，故降级为 auto 重试，仍强制模型必须调用 submit_review。
    """
    return _is_forced_tool_choice_unsupported(err)


def _clip_text(text: str, limit: int) -> str:
    text = str(text or "")
    if len(text) <= limit:
        return text
    head = max(1, int(limit * 0.65))
    tail = max(1, limit - head - 60)
    return f"{text[:head]}\n...[已截断 {len(text) - limit} 字]...\n{text[-tail:]}"


def _clip_jsonish(value: Any, text_limit: int = 900, depth: int = 0) -> Any:
    if depth >= 3:
        return _clip_text(json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value), text_limit)
    if isinstance(value, str):
        return _clip_text(value, text_limit)
    if isinstance(value, list):
        if len(value) <= 12:
            items = value
        else:
            items = value[:8] + [f"...[已省略 {len(value) - 12} 项]..."] + value[-4:]
        return [_clip_jsonish(v, text_limit, depth + 1) for v in items]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k in sorted(value.keys(), key=str):
            out[str(k)] = _clip_jsonish(value[k], text_limit, depth + 1)
        return out
    return value


def _review_finding_payload(finding: Finding) -> dict[str, Any]:
    """压缩审核输入里的大字段；保留证据头尾和结构，减少 reviewer 输入 token。"""
    data = finding.model_dump(mode="json")
    for key, limit in _REVIEW_TEXT_LIMITS.items():
        if key in data:
            data[key] = _clip_text(data.get(key) or "", limit)
    data["steps"] = [_clip_text(str(s), 500) for s in (data.get("steps") or [])[:10]]
    data["kill_chain"] = _clip_jsonish(data.get("kill_chain") or [], 700)
    data["evidence"] = _clip_jsonish(data.get("evidence") or {}, 900)
    data["self_check"] = data.get("self_check") or {}
    return data


class Reviewer:
    def __init__(
        self,
        llm: Optional[LLMClient] = None,
        on_event: Optional[Callable[[str, dict], None]] = None,
        enable_reproduce: bool = True,
        src_type: str = "edusrc",
        src_rules: str = "",
        cancel_event: Optional["threading.Event"] = None,
    ):
        self.llm = llm or LLMClient()
        self.on_event = on_event or (lambda kind, data: None)
        self.enable_reproduce = enable_reproduce
        self.src_type = normalize_src_type(src_type)
        self.src_rules = src_rules or ""
        self._last_llm_error = ""
        # 复现验证子进程的协作取消（超时/停止时传导杀进程组）
        self.cancel_event = cancel_event or threading.Event()

    def _emit(self, kind: str, **data: Any) -> None:
        self.on_event(kind, data)

    def review(self, finding: Finding) -> Review:
        self._emit("review_start", title=finding.title)

        # 阶段①②：把 Finding 全文喂给 LLM 审核
        review = self._llm_review(finding)
        if review is None:
            detail = f"：{self._last_llm_error}" if self._last_llm_error else ""
            raise RuntimeError(f"审核 LLM 调用异常或结构化输出无效{detail}，保留 pending_review 稍后重试。")

        if _maybe_reject_edu_bombing(finding, review, self.src_type):
            self._emit("review_auto_ignore_bombing", title=finding.title)
        elif _maybe_reject_weak_backdoor(finding, review):
            self._emit("review_auto_ignore_weak_backdoor", title=finding.title)
        elif _maybe_accept_write_proof(finding, review):
            self._emit("review_auto_accept_write", title=finding.title, write_kind=classify_write_proof(finding))
        elif _maybe_deepen_ignored(finding, review, self.src_type):
            self._emit("review_auto_deepen", title=finding.title, directive=review.deepen_directive)

        # 阶段③：仅 accepted 且 严重/高危 才触发复现验证。
        # 写/删 PoC 禁止现场复放：URL 含 delete 不是破坏性 SQL，复放既不安全
        # 也会把已取证的高危洞误降成 deepen，最后埋进「AI 未采纳」。
        if (
            self.enable_reproduce
            and review.verdict == ReviewVerdict.accepted
            and review.severity_final in _HIGH_VALUE
        ):
            skip_replay, skip_why = should_skip_live_replay(finding, finding.poc)
            if skip_replay:
                if has_strong_write_proof(finding):
                    review.reproduced = True
                    review.reviewer_notes += (
                        f"\n[复现验证] SKIPPED({skip_why})：无害写/删证据链已齐，"
                        "不现场复放写接口；视同已复现。"
                    )
                    self._emit("reproduce_done", title=finding.title, reproduced=True, skipped=skip_why)
                else:
                    review.reproduced = False
                    review.verdict = ReviewVerdict.deepen
                    review.confidence = Confidence.uncertain
                    review.severity_final = None
                    review.score = min(review.score, 3.9)
                    # 读类洞缺的从来不是写证据：读类下发鉴权对照协议，
                    # 只有真写/删洞才下发哨兵增删改协议。
                    _proto = AUTHZ_READ_PROTOCOL if is_read_harm(finding) else HARMLESS_PROTOCOL
                    review.deepen_directive = review.deepen_directive or _proto
                    review.reviewer_notes += (
                        f"\n[自动降级] 高危/严重写删结论不能现场复放（{skip_why}），"
                        "且无害证据不足，改为 deepen，禁止未证实结论进入人工复审。"
                    )
                    self._emit("reproduce_done", title=finding.title, reproduced=False, skipped=skip_why)
            else:
                self._reproduce(finding, review)
                if not review.reproduced:
                    _kind, _env = self._repro_env_failure()
                    if _env:
                        # 环境原因（不可达/超时/被拦/轮次不够）：不动定级、不降分，
                        # 只把"复现未完成"记进备注，交人工复核判断。
                        review.confidence = Confidence.likely
                        review.reviewer_notes += (
                            "\n[复现验证] 未完成（%s）：属环境/资源原因，不是证据矛盾 → "
                            "保留 accepted，由人工复核判断（不自动降级）。" % _kind
                        )
                        self._emit("reproduce_incomplete", title=finding.title, reason_kind=_kind)
                    else:
                        review.verdict = ReviewVerdict.deepen
                        review.confidence = Confidence.uncertain
                        review.severity_final = None
                        review.score = min(review.score, 3.9)
                        if not review.deepen_directive:
                            review.deepen_directive = (
                                ("本次现场复现未通过。读类洞的正确补法是鉴权对照，不是写证据："
                                 + AUTHZ_READ_PROTOCOL)
                                if is_read_harm(finding) else
                                "当前高危/严重结论复现未通过，不能进入人工待审核。"
                                "请补充真实成功证据：例如证明密码重置后可用新密码登录，"
                                "或证明接口返回明确成功且状态已真实变化。"
                            )
                        review.reviewer_notes += (
                            "\n[自动降级] 高危/严重漏洞必须有可复现实锤；本次系统复现未通过，"
                            "已改为 deepen，禁止以未证实结论进入人工复审队列。"
                        )

        # 信度约束：未经系统复现的，不允许标 confirmed（最高 likely）
        if not review.reproduced and review.confidence == Confidence.confirmed:
            review.confidence = Confidence.likely

        self._emit(
            "review_done",
            verdict=review.verdict.value,
            severity=review.severity_final.value if review.severity_final else None,
            score=review.score,
            confidence=review.confidence.value,
            deepen_directive=review.deepen_directive if review.verdict == ReviewVerdict.deepen else None,
        )
        return review

    def _llm_review(self, finding: Finding) -> Optional[Review]:
        finding_text = json.dumps(_review_finding_payload(finding), ensure_ascii=False, separators=(",", ":"))
        mode_name = "企业 SRC" if self.src_type == "enterprise" else "EduSRC"
        messages = [
            {"role": "system", "content": reviewer_system_prompt(self.src_type, src_rules=self.src_rules)},
            {"role": "user", "content": _REVIEW_STATIC_PREFIX},
            {"role": "user", "content": (
                f"按 {mode_name} 标准审核并调用 submit_review：\n```json\n{finding_text}\n```"
            )},
        ]
        forced_tool_choice = True
        for _ in range(3):  # 最多 3 次让模型修正
            try:
                tool_choice = (
                    {"type": "function", "function": {"name": "submit_review"}}
                    if forced_tool_choice else "auto"
                )
                msg = self.llm.chat(
                    messages, tools=REVIEWER_TOOL_SCHEMAS,
                    tool_choice=tool_choice,
                )
            except LLMError as e:
                if e.kind == "quota":
                    raise
                self._last_llm_error = str(e)
                if forced_tool_choice and _is_thinking_tool_choice_error(e):
                    forced_tool_choice = False
                    self._emit(
                        "review_tool_choice_fallback",
                        error="thinking 模式不支持强制 submit_review，已降级为 auto tool_choice 重试",
                    )
                    messages.append({
                        "role": "user",
                        "content": (
                            "当前模型不支持强制指定工具。请你必须主动调用 submit_review 工具，"
                            "不要只输出自然语言；否则本次审核无法落库。"
                        ),
                    })
                    continue
                self._emit("review_error", error=self._last_llm_error)
                return None
            except Exception as e:
                self._last_llm_error = str(e)
                self._emit("review_error", error=self._last_llm_error)
                return None

            tool_calls = getattr(msg, "tool_calls", None)
            if not tool_calls:
                messages.append({"role": "assistant", "content": msg.content or ""})
                messages.append({"role": "user", "content": "请调用 submit_review 工具输出结构化结论。"})
                continue

            tc = tool_calls[0]
            try:
                args = json.loads(tc.function.arguments or "{}")
                review = Review(**args)
                # reproduced 只能由系统的复现阶段设置，不信任 LLM 自填
                review.reproduced = False
                return review
            except (json.JSONDecodeError, ValidationError) as e:
                messages.append({"role": "assistant", "content": "", "tool_calls": [
                    {"id": tc.id, "type": "function",
                     "function": {"name": tc.function.name, "arguments": tc.function.arguments}}
                ]})
                messages.append({"role": "tool", "tool_call_id": tc.id,
                                 "content": f"校验失败，请修正后重新调用 submit_review: {e}"})
        return None

    def _reproduce(self, finding: Finding, review: Review) -> None:
        """复现验证：独立迷你 worker 会话——给复现 agent worker 同款工具 + 完整上下文，
        让它自己跑工具验证，不靠规则提取 PoC（多步文档/链式命令/格式混用都能自己处理）。

        上下文承接（用户定调：跟 worker 上下文差不多就复用）：
        - finding 全文（原始请求/响应、PoC、证据样本）
        - worker 执行记录：http_request / run_shell 真跑过的原始请求与命令输出
        自己的工具：http_request / run_shell
        自己的提示词：独立怀疑者——不信声明信自己的执行；worker 缓存是旁证不是替代。
        """
        self._emit("reproduce_start", title=finding.title)
        self._repro_kind = ""
        self._repro_verdict = ""
        executor = ToolExecutor(f"review_{finding.target_url}", cancel_event=self.cancel_event,
                                enterprise=(self.src_type == "enterprise"))
        skip_replay, skip_why = should_skip_live_replay(finding, finding.poc)
        if skip_replay:
            if has_strong_write_proof(finding):
                review.reproduced = True
                review.reviewer_notes += (
                    f"\n[复现验证] SKIPPED({skip_why})：无害写/删证据链已齐，不现场复放写接口，视同已复现。"
                )
                self._emit("reproduce_done", title=finding.title, reproduced=True, skipped=skip_why)
            else:
                review.reproduced = False
                review.reviewer_notes += (
                    f"\n[复现验证] SKIPPED({skip_why})：不自动执行写/删或破坏性操作，"
                    "该 PoC 不能作为现场复放实锤，请看无害证据链。"
                )
                self._emit("reproduce_done", title=finding.title, reproduced=False, skipped=skip_why)
            return

        # ===== 上下文承接：worker 执行记录（命令 + stdout 正文 + 截图）=====
        worker_runs: list[dict] = []
        try:
            cache_dir = evidence_cache_dir()
            keys = list(getattr(finding, "evidence_cache_keys", None) or [])
            for key in dict.fromkeys(keys):
                meta_file = cache_dir / ("%s.json" % key)
                png_file = cache_dir / ("%s.png" % key)
                txt_file = cache_dir / ("%s.txt" % key)
                # 截图不是必需：http_request / run_shell 的旁证只有 json + txt（无 PNG）。
                # 原来强制要求 png 存在，会把这类旁证全部跳过 → worker_runs 永远是空。
                if not meta_file.is_file():
                    continue
                try:
                    meta = json.loads(meta_file.read_text(encoding="utf-8"))
                except Exception:
                    continue
                stdout_text = txt_file.read_text(encoding="utf-8") if txt_file.is_file() else ""
                worker_runs.append({
                    "key": key,
                    "kind": str(meta.get("kind") or ""),
                    "cmd": str(meta.get("cmd") or "")[:300],
                    "status": meta.get("status"),
                    "exitCode": meta.get("exitCode"),
                    "stdout": stdout_text[:800],
                    "shot": str(png_file) if png_file.is_file() else "",
                })
        except Exception as exc:  # noqa: BLE001
            self._emit("reproduce_worker_evidence_error", error=str(exc)[:200])
            worker_runs = []

        # ===== 迷你 worker 会话：tool loop（同 worker 工具，独立怀疑者提示词）=====
        from app.tools.schemas import TOOL_SCHEMAS
        worker_evidence_block = ""
        if worker_runs:
            worker_evidence_block = (
                "# worker 挖洞时的执行记录（系统留存，可信旁证；你的任务是独立验证）\n" +
                "\n".join(
                    "- $ %s\n  exit=%s stdout: %s" % (r["cmd"][:160], r["exitCode"],
                                                     (r["stdout"] or "")[:260])
                    for r in worker_runs[:5]
                ))
        sys_prompt = (
            "你是独立漏洞复现验证员（怀疑者视角）：worker 声称挖到如下漏洞并附执行记录，"
            "你的任务是用工具**自己跑一遍关键命令**验证——不信声明，信你自己的执行。\n"
            "规则：\n"
            "- 用 http_request 或 run_shell 实际执行漏洞请求（可用 worker 的命令作参考）；"
            "链式命令（Token: $(curl…)）自己拆步骤跑；\n"
            "- worker 记录与你的执行结果一致 → 复现成立；不一致或拿不到证据 → 不成立；\n"
            "- 默认给 20 轮工具调用预算，够判定就立刻停（早出结论早结束）；\n"
            "- 确实还差关键一步、现有轮次不够时，调用 request_more_rounds 说明缺哪一步"
            "（批准后每次 +6 轮；这是给你补最后一步用的，不是拖延用的）；\n"
            "- 写/删类请求不要执行（只看 worker 留存的证据）；\n"
            "- 判定完成后调用 submit_reproduce 工具输出结论（reproduced=YES/NO + 依据）。"
        )
        finding_payload = json.dumps(_review_finding_payload(finding), ensure_ascii=False)[:6000]
        user_first = (
            f"# 待复现漏洞\n```json\n{finding_payload}\n```\n\n{worker_evidence_block}\n\n"
            "请开始独立验证。"
        )
        tools = [t for t in TOOL_SCHEMAS if (t.get("function") or {}).get("name") in (
            "http_request", "run_shell")]
        tools.append({
            "type": "function",
            "function": {
                "name": "request_more_rounds",
                "description": (
                    "申请追加复现轮次（每次 +6 轮，有次数上限）。"
                    "只在你已经跑了一部分、还差关键一步就能定性时用；"
                    "申请时必须写清还差哪一步。不要用它拖延，也不要空转。"
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "reason": {"type": "string",
                                   "description": "还差哪一步（具体到一个请求/一条命令）"},
                    },
                    "required": ["reason"],
                },
            },
        })
        tools.append({
            "type": "function",
            "function": {
                "name": "submit_reproduce",
                "description": "输出复现验证结论（判定完成后必须调用）",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "reproduced": {"type": "string", "enum": ["YES", "NO"],
                                       "description": "漏洞是否被你独立执行复现"},
                        "reason": {"type": "string", "description": "判定依据（引用你执行的实际输出）"},
                        "reason_kind": {
                            "type": "string",
                            "enum": ["contradicted", "unreachable", "timeout", "blocked",
                                     "partial", "rounds"],
                            "description": (
                                "仅当 reproduced=NO 时必须选："
                                "contradicted=你跑出了与结论相反的结果（漏洞不成立/已修复）；"
                                "unreachable=目标连不上、DNS 失败、网络不可达；"
                                "timeout=请求超时；blocked=被 WAF/风控/安全闸拦截没能跑成；"
                                "partial=只跑通一部分步骤、拿不到决定性证据；"
                                "rounds=轮次/预算不够没跑完。"
                                "后五种属环境原因，不算证据矛盾。"
                            ),
                        },
                    },
                    "required": ["reproduced", "reason"],
                },
            },
        })

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": user_first},
        ]
        verdict_text = ""
        reproduced = False
        # ===== 复现预算：主 20 轮，用完后"申请再给 6 轮"（可续 N 次）=====
        # 原来硬编码 6 轮：worker 花几十轮挖出来的链（换 token→拉列表→逐字符盲注），
        # 复现只给 6 轮重跑，必然撞「超出轮次上限」被降级（6506f363 实证）。
        # 现在提前出结论就立刻结束；真跑不完可以让模型主动申请续期，而不是一刀切。
        try:
            _budget = max(1, int(os.environ.get("REVIEW_REPRO_MAX_ROUNDS", "20") or 20))
        except ValueError:
            _budget = 20
        try:
            _extend_step = max(1, int(os.environ.get("REVIEW_REPRO_EXTEND_ROUNDS", "6") or 6))
        except ValueError:
            _extend_step = 6
        try:
            _max_extends = max(0, int(os.environ.get("REVIEW_REPRO_MAX_EXTENDS", "3") or 3))
        except ValueError:
            _max_extends = 3
        _budget_total = _budget
        _extends_used = 0
        _round_no = 0
        self._repro_budget_info = {"rounds": _budget, "extends": 0, "total": _budget_total}
        while _round_no < _budget_total:
            _round_no += 1
            try:
                msg = self.llm.chat(messages, tools=tools, tool_choice="auto",
                          max_tokens=int(os.environ.get("LLM_MAX_TOKENS", "65536")))
            except Exception as e:
                verdict_text = "复现会话 LLM 异常: %s" % str(e)[:200]
                break
            calls = getattr(msg, "tool_calls", None)
            if not calls:
                content = (getattr(msg, "content", "") or "").strip()
                if content.upper().startswith(("YES", "NO")):
                    verdict_text = content[:300]
                    reproduced = content.upper().startswith("YES")
                    break
                messages.append({"role": "assistant", "content": content[:500]})
                messages.append({"role": "user", "content": (
                    "请继续验证或调用 submit_reproduce 给出结论；"
                    "若还差关键一步需要更多轮次，调用 request_more_rounds 说明原因。")})
                continue
            done = False
            for call in calls[:3]:
                fn = call.function
                name = fn.name
                try:
                    args = json.loads(fn.arguments or "{}")
                except Exception:
                    args = {}
                if name == "submit_reproduce":
                    verdict_text = "%s — %s" % (args.get("reproduced", ""), str(args.get("reason", ""))[:250])
                    reproduced = str(args.get("reproduced", "")).upper().startswith("YES")
                    self._repro_kind = str(args.get("reason_kind") or "")
                    done = True
                    break
                if name == "request_more_rounds":
                    # 续期申请：批就给 +N 轮，拒就让它用现有信息收尾（不空转烧 token）
                    why = str(args.get("reason") or "")[:200]
                    if _extends_used < _max_extends:
                        _extends_used += 1
                        _budget_total += _extend_step
                        result = {
                            "granted": True,
                            "extraRounds": _extend_step,
                            "totalRounds": _budget_total,
                            "used": _round_no,
                            "note": "已追加 %d 轮（共 %d 轮，第 %d 次续期）。请立刻把缺的那步跑完并给结论。"
                                    % (_extend_step, _budget_total, _extends_used),
                        }
                        self._emit("reproduce_extended", title=finding.title,
                                   extra=_extend_step, total=_budget_total, reason=why)
                    else:
                        result = {
                            "granted": False,
                            "totalRounds": _budget_total,
                            "note": "续期次数已用完（上限 %d 次），请用现有证据调用 submit_reproduce 给出结论。"
                                    % _max_extends,
                        }
                    messages.append({"role": "assistant", "content": "", "tool_calls": [
                        {"id": call.id, "type": "function",
                         "function": {"name": name, "arguments": fn.arguments}}]})
                    messages.append({"role": "tool", "tool_call_id": call.id,
                                     "content": json.dumps(result, ensure_ascii=False)})
                    continue
                result = self._run_repro_tool(executor, name, args, finding)
                messages.append({"role": "assistant", "content": "", "tool_calls": [
                    {"id": call.id, "type": "function",
                     "function": {"name": name, "arguments": fn.arguments}}]})
                messages.append({"role": "tool", "tool_call_id": call.id,
                                 "content": json.dumps(result, ensure_ascii=False)[:3000]})
            if done:
                break
        else:
            verdict_text = verdict_text or (
                "复现会话超出轮次上限（共 %d 轮，续期 %d 次），未得出结论" % (_budget_total, _extends_used))
            self._repro_kind = self._repro_kind or "rounds"
        self._repro_budget_info = {"rounds": _round_no, "extends": _extends_used, "total": _budget_total}

        self._repro_verdict = verdict_text
        review.reproduced = reproduced
        if reproduced:
            review.confidence = Confidence.confirmed
        elif review.confidence == Confidence.confirmed:
            review.confidence = Confidence.likely
        review.reviewer_notes += f"\n[复现验证] {verdict_text}"
        if worker_runs:
            review.reviewer_notes += "（已对照 worker 真跑缓存 %d 条）" % len(worker_runs)
        self._emit("reproduce_done", title=finding.title, reproduced=reproduced,
                   worker_evidence=len(worker_runs))

    # ===== 复现失败分档：环境原因 ≠ 证据矛盾 =====
    # 实测教训（同一个任务里连踩两次）：
    #   · 6506f363 浙大 SQL 注入→5691 条 bcrypt 哈希：审核员自己写"注入实锤成立、哈希=高危"，
    #     只因【复现会话超出轮次上限】被降成 3.9；
    #   · 66a995c0 商洛学院摄像头 admin:admin：审核员自己写"实锤充分…定高危"，
    #     只因【复现侧 TCP 不可达】被降成 3.9。
    # 环境不可达/超时/被拦/轮次不够，全都不构成"证据不成立"，不该因此把洞降级。
    _REPRO_ENV_KINDS = frozenset({"unreachable", "timeout", "blocked", "partial", "rounds"})
    _REPRO_ENV_FAIL_RE = re.compile(
        r"不可达|连不上|连接被拒|connection refused|timed out|timeout|超时|"
        r"超出轮次|轮次上限|unreachable|no route to host|解析失败|"
        r"被拦|拦截|waf|风控|限流|rate limit|too many",
        re.I,
    )

    def _repro_env_failure(self) -> tuple[str, bool]:
        """判定本次复现失败是「环境原因」还是「证据矛盾」。返回 (分类, 是否环境原因)。

        - contradicted：跑出相反结果 / 漏洞已修复 / 证据对不上 → 该降级（保持原行为）
        - unreachable/timeout/blocked/partial/rounds → 不降级，保留 accepted 交人工
        - 模型没给 reason_kind 时按结论文本兜底判断；兜底也不像环境问题 → 按原行为降级
        """
        kind = str(getattr(self, "_repro_kind", "") or "").strip().lower()
        text = str(getattr(self, "_repro_verdict", "") or "")
        if kind in self._REPRO_ENV_KINDS:
            return kind, True
        if kind == "contradicted":
            return "contradicted", False
        if self._REPRO_ENV_FAIL_RE.search(text):
            return "env-inferred", True
        return "contradicted", False

    # 写/删类 HTTP 方法/路径特征（复现会话逐请求拦截用）
    _REPRO_WRITE_METHODS = {"DELETE", "PUT", "PATCH"}
    _REPRO_WRITE_PATH_RE = re.compile(
        r"\b(delete|remove|drop|truncate|update|modify|reset|ban|disable)\b|"
        r"\b(删除|封禁|重置|清空)\b", re.I)

    def _repro_block_reason(self, method: str, url: str, body: str) -> str:
        """复现会话逐请求写删闸：写类请求禁止现场执行（读类放行）。"""
        if (method or "GET").upper() in self._REPRO_WRITE_METHODS:
            return "写类请求（%s）复现会话禁止现场执行，看 worker 留存证据" % method.upper()
        blob = f"{url}\n{body}"
        if any(p.search(blob) for p in _UNSAFE_REPLAY_RE):
            return "破坏性命令（drop/truncate/rm -rf 级）禁止现场执行"
        return ""

    def _run_repro_tool(self, executor: ToolExecutor, name: str, args: dict,
                        finding: Finding) -> dict:
        """复现会话里的工具执行（复用 worker 同款实现）。

        安全闸改为【逐请求】：写类 HTTP 方法/URL 特征单独拦（读类放行）——
        认证绕过类读危害洞不再被 PoC 里的删改旁支连坐整体跳过。
        """
        if name == "http_request":
            method = (args.get("method") or "GET")
            url = args.get("url") or ""
            body = args.get("data") or args.get("body") or ""
            block = self._repro_block_reason(method, url, str(body))
            if block:
                return {"ok": False, "blocked": True, "error": block}
            return executor.http_request(
                url=url, method=method or "GET",
                headers=args.get("headers") or {},
                data=body,
                follow_redirects=bool(args.get("follow_redirects", False)),
                timeout=int(args.get("timeout") or 20))
        if name == "run_shell":
            cmd = str(args.get("command") or args.get("cmd") or "")
            skip, _why = should_skip_live_replay(finding, cmd)
            if skip:
                return {"ok": False, "blocked": True,
                        "error": "破坏性命令复现会话禁止现场执行，看 worker 留存证据"}
            # 命令体里带写删动作（curl -X DELETE 等）也拦
            if self._repro_block_reason("POST", "", cmd) and re.search(
                    r"-X\s*(DELETE|PUT|PATCH)\b", cmd, re.I):
                return {"ok": False, "blocked": True,
                        "error": "命令含写/删动作，复现会话禁止现场执行，看 worker 留存证据"}
            return executor.run_shell(cmd, timeout=args.get("timeout") or 60)
        return {"ok": False,
                "error": "复现会话只支持 http_request / run_shell，没有工具 %s —— 不要重复调用它，"
                         "用这两个跑出结论后调 submit_reproduce" % name}

