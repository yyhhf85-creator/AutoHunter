"""扩大危害 Hunter Agent：审核 accepted 一个洞后，顺着已确认的入口再往下打一层。

流程：
  收到一个已采纳的 Finding → 复用其入口/凭证 → 尝试越权写/遍历/改密/接管/RCE
  → 只有【危害等级实际提升】或【影响面数量级变化】才 submit_escalation，否则 abandon。

同步执行（内部 LLM/工具均阻塞），由 orchestrator 在线程池里调用。
任何异常都降级返回，不阻断主循环。设计上刻意克制：轮数少、只在显著升级时产出。
"""
from __future__ import annotations

import json
import os
import re
import threading
from typing import Any, Callable, Optional

from app.agents.history import compact_messages
from app.agents.prompts import escalate_system_prompt, is_enterprise_src
from app.llm.client import LLMClient
from app.tools.executor import ToolExecutor
from app.tools.schemas import ESCALATE_TOOL_SCHEMAS, SESSION_TOOL_SCHEMAS

# 扩大危害阶段也开放会话保持：拿原洞凭证/新伪造凭证登录后固化登录态再深挖。
_ESCALATE_TOOLS = ESCALATE_TOOL_SCHEMAS + SESSION_TOOL_SCHEMAS

# 扩大危害只在已确认据点上做纵向升级，必须有限轮数：打不动就撤，不恋战。
# 10 轮：给"伪造凭证→登入→翻数据/找写操作"这类多步升级留足空间，又不至于无限恋战。
_MAX_ROUNDS = int(os.environ.get("ESCALATE_MAX_ROUNDS", "10"))
# 申请制（用户裁决 2026-11-10）：跑满主预算后可申请加轮，**不设最多次数**，
# 由审核（独立上下文）判断；审核最多拦 2 次，第 3 次起无条件加（与 worker 交棒同规则）。
# 但保留一个绝对硬上限防止跑飞：ESCALATE_HARD_CAP=40。
_HARD_CAP = int(os.environ.get("ESCALATE_HARD_CAP", "40"))
_EXTEND_STEP = int(os.environ.get("ESCALATE_EXTEND_ROUNDS", "5"))

_ESCALATE_JUDGE_SYS = (
    "你是升级申请的审核员。升级 Hunter 跑了一轮没把危害做大，现在申请再给几轮预算。\n"
    "你只回答两件事：行，还是不行；一句原因。判断标准：\n"
    "· 行：它已经拿到真实立足点（跑通的接口/拿到的凭证/可读的数据），"
    "并且说清还差哪一步、做成之后危害会怎么变（等级提升或影响面量级变化）。\n"
    "· 不行：只有猜测、原地打转、下一步说不清、或做成也不比原漏洞更严重。\n"
    "宁可不同意。只输出 JSON：{\"approve\": true 或 false, \"reason\": \"一句话原因\"}"
)


class EscalateResult:
    def __init__(self, data: dict):
        self.data = data

    def model_dump(self, mode: str = "json") -> dict:
        return self.data


class EscalateHunter:
    def __init__(
        self,
        finding: dict,
        llm: Optional[LLMClient] = None,
        on_event: Optional[Callable[[str, dict], None]] = None,
        src_type: str = "edusrc",
        cancel_event: Optional[threading.Event] = None,
    ):
        self.finding = finding
        self.llm = llm or LLMClient()
        self.cancel_event = cancel_event or threading.Event()
        self.executor = ToolExecutor(
            f"escalate_{finding.get('target_url', 'x')}", cancel_event=self.cancel_event
        )
        self.on_event = on_event or (lambda kind, data: None)
        self._result: Optional[dict] = None
        self.src_type = src_type

    def _emit(self, kind: str, **data: Any) -> None:
        self.on_event(kind, data)

    def _brief(self) -> str:
        f = self.finding
        unit_label = "企业/系统归属" if is_enterprise_src(self.src_type) else "归属"
        return (
            f"# 已确认存在的漏洞（你的深挖起点）\n"
            f"- 标题：{f.get('title','')}\n"
            f"- 漏洞类型：{f.get('vuln_type','')}\n"
            f"- 当前等级：{f.get('severity','')}\n"
            f"- 目标 URL：{f.get('target_url','')}\n"
            f"- {unit_label}：{f.get('owner','')}\n"
            f"- 描述：{(f.get('description') or '')[:800]}\n"
            f"- 攻击链：{json.dumps(f.get('kill_chain') or [], ensure_ascii=False)[:600]}\n"
            f"- PoC：{(f.get('poc') or '')[:600]}\n"
            f"- 原始请求(片段)：{(f.get('raw_request') or '')[:600]}\n"
            f"- 原始响应(片段)：{(f.get('raw_response') or '')[:900]}\n\n"
            f"请在这个已确认据点上继续往下打，把危害做大。"
            f"打出任何原洞没证明、而你新证明出来的实锤危害（等级提升 / 影响面数量级 / 或在原洞基础上"
            f"实际拿到敏感数据·写操作·账号接管等新实质危害）就 submit_escalation；只有纯原地打转、"
            f"和原洞完全等价时才 abandon_escalation。"
        )

    def run(self) -> EscalateResult:
        self._emit("escalate_start", title=self.finding.get("title", ""))
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": escalate_system_prompt(self.src_type)},
            {"role": "user", "content": self._brief()},
        ]
        rounds = 0
        budget = _MAX_ROUNDS if _MAX_ROUNDS > 0 else _HARD_CAP
        self._more_requests = 0
        self._tool_trace: list[str] = []
        while rounds < budget:
            if self.cancel_event.is_set():
                self.executor.cancel_running()
                return EscalateResult({"error": "扩大危害深挖已被取消"})
            rounds += 1
            try:
                send_messages = compact_messages(messages, rounds)
                msg = self.llm.chat(send_messages, tools=_ESCALATE_TOOLS, tool_choice="auto")
            except Exception as e:
                self._emit("escalate_error", error=str(e))
                return EscalateResult({"error": f"LLM 调用失败: {e}"})

            tool_calls = getattr(msg, "tool_calls", None)
            am: dict[str, Any] = {"role": "assistant", "content": msg.content or ""}
            if tool_calls:
                am["tool_calls"] = [
                    {"id": tc.id, "type": "function",
                     "function": {"name": tc.function.name, "arguments": tc.function.arguments}}
                    for tc in tool_calls
                ]
            messages.append(am)

            if not tool_calls:
                messages.append({"role": "user", "content": "请继续深挖，或调用 submit_escalation / abandon_escalation 收尾。"})
                continue

            for tc in tool_calls:
                if self.cancel_event.is_set():
                    self.executor.cancel_running()
                    return EscalateResult({"error": "扩大危害深挖已被取消"})
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                # 工具执行异常也要落一条 tool 响应：保证 assistant.tool_calls ↔ tool 配对完整，
                # 且异常不冒泡打断整个升级 agent（与 worker 一致的续跑健壮性）。
                try:
                    self._tool_trace.append(tc.function.name)
                    if tc.function.name == "request_more_rounds":
                        result, budget = self._handle_more_rounds(args, budget, rounds)
                    else:
                        result = self._dispatch(tc.function.name, args)
                except Exception as e:
                    result = {"ok": False, "error": f"工具执行异常: {type(e).__name__}: {e}"}
                    self._emit("escalate_error", error=str(e))
                messages.append({"role": "tool", "tool_call_id": tc.id,
                                 "content": json.dumps(result, ensure_ascii=False),
                                 "_round": rounds, "_tool": tc.function.name})

            if self._result is not None:
                break

        if self._result is not None:
            return EscalateResult(self._result)
        # 到达轮数上限仍无结论：视作未能升级，安静放弃。
        return EscalateResult({"escalated": False,
                               "reason": f"未在 {rounds} 轮内实现显著升级（预算 {budget}）"})

    # ===== 申请加轮：审核裁决，不做死规则 =====
    def _judge_more_rounds(self, reason: str, anchor: str, rounds: int) -> tuple[bool, str]:
        try:
            payload = {
                "finding_title": str((self.finding or {}).get("title") or "")[:200],
                "already_rounds": rounds,
                "apply_reason": str(reason or "")[:600],
                "declared_anchor": str(anchor or "")[:300],
                "recent_tools": [str(m.get("_tool") or "") for m in self._recent_tool_names(12)],
            }
            msg = self.llm.chat(
                [{"role": "system", "content": _ESCALATE_JUDGE_SYS},
                 {"role": "user", "content": json.dumps(payload, ensure_ascii=False)}],
                max_tokens=200,
            )
            text = str(getattr(msg, "content", "") or "").strip()
            m = re.search(r"\{.*\}", text, re.S)
            data = json.loads(m.group(0)) if m else {}
            if isinstance(data, dict) and "approve" in data:
                return bool(data.get("approve")), str(data.get("reason") or "")[:300]
            low = text.lower()
            if "不行" in text or "reject" in low or "false" in low:
                return False, text[:300] or "审核未通过"
            if "行" in text or "approve" in low or "true" in low:
                return True, text[:300] or "审核通过"
        except Exception as exc:  # noqa: BLE001 - 审核挂了不能卡死升级
            self._emit("escalate_judge_error", error=str(exc)[:200])
        return True, "审核不可用或输出不可解析，按放行处理"

    def _recent_tool_names(self, n: int) -> list[dict]:
        """给审核看的"最近用过哪些工具"（判断它是不是在重复同一动作）。"""
        try:
            return [{"_tool": t} for t in (getattr(self, "_tool_trace", []) or [])[-n:]]
        except Exception:
            return []

    def _handle_more_rounds(self, args: dict, budget: int, rounds: int) -> tuple[dict, int]:
        """申请加轮：审核最多拦 2 次，第 3 次起无条件加；每次都给原因。"""
        reason = str(args.get("reason") or "")[:400]
        anchor = str(args.get("anchor") or "")[:200]
        self._more_requests = getattr(self, "_more_requests", 0) + 1
        if budget >= _HARD_CAP:
            return ({"granted": False, "totalRounds": budget,
                     "note": f"已达硬上限 {_HARD_CAP} 轮，请收尾"}, budget)
        approve, why = self._judge_more_rounds(reason, anchor, rounds)
        forced = self._more_requests >= 3
        if approve or forced:
            new_budget = min(budget + _EXTEND_STEP, _HARD_CAP)
            self._emit("escalate_extended", extra=new_budget - budget, total=new_budget,
                       attempt=self._more_requests, forced=forced, reason=why[:200])
            return ({"granted": True, "extraRounds": new_budget - budget, "totalRounds": new_budget,
                     "note": ("第%d次申请%s（审核意见：%s）" %
                              (self._more_requests, "硬抗放行" if forced else "审核通过", why))}, new_budget)
        self._emit("escalate_extend_denied", attempt=self._more_requests, reason=why[:200])
        return ({"granted": False, "totalRounds": budget, "reason": why,
                 "note": "审核不同意加轮，理由见 reason。你可以接受并收尾，"
                         "或把还差的那一步写具体后坚持再申请一次。"}, budget)

    def _dispatch(self, name: str, args: dict) -> dict:
        if self.cancel_event.is_set():
            return {"ok": False, "cancelled": True, "error": "扩大危害深挖已被取消"}
        if name == "http_request":
            url = args.get("url")
            if not url:
                return {"ok": False, "error": "http_request 缺少 url"}
            self._emit("escalate_http", url=url)
            return self.executor.http_request(
                url=url, method=args.get("method", "GET"),
                headers=args.get("headers"), data=args.get("data"),
                json_body=args.get("json_body"), files=args.get("files"),
                follow_redirects=args.get("follow_redirects", False),
                confirm_destructive=args.get("confirm_destructive", False),
                confirm_reason=args.get("confirm_reason") or "",
            )
        if name == "run_shell":
            command = args.get("command")
            if not command:
                return {"ok": False, "error": "run_shell 缺少 command"}
            self._emit("escalate_shell", command=str(args.get("command", ""))[:160])
            return self.executor.run_shell(
                command, timeout=args.get("timeout"),
                confirm_destructive=args.get("confirm_destructive", False),
                confirm_reason=args.get("confirm_reason") or "",
            )
        if name == "session_set":
            self._emit("escalate_session",
                       has_cookies=bool(args.get("cookies")), has_headers=bool(args.get("headers")))
            return self.executor.session_set(
                cookies=args.get("cookies"), headers=args.get("headers"),
                clear=bool(args.get("clear", False)),
            )
        if name == "submit_escalation":
            self._result = {
                "escalated": True,
                "vuln_type": args.get("vuln_type", ""),
                "title": args.get("title", ""),
                "severity": args.get("severity", ""),
                "description": args.get("description", ""),
                "kill_chain": args.get("kill_chain", []) if isinstance(args.get("kill_chain"), list) else [],
                "poc": args.get("poc", ""),
                "raw_request": args.get("raw_request", ""),
                "raw_response": args.get("raw_response", ""),
                "affected_scope": args.get("affected_scope", ""),
                "impact_count": int(args.get("impact_count", 0) or 0),
            }
            self._emit("escalate_done", title=self._result["title"], severity=self._result["severity"])
            return {"ok": True, "message": "已记录升级结论。"}
        if name == "abandon_escalation":
            self._result = {"escalated": False, "reason": args.get("reason", "")}
            self._emit("escalate_abandon", reason=str(args.get("reason", ""))[:200])
            return {"ok": True, "message": "已放弃本次升级。"}
        return {"ok": False, "error": f"未知工具: {name}"}
