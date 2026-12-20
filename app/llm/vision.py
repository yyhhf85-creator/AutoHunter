"""读图能力（vision）：设置层开关 + agent 工具 + 设置页测试按钮，三处共用本模块。

设计：
- **可选能力**：`vision_enabled=False`（默认）时 agent 拿不到 view_image 工具、测试按钮也不探图，
  全链路零行为变化。
- **零 LLM 成本开关**：开启后也只有 agent 主动调 view_image 才产生一次视觉调用；
  挖洞主循环的提示词、轮次、预算完全不变。
- **图像来源白名单**：agent 只能读 evidence 目录（截图缓存 / finding 证据）与 /work 工作目录
  下的图片，路径穿越一律拒绝——工具不能变成任意文件读。
- **缓存**：按 (图片sha1, 问题, 模型) 缓存到 <数据目录>/vision_cache/，同一张图反复问不重复计费。

模型：默认沿用主 LLM 通道（workbuddy/deepseek-v4.1-flash 实测吃图）；
`vision_model` 留空 = 主通道，填了则同 base_url 换模型名（如 glm-5v-turbo）。
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"}
_MAX_IMAGE_BYTES = 1_200_000
_DESC_MAX_CHARS = 1500
_QUESTION_MAX_CHARS = 500
_DEFAULT_MAX_TOKENS = 4096


def effective_vision_config() -> dict[str, Any]:
    """读图有效配置：{enabled, model, max_tokens}。model 为空 = 主 LLM 通道。"""
    try:
        from app.settings_service import effective_settings
        llm = effective_settings().get("llm") or {}
    except Exception:
        llm = {}
    env_enabled = os.environ.get("VISION_ENABLED", "").strip().lower()
    stored = llm.get("vision_enabled")
    if stored is None or stored == "":
        enabled = env_enabled in ("1", "true", "yes") if env_enabled else False
    else:
        enabled = bool(stored)
    model = str(os.environ.get("VISION_MODEL") or llm.get("vision_model") or "").strip()
    raw_tokens = os.environ.get("VISION_MAX_TOKENS") or llm.get("vision_max_tokens") or _DEFAULT_MAX_TOKENS
    try:
        max_tokens = max(256, int(raw_tokens))
    except (TypeError, ValueError):
        max_tokens = _DEFAULT_MAX_TOKENS
    return {"enabled": bool(enabled), "model": model, "max_tokens": max_tokens}


# ---------------------------------------------------------------------------
# 路径白名单
# ---------------------------------------------------------------------------
def allowed_image_roots() -> list[Path]:
    """agent 可读图片的根目录：数据目录下的 evidence + worker 工作目录。"""
    roots: list[Path] = []
    try:
        from app.tools.executor import _DATA_ROOT  # 数据目录（DB 所在目录）
        roots.append(Path(_DATA_ROOT) / "evidence")
    except Exception:
        pass
    for env in ("WORKER_WORK_ROOT", "AUTOHUNTER_WORK_DIR"):
        value = os.environ.get(env, "").strip()
        if value:
            roots.append(Path(value))
    if not roots:
        roots.append(Path("/work"))
    return roots


def resolve_image_path(raw: str) -> Path:
    """把 agent 给的路径解析为白名单内的绝对路径。越界抛 ValueError。"""
    text = str(raw or "").strip()
    if not text:
        raise ValueError("path 为空：传截图路径（如 _cache/<sha1>.png 或绝对路径）")
    if re.match(r"^https?://", text, re.I):
        raise ValueError("不支持 http URL：先用 evidence_term/browse_page 生成截图，再按路径读图")
    if "\x00" in text or len(text) > 500:
        raise ValueError("path 非法")
    candidate = Path(text)
    if not candidate.is_absolute():
        for root in allowed_image_roots():
            merged = root / text
            if merged.is_file():
                candidate = merged
                break
        else:
            raise ValueError("找不到图片：%s（白名单根：%s）"
                             % (text, ", ".join(str(r) for r in allowed_image_roots())))
    resolved = candidate.resolve()
    for root in allowed_image_roots():
        try:
            resolved.relative_to(Path(root).resolve())
        except ValueError:
            continue
        if resolved.suffix.lower() not in _IMAGE_EXTS:
            raise ValueError("不是图片文件（支持 %s）：%s"
                             % ("/".join(sorted(_IMAGE_EXTS)), resolved.suffix))
        if not resolved.is_file():
            raise ValueError("文件不存在：%s" % resolved)
        size = resolved.stat().st_size
        if size > _MAX_IMAGE_BYTES:
            raise ValueError("图片太大（%d 字节 > %d），先在 evidence_term 命令里截取关键回显"
                             % (size, _MAX_IMAGE_BYTES))
        return resolved
    raise ValueError("路径越界：%s 不在允许目录内" % resolved)


def _cache_dir() -> Path:
    try:
        from app.tools.executor import _DATA_ROOT
        base = Path(_DATA_ROOT)
    except Exception:
        base = Path(os.environ.get("AUTOHUNTER_DATA_DIR", "/tmp"))
    path = base / "vision_cache"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _cache_file(image_path: Path, question: str, model: str) -> Path:
    digest = hashlib.sha1(("%s|%s|%s" % (image_path, question, model)).encode("utf-8")).hexdigest()
    return _cache_dir() / ("%s.json" % digest[:20])


# ---------------------------------------------------------------------------
# 核心：一次视觉调用
# ---------------------------------------------------------------------------
# LLMClient 进程内缓存：describe_image 每次调用不再重建客户端
# （重建要读设置、构建 OpenAI SDK 实例，读图是 worker 高频动作）。
_client_cache: dict[int, Any] = {}
_client_lock = __import__("threading").Lock()


def _get_client() -> Any:
    """返回主通道 LLMClient（缓存单例；设置变更通过重启/进程内刷新自然生效）。"""
    from app.settings_service import llm_client_for_task
    # 按进程生命周期缓存一个即可：LLMClient 内部已有端点池/健康切换单例语义
    with _client_lock:
        cached = _client_cache.get(0)
        if cached is None:
            cached = llm_client_for_task(None)
            _client_cache[0] = cached
        return cached


def describe_image(image_path: str, question: str, *, model: str = "",
                   max_tokens: int = 0, use_cache: bool = True) -> dict[str, Any]:
    """读一张白名单内的图片，返回 {ok, description, cached, model, latency_ms, usage?, error}。"""
    conf = effective_vision_config()
    use_model = str(model or conf["model"] or "").strip()
    tokens = int(max_tokens or conf["max_tokens"])
    question = str(question or "").strip()[:_QUESTION_MAX_CHARS] or "描述这张截图里的关键信息。"
    try:
        path = resolve_image_path(image_path)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    cache_file = _cache_file(path, question, use_model)
    if use_cache and cache_file.is_file():
        try:
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            if cached.get("ok"):
                cached["cached"] = True
                return cached
        except Exception:
            pass

    b64 = base64.b64encode(path.read_bytes()).decode()
    mime = "image/png" if path.suffix.lower() == ".png" else "image/jpeg"
    messages = [{
        "role": "user",
        "content": [
            {"type": "text", "text": question},
            {"type": "image_url", "image_url": {"url": "data:%s;base64,%s" % (mime, b64)}},
        ],
    }]

    t0 = time.time()
    try:
        client = _get_client()
        if use_model and use_model != client.config.model:
            result = _vision_via_http(client, use_model, messages, tokens)
        else:
            msg = client.chat(messages=messages, max_tokens=tokens)
            text = str(getattr(msg, "content", "") or "").strip()
            result = {"ok": bool(text), "description": text[:_DESC_MAX_CHARS],
                      "error": "" if text else "模型返回空 content（思考型模型 token 用尽，调大 vision_max_tokens）",
                      "model": client.config.model}
        result["latency_ms"] = int((time.time() - t0) * 1000)
    except Exception as exc:  # noqa: BLE001
        result = {"ok": False, "error": "%s: %s" % (type(exc).__name__, str(exc)[:300]),
                  "model": use_model or "?", "latency_ms": int((time.time() - t0) * 1000)}
    if result.get("ok") and use_cache:
        try:
            cache_file.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
        except Exception:
            pass
    return result


def _vision_via_http(client: Any, model: str, messages: list[dict], max_tokens: int) -> dict[str, Any]:
    """独立视觉模型：复用主通道 base_url+key，仅替换模型名。"""
    import httpx
    base = client.config.base_url.rstrip("/")
    url = base + ("/chat/completions" if base.endswith("/v1") else "/v1/chat/completions")
    headers = {"Authorization": "Bearer " + client.config.api_key,
               "Content-Type": "application/json"}
    payload = {"model": model, "messages": messages, "max_tokens": max_tokens}
    t0 = time.time()
    with httpx.Client(timeout=180) as http:
        resp = http.post(url, headers=headers, json=payload)
    if resp.status_code >= 400:
        return {"ok": False, "error": "HTTP %d: %s" % (resp.status_code, resp.text[:300]),
                "model": model, "latency_ms": int((time.time() - t0) * 1000)}
    data = resp.json()
    choice = (data.get("choices") or [{}])[0]
    text = str((choice.get("message") or {}).get("content") or "").strip()
    usage = data.get("usage") or {}
    return {"ok": bool(text), "description": text[:_DESC_MAX_CHARS],
            "error": "" if text else "模型返回空 content", "model": model,
            "latency_ms": int((time.time() - t0) * 1000),
            "usage": {"prompt_tokens": usage.get("prompt_tokens"),
                      "completion_tokens": usage.get("completion_tokens")}}


# ---------------------------------------------------------------------------
# 设置页「测试读图」：探测供应商读图能力（独立于连通性/工具调用探测）
# ---------------------------------------------------------------------------
def probe_vision(provider: Any, *, timeout: int = 60) -> dict[str, Any]:
    """对一个 LLMConfig 端点发一张 1x1 PNG 问颜色，返回 {vision: yes/no/unknown, detail}。

    只由设置页测试按钮触发；绝不进挖洞主循环，不写熔断器。
    """
    import httpx
    from app.llm.client import llm_request_url, _resolve_user_agent
    from app.settings_service import normalize_llm_protocol

    # 1x1 红色 PNG（合法最小图像，自包含、无外部依赖）
    png_b64 = ("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
    data_url = "data:image/png;base64," + png_b64
    question = "这张图是什么颜色？只回答颜色词。"
    # 思考型模型（deepseek-v4.1 等）在 reasoning 上花 token：给足余量，
    # 否则 content 为空被误判 unknown（实测 8326 主通道 1024 不够、4096 稳定出 content）
    probe_max_tokens = 4096

    protocol = normalize_llm_protocol(getattr(provider, "protocol", "") or "auto")
    if protocol == "auto":
        lowered = str(provider.base_url or "").lower()
        protocol = "anthropic_messages" if ("anthropic" in lowered or "/messages" in lowered) else "openai_chat"
    url = llm_request_url(provider.base_url, protocol)
    headers = {
        "Authorization": "Bearer " + (provider.api_key or ""),
        "Content-Type": "application/json",
        "User-Agent": _resolve_user_agent(provider.model, provider.base_url),
    }
    if protocol == "anthropic_messages":
        headers.update({"x-api-key": provider.api_key or "",
                        "anthropic-version": "2023-06-01"})
        payload = {
            "model": provider.model,
            "max_tokens": probe_max_tokens,
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": question},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                             "data": png_b64}},
            ]}],
        }
    else:
        payload = {
            "model": provider.model,
            "max_tokens": probe_max_tokens,
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": question},
                {"type": "image_url", "image_url": {"url": data_url}},
            ]}],
        }
    try:
        with httpx.Client(timeout=timeout) as http:
            resp = http.post(url, headers=headers, json=payload)
    except Exception as exc:  # noqa: BLE001
        return {"vision": "unknown", "detail": "请求失败: %s" % str(exc)[:200]}
    if resp.status_code >= 400:
        low = resp.text.lower()
        # 明确的「不支持图像输入」类错误 → 判 no
        if any(k in low for k in ("image", "multimodal", "vision", "不支持图片", "仅支持文本")):
            return {"vision": "no", "detail": "HTTP %d: %s" % (resp.status_code, resp.text[:200])}
        return {"vision": "unknown", "detail": "HTTP %d: %s" % (resp.status_code, resp.text[:200])}
    try:
        data = resp.json()
    except Exception:
        return {"vision": "unknown", "detail": "响应不是 JSON"}
    if protocol == "anthropic_messages":
        text = "".join(str(b.get("text") or "") for b in data.get("content") or []
                       if isinstance(b, dict) and b.get("type") == "text")
    else:
        msg = ((data.get("choices") or [{}])[0].get("message") or {})
        text = str(msg.get("content") or "")
        if not text:
            # 思考模型 content 空、reasoning 有内容：算 unknown（token 耗尽），不算不支持
            text = str(msg.get("reasoning_content") or "")
    low = text.lower()
    # 具体颜色词 = 真看到了图（实测 1x1 PNG 在不同模型下呈红/粉/橙等，不定死一种颜色）
    if any(k in low for k in ("红", "粉", "橙", "黄", "蓝", "紫", "白", "黑", "灰",
                              "red", "pink", "orange", "yellow", "blue", "purple",
                              "white", "black", "gray", "grey", "#")):
        return {"vision": "yes", "detail": "回答=%s" % text[:60]}
    if any(k in low for k in ("无法查看", "不能查看图片", "无法识别图片", "无法处理图片",
                              "不支持图片", "text-only", "cannot view", "cannot process image",
                              "no image", "没有图片", "未提供图片")):
        return {"vision": "no", "detail": "模型自述无图能力：%s" % text[:80]}
    return {"vision": "unknown", "detail": "回答=%s" % text[:80]}
