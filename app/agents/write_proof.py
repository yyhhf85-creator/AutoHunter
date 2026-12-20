"""写/删/改漏洞的无害证据契约。

越权删除/修改最容易走进死结：
- 安全：不许改真实/他人数据
- 审核：只返回 200/success 不算洞
- 旧闸门：把「不存在 / data:0」和 URL 里的 delete 一律当失败

于是无害证法被自己拦掉，高危删除因 PoC 含 delete 跳过复现再被降成 deepen，
最后沉进「AI 未采纳」。本模块用同一套分类同时约束 worker 闸门和 reviewer 改判。
"""
from __future__ import annotations

import re
from typing import Any

KIND_NONE = "none"
KIND_WEAK = "weak"
KIND_SENTINEL = "sentinel"
KIND_IDEMPOTENT = "idempotent"
KIND_SIDE_READ = "side_read"
KIND_AUTHZ_DIFF = "authz_diff"

STRONG_KINDS = frozenset({
    KIND_SENTINEL, KIND_IDEMPOTENT, KIND_SIDE_READ, KIND_AUTHZ_DIFF,
})

# 不用裸 "del"：会误伤 delivery / model 等
_WRITE_TYPE_MARKERS = ("unauthorized", "idor", "auth", "access", "越权", "未授权")
_WRITE_TEXT_MARKERS = (
    "updatedel", "delete", "remove", "update", "modify", "edit", "save",
    "insert", "create", "删除", "修改", "更新", "写操作", "新增", "重置密码",
)

# 2026-11-06 二次收紧：上面这组裸英文动词会把「读类洞」全判成写类洞。
# 真实机制：任何未授权的 admin 列表接口，响应 JSON 里几乎必然带
# createTime / updateTime / createBy / update_by / createdAt / updatedAt
# （RuoYi/若依系 100% 有），于是 blob 里出现 "create"/"update" → is_write_finding=True。
# 结果：33000 条身份证泄露的纯读洞被塞进写类闸门，被要求补「自建哨兵增→改→删」。
# 先把**字段名**从文本里剥掉，再判动作语义。
_FIELD_NAME_RE = re.compile(
    r"\b(?:create|update|delete|modify|insert|save|edit|remove)"
    r"(?:d|r|_)?(?:by|time|date|at|on|name|user|id|count|flag|status|ip|dept|version)\w*",
    re.I,
)
# 剥字段名后仍算「写动作」的语义 token
_WRITE_ACTION_TOKENS = (
    "删除", "修改", "更新", "新增", "写入", "上传", "重置密码", "改配置", "提权",
    "delete", "remove", "update", "modify", "save", "insert", "upload", "write",
)

# 主请求判定：写类洞的主证据必然落在写接口上。URL 动词 + HTTP 方法比「正文里出现过
# write 字样」稳得多——读类洞的描述里常写「顺带可上传/可修改」当危害延伸，那不改变
# 它的主证据是 GET 读接口。
_WRITE_URL_RE = re.compile(
    r"[/?&=](?:save|update|delete|del|edit|remove|modify|insert|import|reset|"
    r"upload|uploadfile|write|create|setpass|resetpwd|set[_A-Z])",
    re.I,
)
_ADD_URL_RE = re.compile(r"[/?&=]add(?:[/?&#;_.]|$)", re.I)
_REQ_LINE_RE = re.compile(r"^\s*(GET|POST|PUT|PATCH|DELETE)\s+(\S+)", re.I)
_CURL_RE = re.compile(r"curl\b[^\n]*?(https?://[^\s\"']+)", re.I)
_WRITE_METHODS = ("PUT", "PATCH", "DELETE")


def _strip_field_names(text: str) -> str:
    """剥掉 createTime / updateBy / createdAt 这类**字段名**，避免把读类响应误判成写操作。"""
    return _FIELD_NAME_RE.sub(" ", text or "")


def has_write_action(text: str) -> bool:
    """文本里有没有「写/删/改」的**动作语义**（字段名已剥离）。"""
    low = _strip_field_names(text).lower()
    return any(tok in low for tok in _WRITE_ACTION_TOKENS)


def _url_is_write(path: str) -> bool:
    p = path or ""
    return bool(_WRITE_URL_RE.search(p) or _ADD_URL_RE.search(p))


def primary_request(finding: Any) -> tuple[str, str]:
    """主请求 (method, url/path)。

    优先 raw_request 首行（method + path 都在）；raw_request 为空时用 target_url
    （这个字段本身就是「主请求 URL」的语义）；最后才退到 poc 里的 curl。
    **不能**只靠 poc 首条 curl：一个洞的 poc 常把「对照/旁路」请求放在前面
    （实证：/api/admin/message/save 的洞，poc 首条 curl 是 .../message/index）。
    """
    raw = _s(getattr(finding, "raw_request", ""))
    m = _REQ_LINE_RE.search(raw)
    if m:
        return m.group(1).upper(), m.group(2)
    url = _s(getattr(finding, "target_url", ""))
    if url:
        poc = _s(getattr(finding, "poc", ""))
        meth = "POST" if re.search(r"-X\s*POST|--data|--form|\s-F\s", poc, re.I) else ""
        return meth, url
    poc = _s(getattr(finding, "poc", ""))
    mm = _CURL_RE.search(poc)
    if mm:
        meth = "POST" if re.search(r"curl\b[^\n]*-X\s*POST|curl\b[^\n]*--data", poc, re.I) else "GET"
        return meth, mm.group(1)
    return "", ""
_WRITE_UI_MARKERS = (
    "删除", "修改", "更新", "新增", "保存", "reset", "delete", "update",
    "remove", "save", "updatedel",
)

_ZERO_EFFECT_RE = (
    re.compile(r'"data"\s*:\s*0\b', re.I),
    re.compile(r'"affected(?:rows)?"\s*:\s*0\b', re.I),
    re.compile(r'"row(?:s|count)?"\s*:\s*0\b', re.I),
    re.compile(r'"count"\s*:\s*0\b', re.I),
    re.compile(r"\b0\s+rows?\b", re.I),
    re.compile(r"影响\s*0"),
    re.compile(r"0\s*行"),
)
_WEAK_CLAIM_RE = (
    re.compile(r"不存在"),
    re.compile(r"未实证"),
    re.compile(r"未证明"),
)
_UNSAFE_REPLAY_RE = (
    re.compile(r"\bdrop\s+(table|database|schema)\b", re.I),
    re.compile(r"\btruncate\s+table\b", re.I),
    re.compile(r"\bdelete\s+from\b", re.I),
    re.compile(r"sqlmap.{0,80}--(?:dump|os-shell|file-write|sql-shell)", re.I),
    re.compile(r"\brm\s+-rf\b", re.I),
)

HARMLESS_PROTOCOL = (
    "不要删改真实/他人数据。按无害证法补证据："
    "① 自建带唯一标识的哨兵（如 SRC_TEST_<rand>），增→改→删只碰自己这条，旁路 GET/列表回读 before→after；"
    "② 未登录/无 token 对照：写接口应 401/403，带低权登录态应变 200/授权通过；"
    "③ 只能碰已有对象时幂等回写原值，看 affectedRows≥1 或授权通过且值未变。"
    "做不到就 finish(deepen_lead) 写清缺哪一步，禁止硬删真数据凑证据。"
)

# 读类洞的补证协议。原来读类洞被打回时下发的是上面那套「哨兵增→改→删」，
# worker 拿着写类指令去补一个纯读洞的证，只能原地重挖同一条洞（v4b 实证：同一个洞
# 三份 finding、两轮返工、825 万 token）。读类洞缺的从来不是写证据，是**鉴权对照**。
AUTHZ_READ_PROTOCOL = (
    "本洞危害在【读】，不要补写/删证据、不要动任何真实数据。缺的是鉴权对照，按这三组补："
    "① 无凭据对照：不带 Cookie/Token 请求同一读接口，应 401/403 或跳登录（证明本应鉴权、非公开接口）；"
    "② 伪凭据对照：带随机/过期 Token 请求，同样应被拒（证明不是人人可过）；"
    "③ 敏感字段旁路回读：把响应里命中的身份证号/手机号/证件照 URL 原样贴进 evidence，"
    "并给出 totalRow/可分页量级，证明可批量而非单条。"
    "三组对照必须是同一次真实请求的原始包，不要用推断代替。"
)


def _s(value: Any) -> str:
    return str(value or "")


def finding_blob(finding: Any) -> str:
    evidence = getattr(finding, "evidence", None)
    sample = notes = ""
    if evidence is not None:
        sample = _s(getattr(evidence, "extracted_data_sample", "") or "")
        notes = _s(getattr(evidence, "notes", "") or "")
        if isinstance(evidence, dict):
            sample = _s(evidence.get("extracted_data_sample"))
            notes = _s(evidence.get("notes"))
    return "\n".join([
        _s(getattr(finding, "vuln_type", "")),
        _s(getattr(finding, "title", "")),
        _s(getattr(finding, "target_url", "")),
        _s(getattr(finding, "description", "")),
        _s(getattr(finding, "poc", "")),
        _s(getattr(finding, "raw_request", "")),
        _s(getattr(finding, "raw_response", "")),
        sample,
        notes,
    ])


def is_write_finding(finding: Any) -> bool:
    """未授权/越权类 + **主证据落在写接口**，才进写类闸门。

    2026-11-06 修（v4b 实证：33606 条身份证洞两次被判 3.9 deepen）：
      ① 原实现 `any(marker in blob)`，只要响应 JSON 里有 createTime / updateBy
         这类字段名就判写类 → 修：先剥字段名。
      ② 剥完仍不够：读类洞的描述常写「顺带可上传/可改配置」当危害延伸，文本匹配
         照样误判 → 修：改看**主请求**（raw_request 首行 / poc 的 curl 目标），
         `PUT/PATCH/DELETE` 或 URL 命中写动词才算写类；GET 读接口 + POST 换票
         登录口一律读类，不要求补写证据。
    """
    vuln_type = _s(getattr(finding, "vuln_type", "")).lower()
    if not any(marker in vuln_type for marker in _WRITE_TYPE_MARKERS):
        return False
    method, url = primary_request(finding)
    if method in _WRITE_METHODS:
        return True
    if url and _url_is_write(url):
        return True
    if not url:
        # 拿不到主请求时退回文本动作语义（剥字段名后）
        return has_write_action(finding_blob(finding))
    return False


def is_read_harm(finding: Any) -> bool:
    """危害落在「读」上（未授权/越权读数据、读文件、导出）→ 不该被要求补写类证据。"""
    return not is_write_finding(finding)


def looks_like_write_op(
    title: str = "",
    url: str = "",
    vuln_type: str = "",
    description: str = "",
) -> bool:
    """列表置顶用：标题/URL/类型像写删改即可，不要求已是越权洞。"""
    blob = f"{title}\n{url}\n{vuln_type}\n{description}".lower()
    return any(marker in blob for marker in _WRITE_UI_MARKERS)


def classify_write_proof(finding: Any) -> str:
    if not is_write_finding(finding):
        return KIND_NONE
    text = finding_blob(finding)
    low = text.lower()
    if _has_sentinel(text, low):
        return KIND_SENTINEL
    if _has_authz_diff(text, low):
        return KIND_AUTHZ_DIFF
    if _has_idempotent(text, low):
        return KIND_IDEMPOTENT
    if _has_side_read(text, low):
        return KIND_SIDE_READ
    if _has_zero_effect(low) or any(p.search(text) for p in _WEAK_CLAIM_RE):
        return KIND_WEAK
    return KIND_NONE


def has_strong_write_proof(finding: Any) -> bool:
    return classify_write_proof(finding) in STRONG_KINDS


def weak_write_block_reason(finding: Any) -> str:
    """仅拦截「成功文案 + 零影响、且没有无害证据」的半成品。"""
    if classify_write_proof(finding) != KIND_WEAK:
        return ""
    return (
        "写/删/改接口证据不足：当前只有成功文案或 data:0/对象不存在，"
        "不能证明具备写授权。请改用无害证法，不要删改真实数据。"
        + HARMLESS_PROTOCOL
    )


def should_skip_live_replay(finding: Any, poc: str = "") -> tuple[bool, str]:
    """整体跳过现场复放的判定。

    2026-11-06 收紧：write_delete 不再整体跳过——「认证绕过」类 vuln_type 天然含
    "auth" 子串，worker 在 PoC 里顺带验证删改旁支就把整个【读类危害】洞连坐成
    deepen（v4b 实证：33606 条 PII 泄露洞因 PoC 含删号验证被强制降级）。
    现在复现走逐命令闸门（复现会话对每条命令单独过本函数），写删命令单独拦截，
    读类命令正常复现——安全性不降（红线仍在每条命令上），误杀消失。

    整体跳过只保留真正的破坏性形态：drop/truncate/rm -rf/sqlmap dump。
    """
    blob = f"{poc}\n{finding_blob(finding)}"
    if any(p.search(blob) for p in _UNSAFE_REPLAY_RE):
        return True, "destructive_sql"
    return False, ""


def _has_sentinel(text: str, low: str) -> bool:
    if "src_test_" not in low and "哨兵" not in text and "自建测试" not in text:
        return False
    return _has_side_read(text, low) or bool(re.search(
        r"(新增|创建|insert|create).{0,40}(成功|id|返回)", text, re.I,
    ))


def _has_authz_diff(text: str, low: str) -> bool:
    denied = bool(re.search(r"\b401\b|\b403\b|没有权限|无权|无权限|login required", text, re.I))
    allowed = bool(re.search(r"\b200\b|操作成功|授权通过|affected(?:rows)?\"\s*:\s*[1-9]", text, re.I))
    contrast = any(token in low for token in (
        "未登录", "无cookie", "无 cookie", "不带token", "不带 token", "不带授权",
        "对照", "对比", "登出", "clear=true", "未携带", "匿名",
    ))
    return denied and allowed and contrast


def _has_idempotent(text: str, low: str) -> bool:
    if not any(token in low for token in ("幂等", "写回原值", "原值写回", "同一值", "值未变")):
        return False
    return bool(re.search(
        r"affected(?:rows)?\"\s*:\s*[1-9]|授权通过|操作成功", text, re.I,
    ))


def _has_side_read(text: str, low: str) -> bool:
    return bool(re.search(
        r"(再次查询|删除后查询|修改后查询|旁路|before.{0,12}after|前后对比|状态变化)"
        r".{0,40}(不存在|消失|已删除|已更新|已修改|新值|旧值)",
        text,
        re.I,
    )) or bool(re.search(
        r"(before|after|前后对比|状态变化|修改后查询|删除后查询)",
        low,
    ))


def _has_zero_effect(low: str) -> bool:
    return any(p.search(low) for p in _ZERO_EFFECT_RE)
