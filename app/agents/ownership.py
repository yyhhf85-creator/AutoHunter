"""资产归属判定：把多来源线索摆在模型面前，由它判断归属单位。

## 为什么需要这个模块（不是"优先级/兜底"规则）

真实事故：某任务的 FOFA 查询是 `org="China Education and Research Network Center"`，
collector 把返回的 org **直接当成学校名**写进 `target.org` / `target.school`——
959 个目标的 school 全被污染成运营商名。worker 照抄进 owner 后，「归属单位」栏
被填成「中国教育和科研计算机网（CERNET）」，而离线反查库明明写着该 IP 段属于
「宝鸡文理学院」。

运营商（CERNET / 教育网 / 网络中心 / 电信 / 联通 / 移动）是**网络提供商**，
不是资产归属单位。归属不能靠字段透传，也不该靠"谁优先谁兜底"的规则，
而是：**把各来源线索一起交给模型，它对冲突做判断并写清依据**（填表的是它）。

## 线索来源

- 离线反查库（`data_static/edu_ip.db` 的 ranges 表，网段级，qqwry/ipshudi 数据）
- FOFA org（可能只是运营商）
- 站点自身证据：.edu.cn 域名、版权页脚、<title>、Server 头、直播水印
- worker 自己写的 owner（作为候选，允许被推翻）

判定结果写回 `finding.owner`（含依据）。
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import time
import sqlite3
from pathlib import Path
from typing import Any, Callable, Optional

_OFFLINE_DB = Path(__file__).resolve().parent.parent / "data_static" / "edu_ip.db"

# 运营商/网络提供商：出现这些词说明"线索给的是网络归属，不是资产归属"
_CARRIER_HINTS = (
    "cernet", "china education and research network", "教育和科研计算机网",
    "教育网", "网络中心", "电信", "联通", "移动", "铁通", "广电", "联通宽带",
)

_SYS = (
    "你是 SRC 报告的资产归属判定员。给你一个目标的全部已知线索，判断它属于哪个单位"
    "（学校/机构），并写清依据。规则：\n"
    "· **禁止使用测绘库的组织字段（FOFA org）作为归属**：教育网场景下它通常就是 "
    "CERNET / 中国教育和科研计算机网这类运营商，只有 cert.subject.org（证书组织字段）才可用。\n"
    "· 归属必须写**具体单位名**（如「宝鸡文理学院」）。CERNET / 中国教育和科研计算机网 / "
    "教育网 / 网络中心 / 电信 / 联通 / 移动 是**网络提供商，不是资产归属单位**，不得作为归属。\n"
    "· 归属线索是**并列**的：离线网段库、xip138、ipshudi、ip138、TLS 证书 O/CN、页面版权页脚、直播水印、"
    "站点标题与 .edu.cn 域名；FOFA org 若只是运营商则忽略。\n"
    "· 站点无校名标识但 IP 段明确属某校教育网 → 归该校并注明「站点本身无校名标识，按 IP 段归属」，"
    "confidence 给 medium；若两类证据都不可靠 → school 写「待确认」并说明缺什么，confidence 给 low。\n"
    "· 只输出 JSON：{\"school\":\"…\",\"province\":\"…\",\"city\":\"…\","
    "\"evidence\":\"一句话依据（引用你采信的那条线索）\",\"confidence\":\"high|medium|low\"}"
)


def _is_carrier(text: str) -> bool:
    low = str(text or "").lower()
    return any(h in low for h in _CARRIER_HINTS)


def offline_range_lookup(ip: str) -> Optional[dict]:
    """离线按 IP 网段反查（学校/省市/运营商）。查不到返回 None。"""
    host = str(ip or "").split(":")[0].strip()
    try:
        n = int(ipaddress.IPv4Address(host))
    except (ValueError, ipaddress.AddressValueError):
        return None
    try:
        if not _OFFLINE_DB.is_file():
            return None
        conn = sqlite3.connect("file:%s?mode=ro" % _OFFLINE_DB, uri=True, timeout=2.0)
        try:
            row = conn.execute(
                "select school, province, city, isp, cidr, source from ranges "
                "where ip_start<=? and ip_end>=? limit 1", (n, n)).fetchone()
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 - 归属判定是增强，不能拖垮提交
        return None
    if not row:
        return None
    return {"school": row[0], "province": row[1], "city": row[2],
            "isp": row[3], "cidr": row[4], "source": row[5]}


def _ip_of(target_url: str) -> str:
    host = ""
    try:
        from urllib.parse import urlparse
        host = urlparse(target_url if "//" in (target_url or "") else "//" + (target_url or "")).hostname or ""
    except Exception:
        return ""
    if not host:
        return ""
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return host
    try:
        return socket.gethostbyname(host)
    except OSError:
        return ""


_IPSHUDI_CACHE: dict[str, dict] = {}
_IPSHUDI_FAIL_AT = 0.0          # 上次失败时间（失败冷却，防把源打到封 IP）
_IPSHUDI_COOLDOWN_SEC = float(os.environ.get("ATTR_SOURCE_COOLDOWN", "300"))
_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")


def ip138_lookup(ip: str) -> dict:
    """ip138 在线反查（与 ipshudi 并列的第一来源）。查不到返回 {}。"""
    host = str(ip or "").split(":")[0].strip()
    if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host or ""):
        return {}
    if host in _IP138_CACHE:
        return _IP138_CACHE[host]
    out: dict = {}
    try:
        from app.tools.edu_ip import _fetch_ip138, _info_from_raw
        raw = _fetch_ip138(host) or {}
        if raw:
            info = _info_from_raw(host, raw)
            if info.get("school"):
                out = {"school": info["school"], "province": info.get("province") or "",
                       "city": info.get("city") or "", "isp": info.get("isp") or "",
                       "source": "ip138"}
    except Exception:  # noqa: BLE001
        out = {}
    _IP138_CACHE[host] = out
    return out


_IP138_CACHE: dict[str, dict] = {}


_XIP138_TMPL = "https://www.xip138.com/iplookup.asp?ip=%s&action=2"
_XIP138_CACHE: dict[str, dict] = {}
_XIP138_FAIL_AT = 0.0
_XIP138_COOLDOWN_SEC = float(os.environ.get("ATTR_SOURCE_COOLDOWN", "300"))


def xip138_lookup(ip: str, timeout: float = 12.0) -> dict:
    """xip138 在线反查（ip138 的备份站，给出**学校级**归属）。

    页面结果区形如：
        iP地址 210.28.168.21
        归属地 中国 江苏 南京 教育网/南京铁道职业技术学院
        运营商 教育网/南京铁道职业技术学院
        路由信息 210.28.0.0/14
    比 ipshudi 还多给路由段，且当前可用性比两站都好（ip138 移动版会 301 到 ipshudi）。
    """
    host = str(ip or "").split(":")[0].strip()
    if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host or ""):
        return {}
    if host in _XIP138_CACHE:
        return _XIP138_CACHE[host]
    global _XIP138_FAIL_AT
    if time.time() - _XIP138_FAIL_AT < _XIP138_COOLDOWN_SEC:
        return {}
    out: dict = {}
    try:
        import urllib.request
        req = urllib.request.Request(
            _XIP138_TMPL % host,
            headers={"User-Agent": _UA, "Referer": "https://www.xip138.com/"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(300000)
        text = ""
        for enc in ("utf-8", "gb18030"):
            try:
                text = raw.decode(enc)
                if "归属地" in text:
                    break
            except Exception:
                continue
        flat = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text))

        def _between(start: str, end: str) -> str:
            m = re.search(r"%s\s*(.{2,140}?)\s*%s" % (start, end), flat)
            return m.group(1).strip() if m else ""

        # 注意：页面导航里也有「归属地查询」字样，直接用「归属地」当锚点会匹配到导航。
        # 用「iP地址 <ip> 归属地」把结果区锚死。
        m_loc = re.search(r"iP地址\s*%s\s*归属地\s*(.{2,140}?)\s*运营商" % re.escape(host), flat)
        loc = m_loc.group(1).strip() if m_loc else _between("归属地", "运营商")
        isp = _between("运营商", "路由信息")
        school = ""
        for cand in (loc, isp):
            mm = re.search(r"(?:教育网|电信|联通|移动|铁通)[/／]([^/／]{2,40})", cand)
            if mm:
                school = mm.group(1).strip()
                break
        prov = city = ""
        # xip138 的归属地是「中国 江苏 南京 教育网/学校」——省市**不带**省/市后缀，
        # 去掉"中国"后前两个 token 分别是省、市（直辖市则为「北京 北京」）。
        _parts = [p for p in re.split(r"[\s\u3000]+", re.sub(r"^中国\s*", "", loc))
                  if p and "/" not in p and "／" not in p]
        if _parts:
            prov = _parts[0]
        if len(_parts) > 1:
            city = _parts[1]
        if school:
            out = {"school": school, "province": prov, "city": city,
                   "isp": isp, "source": "xip138"}
    except Exception:  # noqa: BLE001 - 在线源失败不影响判定主流程
        out = {}
    if not out:
        _XIP138_FAIL_AT = time.time()
    _XIP138_CACHE[host] = out
    return out


def ipshudi_lookup(ip: str, timeout: float = 8.0) -> dict:
    """ipshudi 在线反查（离线库及 ip138 都查不到时的补充源）。

    页面结构：<td class="th">归属地</td><td><span>中国 广东省 广州市</span>
              <td class="th">运营商</td><td><span>教育网</span>
              <td class="th">标记</td><td><span>广州体育学院</span>   ← 这个就是归属单位
    实测价值：219.222.48.219 在离线库无记录、ip138 连不上、APNIC RDAP 只给
    「CERNET Guangzhou Regional Network」，只有 ipshudi 给出「广州体育学院」。
    返回 {school, province, city, isp, source}；查不到返回 {}（带 5 分钟进程内缓存）。
    """
    host = str(ip or "").split(":")[0].strip()
    if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host or ""):
        return {}
    if host in _IPSHUDI_CACHE:
        return _IPSHUDI_CACHE[host]
    global _IPSHUDI_FAIL_AT
    if time.time() - _IPSHUDI_FAIL_AT < _IPSHUDI_COOLDOWN_SEC:
        return {}
    out: dict = {}
    try:
        import urllib.request
        req = urllib.request.Request(
            "https://www.ipshudi.com/%s.htm" % host, headers={"User-Agent": _UA})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            html = resp.read(300000).decode("utf-8", "replace")

        def _field(label: str) -> str:
            m = re.search(
                r'<td class="th">%s</td>\s*<td>(?:\s*<a[^>]*>)?\s*<span>([^<]{1,80})</span>' % label,
                html)
            return m.group(1).strip() if m else ""

        loc, isp, mark = _field("归属地"), _field("运营商"), _field("标记")
        prov = city = ""
        for part in re.split(r"[\s　]+", loc.replace("中国", "")):
            if not part:
                continue
            if not prov and (part.endswith("省") or part.endswith("自治区")
                             or part.endswith("特别行政区") or part in ("北京市", "上海市", "天津市", "重庆市")):
                prov = part
            elif not city and (part.endswith("市") or part.endswith("自治州") or part.endswith("地区")
                               or part.endswith("盟")):
                city = part
        if mark:
            out = {"school": mark, "province": prov, "city": city, "isp": isp, "source": "ipshudi"}
    except Exception:  # noqa: BLE001 - 在线源失败不影响判定主流程
        out = {}
    if not out:
        _IPSHUDI_FAIL_AT = time.time()
    _IPSHUDI_CACHE[host] = out
    return out


def collect_candidates(finding: Any, target_meta: Optional[dict] = None,
                       extra_text: str = "") -> dict:
    """汇总所有归属线索（供模型判断）。"""
    target_url = str(getattr(finding, "target_url", "") or "")
    ip = _ip_of(target_url)
    blob = "\n".join([
        str(getattr(finding, "description", "") or ""),
        str(getattr(finding, "raw_response", "") or "")[:12000],
        str(getattr(finding, "raw_request", "") or "")[:2000],
        extra_text or "",
    ])
    meta = target_meta or {}
    offline = offline_range_lookup(ip) if ip else None
    # 在线反查：ip138 与 ipshudi **并列**（用户要求：一个不能用、另一个能用也行）。
    # 两者给出的归属等效，谁先成功用谁。
    online = {}
    if ip and not (offline or {}).get("school"):
        # 三源并列，按当前可用性排序：xip138（学校级、当前最稳）→ ipshudi → ip138
        online = xip138_lookup(ip) or ipshudi_lookup(ip) or ip138_lookup(ip)
    # TLS 证书链：域名→IP→证书 O 字段，是**最硬**的归属证据（OV 证书由 CA 核验过组织名），
    # 而且封不掉。实测靠它纠正过一次真实误判：libs.njtc.edu.cn 被当成"南京铁道职业技术学院"，
    # 证书 O=内江师范学院才对（南京铁道是 njrts.edu.cn）。
    cert: dict = {}
    try:
        from app.tools import attr_evidence as _ae
        dom = _ae.pick_domain(finding)
        if dom:
            cert = _ae.run_cert_chain(dom)
    except Exception:  # noqa: BLE001
        cert = {}
    domains = sorted(set(re.findall(r"([A-Za-z0-9.-]+\.edu\.cn)", blob)))[:6]
    copyrights = re.findall(r"(?:版权|Copyright|©)[^\n]{0,70}", blob)[:3]
    titles = re.findall(r"<title>([^<]{0,90})</title>", blob)[:2]
    servers = re.findall(r"(?:Server|ServerName|X-Powered-By)\s*[:=]\s*([^\s<\n]{0,40})", blob)[:4]
    current_owner = str(getattr(finding, "owner", "") or "")
    return {
        "target_url": target_url,
        "ip": ip,
        "offline_ip_range_lookup": offline,
        "online_ip_lookup_ipshudi": online,
        "tls_cert": ({"domain": cert.get("domain") or "", "ip": cert.get("ip") or "",
                      "subject": cert.get("subject") or "", "org": cert.get("org") or "",
                      "note": "证书 O 字段=组织名。与 IP 库、xip138 等同为并列归属依据：任一源给出单位名即可认定归属，无需全部命中"}
                     if cert else {}),
        # FOFA org 不进候选：它是测绘库的组织字段（教育网场景下就是 CERNET 这类运营商），
        # 曾经导致 959 个目标的归属被污染成「中国教育和科研计算机网」。
        # 这里只保留它是否「像运营商」这个布尔信号，供模型判断时排除用。
        "fofa_org_is_carrier_only": _is_carrier(str(meta.get("org") or "")),
        "target_school_field_current": str(meta.get("school") or ""),
        "worker_owner_text": current_owner[:400],
        "worker_owner_looks_like_carrier": _is_carrier(current_owner),
        "edu_cn_domains_in_evidence": domains,
        "copyright_lines": copyrights,
        "page_title_hint": titles,
        "server_hint": servers,
    }


def judge(candidates: dict, llm: Any, *, max_tokens: int = 300) -> dict:
    """让模型判归属。返回 {school, province, city, evidence, confidence}；失败返回 {}。"""
    try:
        msg = llm.chat(
            [{"role": "system", "content": _SYS},
             {"role": "user", "content": json.dumps(candidates, ensure_ascii=False)}],
            max_tokens=max_tokens,
        )
        text = str(getattr(msg, "content", "") or "").strip()
        m = re.search(r"\{.*\}", text, re.S)
        data = json.loads(m.group(0)) if m else {}
        if not isinstance(data, dict) or not str(data.get("school") or "").strip():
            return {}
        school = str(data.get("school")).strip()
        # 模型偶尔仍会返回运营商名：直接当判定失败，避免把错误写进报告
        if _is_carrier(school) and not re.search(r"大学|学院|学校|中学|小学|研究院", school):
            return {}
        return {
            "school": school,
            "province": str(data.get("province") or "").strip(),
            "city": str(data.get("city") or "").strip(),
            "evidence": str(data.get("evidence") or "").strip()[:400],
            "confidence": str(data.get("confidence") or "medium").strip().lower(),
        }
    except Exception:  # noqa: BLE001 - LLM 挂了不能影响提交
        return {}


def _short_name(school: str) -> str:
    """学校简称：去掉「大学/学院/学校」后缀，用于判断标题里是否已经出现主体。"""
    s = re.sub(r"(大学|学院|学校|中学|小学|研究院|医院)$", "", str(school or "").strip())
    return s or str(school or "").strip()


def _ensure_title_subject(finding: Any, school: str, *, limit: int = 60) -> bool:
    """标题里没有归属主体就补上：`X 存在 …`。返回是否改过。

    用户要求：「宝鸡文理学院存在Emby 媒体服务器管理员弱口令导致未授权访问」。
    worker 常只写组件名（Emby / Purslane Notes / Open WebUI），审核员第一眼看不到「这是谁的系统」。
    """
    school = str(school or "").strip()
    if not school:
        return False
    title = str(getattr(finding, "title", "") or "").strip()
    if not title:
        return False
    short = _short_name(school)
    if school in title or (short and len(short) >= 2 and short in title):
        return False
    # 原标题以"存在/发生/可"开头时不要再叠一个"存在"
    if title.startswith(("存在", "发生")):
        new_title = school + title
    else:
        new_title = "%s存在%s" % (school, title)
    if len(new_title) > limit:
        new_title = new_title[: limit - 1] + "…"
    try:
        setattr(finding, "title", new_title)
    except Exception:  # noqa: BLE001
        return False
    return True


def judge_and_apply(finding: Any, llm: Any, *, target_meta: Optional[dict] = None,
                    extra_text: str = "",
                    emit: Optional[Callable[..., None]] = None) -> dict:
    """判归属并写回 finding.owner（含判定依据）。

    返回判定结果（空 dict 表示没判出/失败，保持原值）。
    """
    def _emit(kind: str, **kw) -> None:
        if emit:
            try:
                emit(kind, **kw)
            except Exception:
                pass

    cands = collect_candidates(finding, target_meta, extra_text)
    if not cands.get("ip") and not cands.get("edu_cn_domains_in_evidence") \
            and not cands.get("offline_ip_range_lookup"):
        return {}
    verdict = judge(cands, llm)
    if not verdict:
        _emit("ownership_judge_failed", title=str(getattr(finding, "title", ""))[:80])
        return {}

    school = verdict["school"]
    if school in ("待确认", "未知", "无法确认") or verdict.get("confidence") == "low" and "待确认" in school:
        owner_text = "待确认（依据：%s）" % (verdict.get("evidence") or "多来源线索冲突，无法判定归属")
        setattr(finding, "owner", owner_text[:300])
        _emit("ownership_unknown", title=str(getattr(finding, "title", ""))[:80],
              evidence=verdict.get("evidence", "")[:160])
        return verdict

    prev_owner = str(getattr(finding, "owner", "") or "")
    new_owner = "%s（依据：%s）" % (school, verdict.get("evidence") or "多来源线索综合判断")
    setattr(finding, "owner", new_owner[:300])

    # 标题必须带主体（用户明确要求：「宝鸡文理学院存在Emby 媒体服务器…」）。
    # prompt 里已经要求 worker 写，但它经常只写组件名 → 这里按判定出的归属兜底补齐。
    _ensure_title_subject(finding, school)

    if prev_owner and prev_owner != new_owner:
        _emit("ownership_corrected", title=str(getattr(finding, "title", ""))[:80],
              before=prev_owner[:120], after=school, confidence=verdict.get("confidence"))
    return verdict
