"""出站 URL 的 SSRF / 回环校验。

`assert_safe_outbound_url` 仅用于 **AutoHunter 自身携带凭证的配置探测请求**
（如拉取模型商 /models 列表、FOFA base_url 探测）——这类请求会把真实 API Key /
FOFA Key 放进 Authorization/query，一旦 base_url 被篡改指向内网或云元数据，
就会造成密钥外泄 + 内网探测。

Worker/killsweep/report_assistant 主动挖洞的 http_request/run_shell 属于产品语义
（就是要打目标，可能含内网），**不走** `assert_safe_outbound_url`，以免误杀
校园网 / 实验室 RFC1918 目标。

但挖洞请求必须走 `is_loopback_target`：域名若解析到 127.0.0.1/::1，worker 会打到
AutoHunter 自己，产出「未授权访问 / 泄露漏洞报告」之类假洞（Issue #49）。
只拦回环与未指定地址，不拦 10/8、192.168/16。
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import socket
from urllib.parse import urlparse

_ALLOWED_SCHEMES = {"http", "https"}
# 云厂商元数据地址（link-local + 部分厂商特例）。
_METADATA_HOSTS = {
    "169.254.169.254",
    "100.100.100.200",       # 阿里云
    "metadata.google.internal",
    "metadata.tencentyun.com",
}
# Docker 标准宿主网关域名：解析固定指向宿主（192.168.65.254 等），
# 用户在容器里配置的自建 LLM 中转（host.docker.internal:8326 等）走这里。
# 它不是"被篡改指向内网"的攻击面——base_url 写着它就说明管理员自己配的。
# 元数据地址仍在 _METADATA_HOSTS 优先拦截，不可通过本集合绕过。
_ADMIN_GATEWAY_HOSTS = {
    "host.docker.internal",
    "gateway.docker.internal",
}
# env 显式放行的额外主机（SSRF_ALLOW_HOSTS="fofa-proxy.corp.local,10.0.0.2"）
def _env_allow_hosts() -> set[str]:
    raw = os.environ.get("SSRF_ALLOW_HOSTS", "")
    return {h.strip().lower() for h in raw.replace(";", ",").split(",") if h.strip()}


class SsrfBlocked(ValueError):
    """出站地址命中 SSRF 黑名单。"""


def _ip_is_forbidden(ip: ipaddress._BaseAddress) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


# IPv6 特殊用途里**不可路由**的段：命中说明对方 DNS 多配了一条"黑洞"记录，
# 真实流量走的是同一主机的 IPv4。跳过它们不放松安全（这些段物理上打不到内网），
# 否则像 api.inferaiapi.com 这种「公网 A + 2001:2::/48 AAAA」的合法中转站
# 会被整体拦死（实测 is_private=True，Python 把它归进私有集合）。
_UNROUTABLE_V6 = (
    ipaddress.ip_network("2001:2::/48"),    # Benchmarking（RFC 5180）
    ipaddress.ip_network("2001:db8::/32"),  # Documentation（RFC 3849）
    ipaddress.ip_network("100::/64"),       # Discard-Only（RFC 6666）
    ipaddress.ip_network("2001:10::/28"),   # ORCHID（RFC 4843）
    ipaddress.ip_network("2001:20::/28"),   # ORCHIDv2（RFC 7343）
)


def _ip_is_unroutable_special(ip: ipaddress._BaseAddress) -> bool:
    """是否是「存在但不可路由」的 IPv6 特殊段（不构成 SSRF 目标，可直接忽略）。"""
    if getattr(ip, "version", 4) != 6:
        return False
    return any(ip in net for net in _UNROUTABLE_V6)


def assert_safe_outbound_url(url: str, *, allow_extra_hosts: set[str] | None = None) -> str:
    """校验并返回原 URL；不安全时抛 SsrfBlocked。

    allow_extra_hosts：显式放行的 host（如用户在 env 里配置的私有 FOFA 代理域名）。
    """
    raw = str(url or "").strip()
    if not raw:
        raise SsrfBlocked("空 URL")
    try:
        parsed = urlparse(raw)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").strip().lower()
    except ValueError as exc:
        # 畸形方括号 IPv6（如 http://[250:4809:...:b092]）会让 urlparse 在解析期抛
        # ValueError；调用方(settings_service.fetch_models)只捕获 SsrfBlocked，裸
        # ValueError 会一路冒泡打崩配置探测。这里 fail-closed 转成 SsrfBlocked。
        raise SsrfBlocked(f"URL 无法解析（疑似畸形 IPv6）: {raw[:80]}") from exc
    if scheme not in _ALLOWED_SCHEMES:
        raise SsrfBlocked(f"不允许的协议: {scheme or '(空)'}")
    if not host:
        raise SsrfBlocked("URL 缺少主机名")

    extra = {h.strip().lower() for h in (allow_extra_hosts or set()) if h}
    extra |= _ADMIN_GATEWAY_HOSTS | _env_allow_hosts()
    if host in extra:
        return raw

    if host in _METADATA_HOSTS:
        raise SsrfBlocked("目标为云元数据地址，已拦截")

    # 逐个解析出的 IP 校验（含 IPv6、DNS 到内网的情形）。
    # 规则：
    #   · 不可路由的 IPv6 特殊段 → 跳过（对方 DNS 的黑洞记录，不是 SSRF 目标）
    #   · 私有/回环/链路本地/组播 → 记录为危险，任一存在即拦（保持原有红线）
    #   · 至少要有一个可用地址，否则等于连不上，也拦
    from app.urlnorm import safe_port
    port = safe_port(parsed) or (443 if scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise SsrfBlocked(f"主机解析失败: {host}") from exc

    dangerous: list[str] = []
    unroutable: list[str] = []
    usable = 0
    for info in infos:
        sockaddr = info[4]
        ip_str = sockaddr[0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            raise SsrfBlocked(f"无效 IP: {ip_str}")
        if _ip_is_unroutable_special(ip):
            unroutable.append(ip_str)
            continue
        if _ip_is_forbidden(ip):
            dangerous.append(ip_str)
            continue
        usable += 1
    if dangerous:
        raise SsrfBlocked(f"目标解析到私有/保留地址({dangerous[0]})，已拦截")
    if usable == 0:
        raise SsrfBlocked(
            "目标只解析到不可路由地址(%s)，已拦截" % (unroutable[0] if unroutable else "无可用记录"))
    return raw


# ---------------------------------------------------------------------------
# Worker 侧回环拦截（Issue #49）
# 只拦 loopback / unspecified，不拦 RFC1918。DNS 任一结果命中即拦。
# ---------------------------------------------------------------------------

_LOOPBACK_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
})

LOOPBACK_BLOCK_ERROR = "目标指向本机回环地址（127.0.0.1/::1），已拦截"
LOOPBACK_SKIP_REASON = "目标指向本机回环地址（127.0.0.1/::1），自动跳过"

_CMD_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
_CMD_TOOL_LOOPBACK_RE = re.compile(
    r"\b(?:curl|wget|httpie|http|nc|ncat|netcat|ssh|nmap|masscan|ffuf|gobuster|sqlmap)\b"
    r"[^\n]{0,240}(?<![A-Za-z0-9_.-])"
    r"(?:127(?:\.\d+){3}|\[::1\]|::1|localhost(?:\.localdomain)?)"
    r"(?![A-Za-z0-9_.-])",
    re.I,
)


def _ip_is_loopback(ip: ipaddress._BaseAddress) -> bool:
    if ip.is_loopback or ip.is_unspecified:
        return True
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None and (mapped.is_loopback or mapped.is_unspecified):
        return True
    return False


def _parse_ip(text: str) -> ipaddress._BaseAddress | None:
    raw = (text or "").strip().lstrip("[").rstrip("]")
    if not raw:
        return None
    try:
        return ipaddress.ip_address(raw)
    except ValueError:
        return None


def is_loopback_ip(value: str) -> bool:
    """字面 IP 是否为本机回环 / 未指定地址（含 IPv4-mapped IPv6）。"""
    ip = _parse_ip(value)
    return bool(ip and _ip_is_loopback(ip))


def _extract_host(host_or_url: str) -> str:
    from app.urlnorm import safe_hostname

    raw = (host_or_url or "").strip()
    if not raw:
        return ""
    host = safe_hostname(raw)
    if host:
        return host.rstrip(".")
    s = raw.split("/")[0].split("?")[0].split("#")[0]
    if s.startswith("[") and "]" in s:
        return s[1:s.index("]")].rstrip(".")
    if s.count(":") == 1:
        left, right = s.rsplit(":", 1)
        if right.isdigit():
            s = left
    return s.lower().rstrip(".")


def is_loopback_target(host_or_url: str) -> bool:
    """主机或 URL 是否指向本机回环。

    - localhost / 127.0.0.0/8 / ::1 / 0.0.0.0 / ::
    - 域名 DNS 解析到上述任一地址（Issue #49 真实场景）
    - 解析失败返回 False，交给探活处理死链，避免把暂时解析不了的目标误跳过
    """
    host = _extract_host(host_or_url)
    if not host:
        return False
    if host in _LOOPBACK_HOSTNAMES:
        return True
    ip = _parse_ip(host)
    if ip is not None:
        return _ip_is_loopback(ip)
    # collector.refill / 派发跑在 asyncio 事件循环上。这里禁止阻塞 DNS：
    # 字面 127.0.0.1 / localhost 已在上面拦掉（Issue #49 真场景）。
    # 域名解析到回环只在 worker 线程里做（那边没有 running loop）。
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        pass
    else:
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    for info in infos:
        parsed = _parse_ip(info[4][0])
        if parsed is not None and _ip_is_loopback(parsed):
            return True
    return False


def command_hits_loopback(cmd: str) -> bool:
    """shell 命令是否明显在打回环（URL 或 curl/wget 等工具的主机参数）。"""
    text = cmd or ""
    for match in _CMD_URL_RE.finditer(text):
        if is_loopback_target(match.group(0).rstrip(").,;")):
            return True
    return bool(_CMD_TOOL_LOOPBACK_RE.search(text))
