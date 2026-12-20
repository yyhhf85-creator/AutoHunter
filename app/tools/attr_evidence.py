"""归属证据：用「证书链」代替第三方 IP 库，作为归属截图的常规来源。

## 为什么

原来归属截图只能靠 ipshudi / ip138 的「标记」字段——两个站同一后端
（h.ip138.com 的 /ip/ 会 301 到 www.ipshudi.com），批量补图时密集请求把出口 IP
封了，之后所有归属图全废；而且那两张网页截图的说服力也弱：审核要的是
「这个资产凭什么是这所学校的」。

证书链证的是同一件事，但强度高一个量级，且**封不掉**：

    getent hosts csab.zju.edu.cn            → 210.32.15.119   （域名 ↔ IP 绑定）
    openssl x509 -noout -subject -nameopt utf8
                                            → O=浙江大学, CN=*.zju.edu.cn（证书归谁）

一条命令同时回答"域名是不是这个 IP"和"这个 IP 的证书写的是谁"。
```
        域名 ──DNS──▶ IP ──TLS──▶ 证书 O 字段（组织名，OV 证书由 CA 核验过）
```

## 用法

    dom = pick_domain(finding)          # 从 raw_request/raw_response/description 里找 .edu.cn
    cmd = cert_chain_cmd(dom)           # 可直接拿去真跑取证
    school = cert_chain_school(dom)     # 解析证书 O 字段（拿到学校名）

拿不到（无域名 / 无 443 / 自签 / 无 O 字段）就返回空，调用方回退 IP 库那条路。
"""
from __future__ import annotations

import re
import shutil
import subprocess
from typing import Any

# .edu.cn 域名；允许 - . 与多级
_DOMAIN_RE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+edu\.cn)\b", re.I)

_OPENSSL = shutil.which("openssl") or "openssl"


def pick_domain(finding: Any) -> str:
    """从 finding 的各种文本里挑一个最像"主站"的 .edu.cn 域名。

    优先级：target_url 自带 > raw_request 的 Host > raw_response/description 里出现次数最多的。
    """
    from urllib.parse import urlparse

    url = str(getattr(finding, "target_url", "") or "")
    try:
        host = (urlparse(url if "//" in url else "//" + url).hostname or "").lower()
        if host.endswith(".edu.cn"):
            return host
    except Exception:
        pass

    text = "\n".join([
        str(getattr(finding, "raw_request", "") or "")[:4000],
        str(getattr(finding, "raw_response", "") or "")[:8000],
        str(getattr(finding, "description", "") or ""),
        str(getattr(finding, "affected_scope", "") or ""),
        url,
    ])
    counts: dict[str, int] = {}
    for m in _DOMAIN_RE.finditer(text):
        d = m.group(1).lower()
        counts[d] = counts.get(d, 0) + 1
    if not counts:
        return ""
    # 出现次数多的优先；同票取名字短的（主站通常更短）
    return sorted(counts.items(), key=lambda kv: (-kv[1], len(kv[0])))[0][0]


def cert_chain_cmd(domain: str) -> str:
    """一条能同时证明「域名→IP」与「证书 O=学校」的命令（可直接执行取证）。"""
    d = str(domain or "").strip()
    if not d:
        return ""
    # 注意：取证命令会被逐条复制执行，这里只用 ; 与管道
    return ('getent hosts %s; echo | openssl s_client -connect %s:443 -servername %s '
            '2>/dev/null | openssl x509 -noout -subject -nameopt utf8' % (d, d, d))


def run_cert_chain(domain: str, timeout: float = 25.0) -> dict:
    """本地真跑一遍证书链，返回 {ok, ip, subject, org, cmd, raw}。"""
    d = str(domain or "").strip()
    out: dict = {"ok": False, "ip": "", "subject": "", "org": "", "cmd": cert_chain_cmd(d), "raw": ""}
    if not d:
        return out
    try:
        g = subprocess.run(["getent", "hosts", d], capture_output=True, text=True, timeout=timeout)
        ip = ""
        for line in (g.stdout or "").splitlines():
            parts = line.split()
            if parts:
                ip = parts[0]
                break
        out["ip"] = ip
    except Exception:
        ip = ""

    try:
        # s_client 需要从 stdin 收 EOF 才会输出证书，用 communicate 一次性喂完再读 stdout
        p1 = subprocess.Popen([_OPENSSL, "s_client", "-connect", "%s:443" % d, "-servername", d],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL)
        sclient_out, _ = p1.communicate(input=b"", timeout=timeout)
        p2 = subprocess.run([_OPENSSL, "x509", "-noout", "-subject", "-nameopt", "utf8"],
                            input=sclient_out or b"", capture_output=True, timeout=timeout)
        subj = (p2.stdout or b"").decode("utf-8", "replace").strip()
    except Exception:
        subj = ""
    out["subject"] = subj
    out["raw"] = "%s\n%s" % (out["ip"], subj)
    if subj:
        m = re.search(r"O\s*=\s*([^,]+)", subj)
        if m:
            org = m.group(1).strip().strip('"')
            # 中文组织名才算学校；纯英文缩写（如 TrustAsia）跳过
            if re.search(r"[\u4e00-\u9fa5]", org):
                out["org"] = org
        out["ok"] = bool(out["org"] or ".edu.cn" in subj.lower())
    return out


def cert_chain_school(domain: str) -> str:
    """只要学校名，拿不到返回 ""。"""
    return run_cert_chain(domain).get("org") or ""
