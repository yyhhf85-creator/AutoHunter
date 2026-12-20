"""站点画像 + 两轮静态快测（只读、低噪音、严格签名确认）。

设计目标（对应需求）：
1. 低评分资产必须严谨：只有「确定纯静态、且把可能存在的漏洞点都测过且全部无命中」才淘汰。
2. 静态快测固定两轮：
   - Round 1 页面与资源测绘：首页 HTML、表单/密码框/登录线索/框架指纹/注释/内联密钥、
     robots.txt / sitemap.xml、最多 3 个同源 JS 的接口路径/密钥/sourceMappingURL。
   - Round 2 潜在漏洞点探测：固定少量高价值路径（敏感文件泄露、配置泄露、备份/数据库、
     API 文档/组件暴露、后台/登录入口、source map、CORS 配置），每个点都做特征签名确认，
     绝不因「返回 200」就误报（SPA catch-all / 软 404 全部过滤）。
3. 三态结论：
   - surface    ：发现真实暴露命中，或存在交互面/接口/动态特征/入口 → 交给评分分流（hot/standard）
   - pure_static：两轮完整执行、零命中、无表单/登录/接口/密钥/动态特征 → 才允许淘汰
   - uncertain  ：探测受阻（超时/5xx/403/429/挑战页/JS 拉取失败/预算耗尽）或 SPA 无法确认后端
                  → 待审计（不淘汰、不自动复测）
"""
from __future__ import annotations

import os
import re
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx

from app.http_defaults import BROWSER_HEADERS, lenient_ssl_context
from app.recon import fingerprints

_STATIC_BUDGET = float(os.environ.get("RECON_STATIC_PROBE_BUDGET", "20.0"))
_STATIC_TIMEOUT = float(os.environ.get("RECON_STATIC_PROBE_TIMEOUT", "6.0"))
_MAX_BODY = int(os.environ.get("RECON_STATIC_MAX_BODY", "250000"))
_MAX_JS = int(os.environ.get("RECON_STATIC_MAX_JS", "3"))
_MAX_JS_TRY = int(os.environ.get("RECON_STATIC_MAX_JS_TRY", "8"))
_MAX_JS_BYTES = int(os.environ.get("RECON_STATIC_MAX_JS_BYTES", "1500000"))

# ── 正则 ───────────────────────────────────────────────────────
_API_PATH_RE = re.compile(
    r"""(?P<q>["'`])(?P<path>/(?:api|prod-api|admin-api|dev-api|rest|service|system|auth|oauth|user|users|"""
    r"""upload|file|download|export|import|swagger|v2/api-docs|v3/api-docs|actuator|druid|nacos|"""
    r"""graphql|ws|websocket|socket\.io|knife4j|doc\.html|tduck-api|jeecg-boot|blade|sso|cas|login|"""
    r"""logout|register|admin|manage|console|captcha|config|gateway)[A-Za-z0-9_./?=&:%@-]{0,160})(?P=q)""",
    re.I,
)
_LOOSE_PATH_RE = re.compile(
    r"""(?:src|href|action|url)\s*=\s*["'](/(?:api|prod-api|admin-api|rest|service|login|admin|manage|swagger|actuator)[^"'\s]{0,140})["']""",
    re.I,
)
_LOGIN_RE = re.compile(r"(登录|登陆|sign\s*in|log\s*in|login|统一身份认证|统一认证|cas|sso)", re.I)
_CMS_DYNAMIC_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("ruoyi", ("ruoyi", "若依", "prod-api", "captchaimage")),
    ("jeecg", ("jeecg", "jeecg-boot")),
    ("blade", ("blade-auth", "bladex")),
    ("swagger", ("swagger-ui", "swagger-resources", "knife4j", "/v2/api-docs", "/v3/api-docs")),
    ("thinkphp", ("thinkphp", "index.php?s=")),
    ("wordpress", ("wp-content", "wp-includes", "wp-json")),
    ("discuz", ("discuz", "forum.php", "static/image/common")),
    ("网站群CMS", ("集约化网站群", "网站群内容管理", "zbcms", "博杉", "博达网站群", "苏迪网站群")),
    ("phpcms", ("phpcms", "statics/css")),
)
_SPA_MARKERS = ("__webpack", "webpackjsonp", "/assets/index-", r"vue(\.min)?\.js", r"react(\.min)?\.js",
                "__vue__", "reactdom", "__next", "vite", "/static/js/app.",
                "create-react-app", "/static/js/main", "/static/js/bundle",
                "chunk-vendors", "/static/js/index.", "static/js/chunk", "id=app", "id=\"app\"")
_SESSION_COOKIE_NAMES = ("jsessionid", "phpsessid", "asp.net_sessionid", "connect.sid",
                         "laravel_session", "ci_session", "yii_session", "symfony")
_DYNAMIC_SERVER_HINTS = ("php", "asp.net", "jsp", "tomcat", "jetty", "express", "django", "flask",
                         "spring", "werkzeug", "rails", "next.js", "nuxt")

# 疑似密钥/凭据（只记录类型与脱敏片段，不落完整值）
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}")),
    ("generic_secret", re.compile(
        r"""(?i)\b(api[_-]?key|apikey|secret[_-]?key|access[_-]?key|client[_-]?secret|app[_-]?secret|"""
        r"""password|passwd|pwd|access[_-]?token|auth[_-]?token|private[_-]?token|token)\b\s*[:=]\s*"""
        r"""["']([^"'\s]{6,120})["']""")),
)
_SECRET_PLACEHOLDER_RE = re.compile(r"(?i)^(x{3,}|\*{3,}|your|example|sample|changeme|placeholder|test|null|undefined|none|true|false|\[.*\]|<.*>|\$\{.*\})")

# ── Round 2 检查项定义 ────────────────────────────────────────
# kind: sig_text（文本签名） / sig_binary（文件头/类型） / svn
_ROUND2_CHECKS: tuple[dict, ...] = (
    {"path": "/.git/config", "key": "git_leak", "label": "Git 仓库配置泄露", "kind": "sig_text",
     "sigs": ("[core]", "repositoryformatversion"), "limit": 64000},
    {"path": "/.env", "key": "env_leak", "label": "环境变量/配置泄露(.env)", "kind": "sig_text",
     "sigs": ("APP_KEY", "DB_PASSWORD", "DB_HOST", "DB_DATABASE", "SECRET_KEY", "MYSQL_PASSWORD",
              "REDIS_PASSWORD", "AWS_ACCESS_KEY", "APP_SECRET"), "limit": 64000, "must_not_html": True},
    {"path": "/.svn/entries", "key": "svn_leak", "label": "SVN 仓库残留泄露", "kind": "svn", "limit": 32000},
    {"path": "/backup.zip", "key": "backup_leak", "label": "备份压缩包可下载", "kind": "sig_binary",
     "magic": (b"PK\x03\x04",), "limit": 2048},
    {"path": "/www.zip", "key": "backup_leak", "label": "备份压缩包可下载", "kind": "sig_binary",
     "magic": (b"PK\x03\x04",), "limit": 2048},
    {"path": "/web.zip", "key": "backup_leak", "label": "备份压缩包可下载", "kind": "sig_binary",
     "magic": (b"PK\x03\x04",), "limit": 2048},
    {"path": "/db.sql", "key": "sql_leak", "label": "数据库备份可下载", "kind": "sig_text",
     "sigs": ("INSERT INTO", "CREATE TABLE", "DROP TABLE", "-- MySQL dump", "-- PostgreSQL"), "limit": 64000},
    {"path": "/backup.sql", "key": "sql_leak", "label": "数据库备份可下载", "kind": "sig_text",
     "sigs": ("INSERT INTO", "CREATE TABLE", "DROP TABLE", "-- MySQL dump", "-- PostgreSQL"), "limit": 64000},
    {"path": "/config.js", "key": "config_leak", "label": "前端配置文件暴露", "kind": "sig_text",
     "sigs": ("baseURL", "apiURL", "apiUrl", "VUE_APP", "window.__CONFIG", "window.__config", "API_BASE", "BASE_URL"),
     "limit": 64000},
    {"path": "/appconfig.js", "key": "config_leak", "label": "前端配置文件暴露", "kind": "sig_text",
     "sigs": ("baseURL", "apiURL", "apiUrl", "VUE_APP", "window.__CONFIG", "window.__config", "API_BASE", "BASE_URL"),
     "limit": 64000},
    {"path": "/swagger-ui.html", "key": "api_docs", "label": "Swagger/OpenAPI 文档暴露", "kind": "sig_text",
     "sigs": ("swagger", "Swagger UI"), "limit": 64000, "must_not_html": False},
    {"path": "/v2/api-docs", "key": "api_docs", "label": "Swagger/OpenAPI 文档暴露", "kind": "sig_text",
     "sigs": ('"swagger"', '"paths"', '"openapi"'), "limit": 64000},
    {"path": "/v3/api-docs", "key": "api_docs", "label": "Swagger/OpenAPI 文档暴露", "kind": "sig_text",
     "sigs": ('"openapi"', '"paths"'), "limit": 64000},
    {"path": "/actuator", "key": "actuator", "label": "Spring Actuator 暴露", "kind": "sig_text",
     "sigs": ("_links", "/actuator/"), "limit": 64000},
    {"path": "/actuator/env", "key": "actuator_env", "label": "Spring Actuator env 泄露", "kind": "sig_text",
     "sigs": ("activeProfiles", "propertySources", "systemProperties"), "limit": 64000},
    {"path": "/druid/index.html", "key": "druid", "label": "Druid 监控台暴露", "kind": "sig_text",
     "sigs": ("Druid Stat", "druid-version"), "limit": 64000},
    {"path": "/nacos/", "key": "nacos", "label": "Nacos 控制台暴露", "kind": "sig_text",
     "sigs": ("Nacos", "console-ui"), "limit": 64000},
    {"path": "/server-status", "key": "server_status", "label": "Apache Server Status 暴露", "kind": "sig_text",
     "sigs": ("Apache Server Status", "Server uptime"), "limit": 64000},
    {"path": "/phpinfo.php", "key": "phpinfo", "label": "phpinfo 信息泄露", "kind": "sig_text",
     "sigs": ("phpinfo()", "PHP Version"), "limit": 64000},
    {"path": "/server-info", "key": "server_info", "label": "Apache server-info 暴露", "kind": "sig_text",
     "sigs": ("Apache Server Information",), "limit": 64000},
)

# 入口存在性检查（不是漏洞命中，但属于攻击面线索 → 不淘汰）
_ENTRY_CHECKS = ("/admin/", "/login", "/admin/login")

# 从已淘汰静态页发现「跳转到其他网站」的线索：外链 / meta refresh / JS 跳转 / 302 目标
_JUMP_NOISE_SUFFIXES = (
    "beian.gov.cn", "beian.miit.gov.cn", "miit.gov.cn", "icp.gov.cn", "w3.org", "schema.org",
    "qq.com", "weixin.qq.com", "weibo.com", "baidu.com", "google.com", "gstatic.com", "bing.com",
    "so.com", "360.cn", "taobao.com", "alipay.com", "jquery.com", "jsdelivr.net", "unpkg.com",
    "bootcdn.net", "cloudflare.com", "amap.com", "github.com", "gitee.com", "youtube.com",
    "facebook.com", "twitter.com",
)
_JUMP_SKIP_EXT_RE = re.compile(
    r"\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map|pdf|docx?|xlsx?|pptx?|zip|rar|apk|exe|mp4|mp3)(?:$|[?#])",
    re.I,
)
_JS_LOCATION_RES = (
    re.compile(r"location\.href\s*=\s*[\"']([^\"']+)[\"']", re.I),
    re.compile(r"location\.replace\(\s*[\"']([^\"']+)[\"']\s*\)", re.I),
    re.compile(r"location\s*=\s*[\"']([^\"']+)[\"']", re.I),
    re.compile(r"window\.open\(\s*[\"']([^\"']+)[\"']", re.I),
)
_MAX_JUMP_CANDIDATES = int(os.environ.get("RECON_MAX_JUMP_CANDIDATES", "15"))

# 只匹配真正的 WAF/验证码拦截页，避免误伤正常登录页（含「验证码」输入框）或 SPA 壳。
_CHALLENGE_MARKERS = (
    "cf-challenge", "cf-browser-verification", "just a moment", "checking your browser",
    "attention required", "request blocked", "access denied", "ddos-guard", "challenge-platform",
    "enable javascript and cookies", "please enable javascript", "请开启javascript",
    "请开启 javascript", "人机验证", "安全验证", "security check",
)
_SPA_SHELL_RE = re.compile(
    r'<div[^>]+id\s*=\s*["\']?(?:root|app|__next|__nuxt|main)["\']?(?=[\s/>])', re.I
)


def _looks_like_spa_shell(low_body: str) -> bool:
    """判断首页是否是 SPA 壳（React/Vue/Next 等），避免把 noscript 提示当成挑战页。"""
    if _SPA_SHELL_RE.search(low_body or ""):
        return True
    return any(m in (low_body or "") for m in (
        "create-react-app", "data-reactroot", "__next_data__", "__nuxt__", "ng-version",
    ))


class _HTMLScan(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self._in_title = False
        self._in_script = False
        self._script_buf: list[str] = []
        self._script_src = ""
        self.forms = 0
        self.password_inputs = 0
        self.hidden_inputs = 0
        self.scripts: list[str] = []
        self.inline_scripts: list[str] = []
        self.links: list[str] = []
        self.iframes: list[str] = []
        self.comments: list[str] = []
        self.generator = ""
        self.html_id_app = False
        self.anchor_hrefs: list[str] = []
        self.meta_refresh_url = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attrs_d = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "title":
            self._in_title = True
        elif t == "form":
            self.forms += 1
            if attrs_d.get("action"):
                self.links.append(attrs_d["action"])
        elif t == "input":
            itype = attrs_d.get("type", "").lower()
            if itype == "password":
                self.password_inputs += 1
            elif itype == "hidden":
                self.hidden_inputs += 1
        elif t == "script":
            if attrs_d.get("src"):
                self.scripts.append(attrs_d["src"])
            else:
                self._in_script = True
                self._script_buf = []
        elif t == "a":
            if attrs_d.get("href"):
                self.links.append(attrs_d["href"])
                self.anchor_hrefs.append(attrs_d["href"])
        elif t in ("link", "area"):
            if attrs_d.get("href"):
                self.links.append(attrs_d["href"])
        elif t == "iframe":
            if attrs_d.get("src"):
                self.iframes.append(attrs_d["src"])
        elif t == "meta":
            if attrs_d.get("name", "").lower() == "generator":
                self.generator = attrs_d.get("content", "")[:120]
            if attrs_d.get("http-equiv", "").lower() == "refresh":
                m_ref = re.search(r"url\s*=\s*['\"]?([^'\";\s]+)", attrs_d.get("content", ""), re.I)
                if m_ref and not self.meta_refresh_url:
                    self.meta_refresh_url = m_ref.group(1).strip()
        if attrs_d.get("id", "").lower() in ("app", "root") and t == "div":
            self.html_id_app = True

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "script" and self._in_script:
            self._in_script = False
            text = "".join(self._script_buf).strip()
            if text:
                self.inline_scripts.append(text[:100000])
            self._script_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_title and data:
            self.title_parts.append(data.strip())
        if self._in_script and data:
            self._script_buf.append(data)

    def handle_comment(self, data: str) -> None:
        text = (data or "").strip()
        if text and len(self.comments) < 20:
            self.comments.append(text[:300])

    @property
    def title(self) -> str:
        return " ".join(x for x in self.title_parts if x).strip()[:200]


def _extract_paths(text: str) -> list[str]:
    """从 HTML/JS 文本中抽取明确写死的接口路径（去重、限量）。"""
    out: list[str] = []
    seen: set[str] = set()
    for rx in (_API_PATH_RE, _LOOSE_PATH_RE):
        for m in rx.finditer(text or ""):
            p = (m.groupdict().get("path") if "path" in m.groupdict() else None) or m.group(0)
            if not p:
                continue
            p = p.split("?")[0].rstrip("/") if len(p) > 1 else p
            if not p.startswith("/") or len(p) < 3 or len(p) > 160:
                continue
            low = p.lower()
            if low.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2", ".ttf", ".map")):
                continue
            if p not in seen:
                seen.add(p)
                out.append(p)
            if len(out) >= 40:
                return out
    return out


def _mask_secret_sample(s: str) -> str:
    s = s.strip()
    if len(s) <= 6:
        return "***"
    return f"{s[:4]}***{s[-2:]}"


def _scan_secrets(text: str, source: str, out: list[dict], seen: set[str]) -> None:
    if not text:
        return
    for name, rx in _SECRET_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(m.lastindex or 0) if m.lastindex else m.group(0)
            val = str(val or "")
            if not val or _SECRET_PLACEHOLDER_RE.match(val.strip()):
                continue
            if len(val) < 6:
                continue
            key = f"{name}:{val}"
            if key in seen:
                continue
            seen.add(key)
            out.append({"type": name, "source": source, "sample": _mask_secret_sample(val)})
            if len(out) >= 12:
                return


def _fetch_limited(client: httpx.Client, url: str, *, headers: dict | None = None,
                   limit: int = 65536, timeout: float | None = None,
                   follow_redirects: bool = False) -> dict:
    """流式 GET，最多读取 limit 字节，避免大文件/无限流拖垮探测。"""
    t = timeout if timeout is not None else _STATIC_TIMEOUT
    try:
        with client.stream("GET", url, headers=headers or {}, timeout=t,
                           follow_redirects=follow_redirects) as resp:
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_bytes():
                if not chunk:
                    continue
                chunks.append(chunk)
                total += len(chunk)
                if total >= limit:
                    break
            raw = b"".join(chunks)[:limit]
            return {
                "status": resp.status_code,
                "headers": {k.lower(): v for k, v in resp.headers.items()},
                "url": str(resp.url),
                "raw": raw,
                "truncated": total >= limit,
                "error": "",
            }
    except Exception as exc:  # noqa: BLE001
        return {"status": 0, "headers": {}, "url": url, "raw": b"", "truncated": False,
                "error": f"{type(exc).__name__}: {str(exc)[:160]}"}


def _decode(raw: bytes, content_type: str = "") -> str:
    charset = "utf-8"
    m = re.search(r"charset=([\w-]+)", content_type or "", re.I)
    if m:
        charset = m.group(1)
    try:
        return raw.decode(charset, errors="replace")
    except Exception:
        return raw.decode("utf-8", errors="replace")


def _norm_js_url(base: str, src: str) -> str:
    try:
        full = urljoin(base + "/", (src or "").strip())
        return full.split("#")[0]
    except Exception:
        return ""


def _same_host(a: str, b: str) -> bool:
    try:
        return urlparse(a).netloc.lower() == urlparse(b).netloc.lower()
    except Exception:
        return False


def _is_spa_marker(text: str) -> bool:
    low = (text or "").lower()
    return any(m in low for m in _SPA_MARKERS)


def _detect_frameworks(text: str) -> list[str]:
    low = (text or "").lower()
    found = []
    for name, markers in _CMS_DYNAMIC_MARKERS:
        if any(m in low for m in markers):
            found.append(name)
    return found


def _cache_bust(url: str) -> str:
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}_ah_probe={int(time.time())}"


def _netloc_skip(netloc: str) -> bool:
    low = (netloc or "").lower()
    return any(low == suf or low.endswith("." + suf) for suf in _JUMP_NOISE_SUFFIXES)


def _clean_jump_url(ref: str, base_url: str) -> tuple[str, str]:
    """把页面里的跳转引用转成 (netloc, 完整 URL)；无效/站内/噪声返回空。"""
    ref = (ref or "").strip().strip("\"'")
    if not ref or ref.startswith(("#", "javascript:", "mailto:", "tel:", "data:", "blob:")):
        return "", ""
    try:
        full = urljoin(base_url, ref).split("#")[0]
        sp = urlparse(full)
    except Exception:
        return "", ""
    if sp.scheme not in ("http", "https"):
        return "", ""
    netloc = sp.netloc.lower()
    if not netloc or "." not in netloc and netloc != "localhost":
        return "", ""
    if _JUMP_SKIP_EXT_RE.search(sp.path or ""):
        return "", ""
    if _netloc_skip(netloc):
        return "", ""
    if len(full) > 500:
        return "", ""
    return netloc, full


def _extract_jump_candidates(*, base_url: str, final_url: str, scan: _HTMLScan,
                             body: str, js_texts: dict[str, str]) -> tuple[str, list[dict]]:
    """收集「可能跳去其他站」的目标：外链、meta refresh、JS 跳转、302 目标。

    返回 (redirected_to, jump_candidates)。只保留跨站点（不同 netloc）的 http(s) 链接，
    过滤备案/社交/静态资源等噪声，按 netloc 去重、限条数。
    """
    base_netloc = urlparse(base_url).netloc.lower()
    final_netloc = urlparse(final_url).netloc.lower()
    redirected_to = final_url if final_netloc and final_netloc != base_netloc else ""

    raw: list[tuple[str, str]] = []
    for href in scan.anchor_hrefs[:120]:
        raw.append((href, "link"))
    if scan.meta_refresh_url:
        raw.append((scan.meta_refresh_url, "meta_refresh"))
    for rx in _JS_LOCATION_RES:
        for m in rx.finditer(body[:120000]):
            raw.append((m.group(1), "js_jump"))
    for jtext in list(js_texts.values())[:3]:
        for rx in _JS_LOCATION_RES:
            for m in rx.finditer(jtext[:200000]):
                raw.append((m.group(1), "js_jump"))
    if redirected_to:
        raw.append((redirected_to, "redirect"))

    out: list[dict] = []
    seen: set[str] = set()
    skip_hosts = {h for h in (base_netloc, final_netloc) if h}
    for ref, via in raw:
        netloc, full = _clean_jump_url(ref, final_url or base_url)
        if not netloc or netloc in skip_hosts or netloc in seen:
            continue
        seen.add(netloc)
        out.append({"host": netloc, "url": full, "via": via})
        if len(out) >= _MAX_JUMP_CANDIDATES:
            break
    return redirected_to, out


def probe_site(host: str, url: str, *, title_hint: str = "", timeout: float | None = None,
               budget: float | None = None, headers: dict | None = None,
               client_factory=None) -> dict:
    """对单个资产执行 1 次探活画像 + 两轮静态快测，返回判定与全部证据。

    参数 headers/client_factory 主要给测试注入用；生产直接走默认。
    """
    timeout = float(timeout if timeout is not None else _STATIC_TIMEOUT)
    budget = float(budget if budget is not None else _STATIC_BUDGET)
    started = time.monotonic()
    deadline = started + max(2.0, budget)
    ua_headers = {"User-Agent": BROWSER_HEADERS.get("User-Agent", "Mozilla/5.0"), **(headers or {})}

    result: dict = {
        "site_type": "unknown",
        "verdict": "uncertain",
        "confidence": "low",
        "verdict_reason": "",
        "signals": {
            "fetch": {},
            "round1": {},
            "round2": {"checks": [], "skipped": False, "incomplete": False},
            "confirmed_hits": [],
            "surface_signals": [],
            "uncertain_reason": "",
        },
    }
    sig = result["signals"]
    r1 = sig["round1"]
    r2 = sig["round2"]
    confirmed: list[dict] = sig["confirmed_hits"]
    surfaces: list[dict] = sig["surface_signals"]

    def remaining() -> float:
        return deadline - time.monotonic()

    def req_timeout() -> float:
        return max(0.5, min(timeout, max(0.2, remaining())))

    base = url if "://" in url else f"http://{url}"

    def new_client():
        if client_factory is not None:
            return client_factory()
        return httpx.Client(
            verify=lenient_ssl_context(),
            follow_redirects=True,
            headers=ua_headers,
            timeout=timeout,
            limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
        )

    # 首页探活
    try:
        client = new_client()
    except Exception as exc:  # noqa: BLE001
        sig["fetch"] = {"ok": False, "status": 0, "error": f"client_init: {exc}"}
        sig["uncertain_reason"] = "无法初始化 HTTP 客户端"
        result["verdict_reason"] = "探测初始化失败 → 待审计"
        return result

    with client:
        try:
            def _unpack(pg, base_url):
                st = int(pg.get("status") or 0)
                ph = pg.get("headers") or {}
                ct = ph.get("content-type", "")
                rw = pg.get("raw") or b""
                bd = _decode(rw, ct)
                er = pg.get("error") or ""
                fu = pg.get("url") or base_url
                tt = ""
                if rw:
                    mm = re.search(r"<title[^>]*>(.*?)</title>", bd, re.I | re.S)
                    tt = re.sub(r"\s+", " ", mm.group(1)).strip()[:200] if mm else ""
                return st, ph, ct, rw, bd, er, fu, tt

            page = _fetch_limited(client, base, limit=_MAX_BODY, timeout=req_timeout(),
                                  follow_redirects=True)
            status, pheaders, pct, raw, body, fetch_err, final_url, title = _unpack(page, base)
            # 协议回退：http 超时/拒绝时很多站其实 https 正常（反之亦然），不能直接判不可达
            if (fetch_err or status == 0 or status >= 400) and remaining() > 0.5:
                alt_base = ""
                if base.startswith("http://"):
                    alt_base = "https://" + base[len("http://"):]
                elif base.startswith("https://"):
                    alt_base = "http://" + base[len("https://"):]
                if alt_base:
                    alt_page = _fetch_limited(client, alt_base, limit=_MAX_BODY,
                                              timeout=req_timeout(), follow_redirects=True)
                    alt_status = int(alt_page.get("status") or 0)
                    if (not alt_page.get("error")) and alt_status > 0:
                        base = alt_base
                        page = alt_page
                        status, pheaders, pct, raw, body, fetch_err, final_url, title = _unpack(page, base)
            # 同一地址再试一次：对抗偶发握手/读取超时（避免一次抖动就判不可达）
            if fetch_err and remaining() > 1.5:
                retry_page = _fetch_limited(client, base, limit=_MAX_BODY,
                                            timeout=min(4.0, max(1.0, remaining() - 0.5)),
                                            follow_redirects=True)
                if (not retry_page.get("error")) and int(retry_page.get("status") or 0) > 0:
                    page = retry_page
                    status, pheaders, pct, raw, body, fetch_err, final_url, title = _unpack(page, base)
            sig["fetch"] = {
                "ok": bool(not fetch_err and status > 0),
                "status": status,
                "final_url": final_url,
                "server": pheaders.get("server", ""),
                "powered_by": pheaders.get("x-powered-by", ""),
                "content_type": pct,
                "body_len": len(raw),
                "title": title or title_hint,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "error": fetch_err,
            }

            # 失败/受阻 → 不确定（绝不淘汰）
            if fetch_err:
                sig["uncertain_reason"] = f"首页请求失败：{fetch_err[:120]}"
                result["verdict_reason"] = "站点不可达/探测失败 → 待审计"
                return result
            if status >= 500 or status in (401, 403, 407, 429):
                sig["uncertain_reason"] = f"首页返回 HTTP {status}（可能 5xx/鉴权/WAF/限流）"
                result["verdict_reason"] = f"首页 HTTP {status}，画像不可信 → 待审计"
                return result
            if status == 0 or status >= 400:
                sig["uncertain_reason"] = f"首页返回非正常状态 HTTP {status}"
                result["verdict_reason"] = f"首页 HTTP {status}，无法判定 → 待审计"
                return result

            low_body = body.lower()
            if status < 300 and ("application/json" in pct.lower() or body.lstrip()[:1] in ("{", "[")):
                # 根路径直接返回 JSON：明确是接口服务，非纯静态
                surfaces.append({"type": "json_api_root", "detail": f"根路径返回 JSON（{pct or 'json'}）"})
                result["site_type"] = "dynamic_app"
                result["verdict"] = "surface"
                result["confidence"] = "medium"
                result["verdict_reason"] = "根路径返回 JSON 接口响应 → 动态接口服务"
                return result
            has_login_form = ("<form" in low_body) or ('type="password"' in low_body) or ("type='password'" in low_body)
            if (len(body) < 20000
                    and not _looks_like_spa_shell(low_body)
                    and not has_login_form
                    and any(m in low_body[:8000] for m in _CHALLENGE_MARKERS)):
                sig["uncertain_reason"] = "首页疑似 WAF/验证码/挑战页"
                result["verdict_reason"] = "疑似 WAF/验证码挑战页 → 待审计"
                return result
            is_html = ("html" in pct.lower()) or ("<html" in low_body) or ("<!doctype" in low_body) or ("<head" in low_body)
            if not is_html:
                binary_like = pct.lower().startswith((
                    "image/", "video/", "audio/", "font/", "application/octet-stream",
                    "application/pdf", "application/zip", "application/x-",
                ))
                if binary_like:
                    sig["uncertain_reason"] = f"首页不是 HTML/文本（content-type={pct or '未知'}）"
                    result["verdict_reason"] = "首页非 HTML 内容，无法画像 → 待审计"
                    return result
                # 空响应 / 纯文本 / 接口网关：不是展示型静态网页，按动态服务保留（可交给 Hunter）
                surfaces.append({
                    "type": "non_html_service",
                    "detail": f"根路径返回非 HTML 响应（content-type={pct or '未知'}，{len(raw)} 字节）→ 接口/网关/空响应类服务",
                })
                result["site_type"] = "dynamic_app"
                result["verdict"] = "surface"
                result["confidence"] = "medium"
                result["verdict_reason"] = "根路径返回非 HTML 响应 → 接口/网关类服务（非纯静态展示页）"
                return result

            # ── Round 1：页面与资源测绘 ─────────────────────────
            scan = _HTMLScan()
            try:
                scan.feed(body)
            except Exception:
                pass
            title = title or scan.title
            if title:
                sig["fetch"]["title"] = title

            html_api_paths = list(dict.fromkeys([*_extract_paths(body), *[l for l in scan.links if _API_PATH_RE.search(l or "")]]))[:30]
            secrets: list[dict] = []
            seen_secrets: set[str] = set()
            _scan_secrets(body, "html", secrets, seen_secrets)
            for inline in scan.inline_scripts[:6]:
                _scan_secrets(inline, "inline_js", secrets, seen_secrets)

            # 同源 JS
            js_urls: list[str] = []
            for src in scan.scripts:
                full = _norm_js_url(final_url, src)
                if full and full.startswith(("http://", "https://")) and _same_host(full, final_url):
                    if full not in js_urls:
                        js_urls.append(full)
            js_urls = js_urls[:max(_MAX_JS, _MAX_JS_TRY)]
            js_texts: dict[str, str] = {}
            js_failed = 0
            js_tried = 0
            js_api_paths: list[str] = []
            sourcemap_urls: list[str] = []
            # 同源 JS 请求带 Referer：部分站点（CMS/防盗链）对无 Referer 的静态资源返回 403
            js_headers = {"Referer": final_url or base, "Accept": "*/*"}
            for ju in js_urls:
                if len(js_texts) >= _MAX_JS or js_tried >= _MAX_JS_TRY:
                    break
                if remaining() <= 0.2:
                    r2["incomplete"] = True
                    js_failed += 1
                    break
                js_tried += 1
                jres = _fetch_limited(client, ju, limit=_MAX_JS_BYTES, timeout=req_timeout(),
                                      follow_redirects=True, headers=js_headers)
                if jres.get("error") or int(jres.get("status") or 0) >= 400 or not jres.get("raw"):
                    js_failed += 1
                    continue
                jtext = _decode(jres["raw"], (jres.get("headers") or {}).get("content-type", ""))
                js_texts[ju] = jtext
                js_api_paths.extend(_extract_paths(jtext))
                _scan_secrets(jtext, f"js:{urlparse(ju).path}", secrets, seen_secrets)
                m_map = re.search(r"sourceMappingURL\s*=\s*([^\s*]+)", jtext)
                if m_map:
                    mu = urljoin(ju, m_map.group(1).strip())
                    if mu.startswith(("http://", "https://")) and _same_host(mu, final_url):
                        sourcemap_urls.append(mu)
                # 常见约定：同路径 .map
                if ju.lower().endswith(".js"):
                    default_map = ju + ".map"
                    if default_map not in sourcemap_urls:
                        sourcemap_urls.append(default_map)

            # robots.txt / sitemap.xml（仅作信息记录）
            robots = {"exists": False, "disallow": []}
            sitemap = {"exists": False}
            if remaining() > 0.3:
                origin = f"{urlparse(final_url).scheme}://{urlparse(final_url).netloc}"
                rr = _fetch_limited(client, origin + "/robots.txt", limit=32768, timeout=req_timeout())
                if rr.get("status") == 200 and not rr.get("error"):
                    rt = _decode(rr.get("raw") or b"")
                    if "<html" not in rt[:200].lower():
                        robots["exists"] = True
                        robots["disallow"] = [ln.strip()[:120] for ln in rt.splitlines()
                                              if ln.strip().lower().startswith("disallow")][:10]
                sr = _fetch_limited(client, origin + "/sitemap.xml", limit=16384, timeout=req_timeout())
                if sr.get("status") == 200 and not sr.get("error") and b"<urlset" in (sr.get("raw") or b"").lower():
                    sitemap["exists"] = True

            all_api = list(dict.fromkeys([*html_api_paths, *js_api_paths]))[:40]
            combined_text = "\n".join([body[:80000], *js_texts.values()])
            redirected_to, jump_candidates = _extract_jump_candidates(
                base_url=base, final_url=final_url, scan=scan, body=body, js_texts=js_texts,
            )
            legacy_frameworks = _detect_frameworks(combined_text)
            fp_result = fingerprints.detect(
                title=title,
                url=final_url,
                body=body,
                headers=pheaders,
                cookies=(pheaders.get("set-cookie") or ""),
                js_texts=js_texts,
                api_paths=all_api,
            )
            fp_hits = fp_result.get("hits") or []
            frameworks = list(dict.fromkeys([*(h["name"] for h in fp_hits), *legacy_frameworks]))
            spa_detected = _is_spa_marker(combined_text) or bool(scan.html_id_app and scan.scripts)
            generator = scan.generator

            # 动态/服务端线索
            cookies = (pheaders.get("set-cookie") or "").lower()
            session_cookie = any(c in cookies for c in _SESSION_COOKIE_NAMES)
            powered = (pheaders.get("x-powered-by") or "").lower()
            server_dyn = any(h in powered for h in _DYNAMIC_SERVER_HINTS) or any(
                h in (pheaders.get("server") or "").lower() for h in ("tomcat", "jetty", "php", "iis", "asp.net", "express"))

            login_links = [l for l in scan.links if _LOGIN_RE.search(l or "")]
            login_hint = bool(login_links or re.search(r"(登录|登陆|login|sign\s*in|统一身份认证)", body[:20000], re.I))
            comments_interesting = [c for c in scan.comments if re.search(
                r"(todo|fixme|passwd|password|api|token|secret|admin|debug|内网|测试|接口)", c, re.I)][:5]

            r1.update({
                "status": status,
                "title": title,
                "server": sig["fetch"].get("server", ""),
                "powered_by": sig["fetch"].get("powered_by", ""),
                "content_type": pct,
                "body_len": len(raw),
                "forms": scan.forms,
                "password_inputs": scan.password_inputs,
                "hidden_inputs": scan.hidden_inputs,
                "scripts_total": len(scan.scripts),
                "js_fetched": len(js_texts),
                "js_failed": js_failed,
                "api_paths": all_api[:25],
                "api_paths_count": len(all_api),
                "secrets": secrets[:12],
                "frameworks": frameworks,
                "fingerprints": fp_hits,
                "spa_detected": spa_detected,
                "generator": generator,
                "login_hint": login_hint,
                "login_links": login_links[:5],
                "session_cookie": session_cookie,
                "dynamic_server": server_dyn,
                "interesting_comments": comments_interesting,
                "robots": robots,
                "sitemap": sitemap,
                "sourcemap_candidates": sourcemap_urls[:4],
                "iframe_count": len(scan.iframes),
                "redirected_to": redirected_to,
                "jump_candidates": jump_candidates,
                "text_sample": body[:2500],
            })

            # 汇总 Round1 的攻击面信号
            if scan.forms > 0:
                surfaces.append({"type": "form", "detail": f"页面含 {scan.forms} 个表单"})
            if scan.password_inputs > 0:
                surfaces.append({"type": "password_input", "detail": f"页面含 {scan.password_inputs} 个密码输入框"})
            if login_links or (login_hint and (scan.forms > 0 or scan.password_inputs > 0)):
                surfaces.append({"type": "login_entry", "detail": "存在登录入口/登录关键词"})
            if all_api:
                surfaces.append({"type": "api_paths", "detail": f"发现接口/后台路径 {len(all_api)} 条：{', '.join(all_api[:5])}"})
            if secrets:
                surfaces.append({"type": "secret_leak", "detail": f"页面/JS 发现疑似密钥或凭据 {len(secrets)} 处"})
            if frameworks:
                fp_detail = ""
                if fp_hits:
                    fp_detail = "（指纹库：" + "、".join(
                        f"{h['name']}[{h['category']}]" for h in fp_hits[:4]
                    ) + "）"
                surfaces.append({"type": "framework", "detail": f"命中动态框架/CMS 指纹：{', '.join(frameworks)}{fp_detail}"})
            if session_cookie:
                surfaces.append({"type": "session_cookie", "detail": "响应下发服务端会话 Cookie"})
            if server_dyn:
                surfaces.append({"type": "dynamic_server", "detail": f"动态服务端特征：{powered or sig['fetch'].get('server', '')}"})

            strong_surface = bool(all_api or scan.forms or scan.password_inputs or frameworks or secrets)

            # ── Round 2：潜在漏洞点探测（固定路径 + 签名确认） ──
            if strong_surface:
                r2["skipped"] = True
                r2["skip_reason"] = "Round 1 已确认存在动态攻击面，静态补充探测交给 Hunter worker"
            else:
                origin = f"{urlparse(final_url).scheme}://{urlparse(final_url).netloc}"
                check_errors = 0
                checks_log: list[dict] = []
                for chk in _ROUND2_CHECKS:
                    if remaining() <= 0.2:
                        r2["incomplete"] = True
                        break
                    curl = origin + chk["path"]
                    res = _fetch_limited(client, curl, limit=int(chk.get("limit", 64000)),
                                         timeout=req_timeout(), follow_redirects=False)
                    st = int(res.get("status") or 0)
                    entry = {"path": chk["path"], "key": chk["key"], "label": chk["label"],
                             "status": st, "hit": False, "evidence": ""}
                    if res.get("error"):
                        entry["error"] = str(res.get("error"))[:120]
                        check_errors += 1
                        checks_log.append(entry)
                        continue
                    raw_b = res.get("raw") or b""
                    ctype = (res.get("headers") or {}).get("content-type", "")
                    text = _decode(raw_b[:64000], ctype)
                    kind = chk.get("kind")
                    hit = False
                    evidence = ""
                    if st == 200 and raw_b:
                        if kind == "sig_text":
                            if chk.get("must_not_html") and "<html" in text[:400].lower():
                                hit = False
                            else:
                                low = text.lower()
                                for s in chk["sigs"]:
                                    if s.lower() in low:
                                        hit = True
                                        evidence = f"响应含特征 {s!r}"
                                        break
                        elif kind == "sig_binary":
                            if any(raw_b.startswith(m) for m in chk.get("magic", ())) or "zip" in ctype.lower():
                                hit = True
                                evidence = f"文件头/类型匹配（{ctype or raw_b[:4]!r}）"
                        elif kind == "svn":
                            head = text[:200].lower()
                            hit = (not head.startswith("<")) and ("dir" in head or "file" in head) and len(text) < 25000
                            if hit:
                                evidence = "非 HTML 的 SVN entries 结构"
                    entry["hit"] = hit
                    if hit:
                        entry["evidence"] = evidence
                    checks_log.append(entry)
                r2["checks"] = checks_log
                r2["errors"] = check_errors
                for e in checks_log:
                    if e["hit"]:
                        confirmed.append({
                            "type": e["key"], "path": e["path"], "label": e["label"],
                            "evidence": e["evidence"],
                        })

                # source map 校验（只确认真正可读且结构正确）
                for mu in sourcemap_urls[:2]:
                    if remaining() <= 0.3:
                        r2["incomplete"] = True
                        break
                    mres = _fetch_limited(client, mu, limit=131072, timeout=req_timeout(), follow_redirects=False)
                    if mres.get("error"):
                        continue
                    mst = int(mres.get("status") or 0)
                    mraw = mres.get("raw") or b""
                    if mst == 200 and b'"mappings"' in mraw and b'"sources"' in mraw:
                        confirmed.append({
                            "type": "sourcemap_leak",
                            "path": urlparse(mu).path,
                            "label": "Source Map 源码泄露",
                            "evidence": f"可读取且含 mappings/sources（{len(mraw)} bytes）",
                        })
                    elif mst == 200 and mraw:
                        # 软 404 返回 HTML 的不算
                        pass
                    elif mst == 0:
                        pass

                # 入口存在性（信息性，算攻击面线索不算漏洞）
                home_hash = hash(body[:20000])
                for ep in _ENTRY_CHECKS:
                    if remaining() <= 0.2:
                        r2["incomplete"] = True
                        break
                    eres = _fetch_limited(client, origin + ep, limit=32768, timeout=req_timeout(),
                                          follow_redirects=False)
                    est = int(eres.get("status") or 0)
                    ebody = _decode(eres.get("raw") or b"")
                    if est in (200, 401, 403) and ebody:
                        looks_entry = (
                            est in (401, 403)
                            or (re.search(r"(管理|后台|登录|login|admin|sign\s*in|控制台|dashboard)", ebody[:4000], re.I) is not None
                                and abs(len(ebody) - len(body)) > 40)
                        )
                        if looks_entry and hash(ebody[:20000]) != home_hash:
                            surfaces.append({"type": "entry", "detail": f"发现疑似管理/登录入口：{ep}（HTTP {est}）"})
                            r2.setdefault("entry_hits", []).append({"path": ep, "status": est})
                            break

                # CORS 配置（带凭证反射才算线索）
                if remaining() > 0.3:
                    cors_origin = "https://cors-probe.invalid"
                    cres = _fetch_limited(client, base, headers={"Origin": cors_origin},
                                          limit=4096, timeout=req_timeout(), follow_redirects=True)
                    ch = cres.get("headers") or {}
                    acao = (ch.get("access-control-allow-origin") or "").strip().lower()
                    acac = (ch.get("access-control-allow-credentials") or "").strip().lower()
                    r2["cors"] = {"acao": acao, "acac": acac}
                    if acao == cors_origin and acac == "true":
                        surfaces.append({"type": "cors", "detail": "CORS 反射任意 Origin 且允许携带凭证"})

                check_errors = int(r2.get("errors", 0))

            # ── 最终判定 ──────────────────────────────────────
            if confirmed:
                result["verdict"] = "surface"
                result["site_type"] = "exposed"
                result["confidence"] = "high"
                labels = list(dict.fromkeys(c["label"] for c in confirmed))[:4]
                result["verdict_reason"] = f"两轮快测确认暴露点：{ '、'.join(labels) }"
            elif surfaces:
                result["verdict"] = "surface"
                result["site_type"] = "dynamic_app"
                result["confidence"] = "medium" if not strong_surface else "high"
                result["verdict_reason"] = "存在明确攻击面/动态特征：" + "；".join(s["detail"] for s in surfaces[:3])
            elif spa_detected:
                result["verdict"] = "uncertain"
                result["site_type"] = "spa"
                result["signals"]["uncertain_reason"] = (
                    "检测到 SPA/前端应用壳，但未从 HTML/JS 抽到后端接口，无法确认是否纯静态 → 交人工审计"
                )
                result["verdict_reason"] = "SPA 前端应用，后端是否存在接口不确定 → 待审计"
            elif js_failed > 0 and not js_texts:
                result["verdict"] = "uncertain"
                result["site_type"] = "unknown"
                result["signals"]["uncertain_reason"] = f"同源 JS 全部拉取失败（{js_failed} 个），无法排除接口/密钥"
                result["verdict_reason"] = "JS 资源未完整分析 → 待审计"
            elif r2.get("incomplete"):
                result["verdict"] = "uncertain"
                result["site_type"] = "unknown"
                result["signals"]["probe_blocked"] = True
                result["signals"]["uncertain_reason"] = "静态快测预算耗尽，潜在漏洞点未测完"
                result["verdict_reason"] = "静态快测未完成（预算耗尽）→ 不能确认纯静态，按非静态保留"
            elif int(r2.get("errors", 0)) >= 3:
                result["verdict"] = "uncertain"
                result["site_type"] = "unknown"
                result["signals"]["probe_blocked"] = True
                result["signals"]["uncertain_reason"] = (
                    f"Round 2 有 {r2.get('errors')} 个潜在漏洞点探测被站点拦截（连接中断/超时），无法确认纯静态"
                )
                result["verdict_reason"] = "敏感路径探测被拦截（WAF/连接中断）→ 不能确认纯静态，按非静态保留"
            else:
                result["verdict"] = "pure_static"
                result["site_type"] = "static_showcase"
                result["confidence"] = "high"
                checks_n = len(r2.get("checks") or [])
                result["verdict_reason"] = (
                    f"两轮静态快测完整执行且零命中（无表单/登录/API/JS接口/密钥/框架指纹，"
                    f"Round 2 {checks_n} 个潜在漏洞点全部无暴露）→ 判定纯静态无攻击面"
                )
            return result
        finally:
            # 首页信息写入 signals.fetch 已足够；预算耗时记录
            sig["probe_elapsed_ms"] = int((time.monotonic() - started) * 1000)


def quick_static_summary(probe: dict) -> dict:
    """抽取给评分/UI 展示的紧凑摘要。"""
    sig = (probe or {}).get("signals") or {}
    r1 = sig.get("round1") or {}
    return {
        "site_type": probe.get("site_type", ""),
        "confidence": probe.get("confidence", ""),
        "confirmed": len(sig.get("confirmed_hits") or []),
        "surfaces": len(sig.get("surface_signals") or []),
        "api_paths": r1.get("api_paths_count", 0),
    }


__all__ = ["probe_site", "quick_static_summary"]
