"""资产测绘 Agent 本地集成验证（不依赖外网/FOFA/LLM）。

覆盖：
1. probe_site 两轮静态快测：纯静态淘汰 / 暴露点命中 / 动态攻击面 / SPA / 403。
2. 完整测绘流水线（mock 引擎返回本机测试站点）：评分、归属、分流到四个池。
3. 待审计纯人工处置（hot / standard / reject / reopen）。
4. Hunter 从资产库取目标：只取 hot+standard、hot 优先、不重复派发、跳过审计/淘汰池。

运行： .venv/Scripts/python.exe tests/test_recon_integration.py
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="ah_recon_test_")
os.environ["DB_URL"] = f"sqlite+aiosqlite:///{(Path(TMP) / 'test.db').as_posix()}"
os.environ["FOFA_KEY"] = "testkey"
os.environ["LLM_API_KEY"] = ""
os.environ["LLM_PROVIDERS_JSON"] = ""
os.environ["AUTOHUNTER_API_TOKEN"] = ""
os.environ["AUTOHUNTER_READ_TOKEN"] = ""
os.environ["AUTOHUNTER_OBSERVER_TOKEN"] = ""
os.environ["RECON_STATIC_PROBE_BUDGET"] = "8"
os.environ["RECON_STATIC_PROBE_TIMEOUT"] = "2"
sys.path.insert(0, str(ROOT))

# ── 测试站点 ──────────────────────────────────────────────────
SITES: dict[int, dict[str, tuple[int, str, bytes]]] = {
    18901: {  # 纯静态官网
        "/": (200, "text/html", b"<html><head><title>\xe6\x9f\x90\xe6\x9f\x90\xe5\xa4\xa7\xe5\xad\xa6\xe5\xae\x98\xe7\xbd\x91</title></head>"
                      b"<body><h1>\xe6\xac\xa2\xe8\xbf\x8e\xe8\xae\xbf\xe9\x97\xae</h1><a href='/about.html'>\xe6\xa6\x82\xe5\x86\xb5</a>"
                      b"<script src='/static/main.js'></script></body></html>"),
        "/static/main.js": (200, "application/javascript", b"document.addEventListener('DOMContentLoaded',()=>{console.log('menu ready')});"),
    },
    18902: {  # 动态应用：登录表单 + 接口 + 后台入口
        "/": (200, "text/html",
              "<html><head><title>成绩教务管理系统</title></head><body>"
              "<form action='/api/login' method='post'><input name='u'><input type='password' name='p'></form>"
              "<a href='/admin/'>后台管理</a><script>fetch('/api/user/info')</script></body></html>".encode()),
    },
    18903: {  # 展示页但暴露 .env（Round 2 命中）
        "/": (200, "text/html", b"<html><head><title>\xe6\x9f\x90\xe5\xad\xa6\xe9\x99\xa2\xe5\xae\x98\xe7\xbd\x91</title></head>"
                      b"<body><p>\xe5\xad\xa6\xe9\x99\xa2\xe7\xae\x80\xe4\xbb\x8b</p></body></html>"),
        "/.env": (200, "text/plain", b"APP_KEY=base64:abcdef\nDB_PASSWORD=supersecret\nDB_HOST=127.0.0.1\n"),
    },
    18904: {  # SPA 且 JS 暴露接口
        "/": (200, "text/html",
              "<html><head><title>实验教学平台</title></head><body><div id='app'></div>"
              "<script type='module' src='/assets/index-abc.js'></script></body></html>".encode()),
        "/assets/index-abc.js": (200, "application/javascript",
                                 b"window.__vue__=1;fetch('/api/v1/course/list').then(r=>r.json());function go(){location.href='/login'}"),
    },
    18905: {  # SPA 壳、JS 无接口 → 不确定
        "/": (200, "text/html",
              b"<html><head><title>Demo</title></head><body><div id='root'></div><script src='/assets/app.js'></script></body></html>"),
        "/assets/app.js": (200, "application/javascript", b"document.getElementById('root').innerHTML='<h1>Hello</h1>';"),
    },
    18906: {  # 首页 403（WAF/鉴权）→ 不确定
        "/": (403, "text/html", b"<html><body>Forbidden</body></html>"),
    },
    18907: {  # 仅登录表单（低分非静态），前端无接口
        "/": (200, "text/html",
              "<html><head><title>登录中心</title></head><body><form method='post' action='/login'>"
              "<input name='username'><input type='password' name='password'></form></body></html>".encode()),
    },
    18908: {  # 静态页内联硬编码密钥 + 组织为空（归属 AI 拿不准）
        "/": (200, "text/html",
              "<html><head><title>实验平台</title></head><body><script>const cfg = {api_key: 'sk-live-abcdef123456'};</script></body></html>".encode()),
    },
    18910: {  # 纯静态（含 robots disallow）→ 淘汰
        "/": (200, "text/html", b"<html><head><title>\xe5\xad\xa6\xe9\x99\xa2\xe6\xa6\x82\xe5\x86\xb5</title></head><body><p>content</p></body></html>"),
        "/robots.txt": (200, "text/plain", b"User-agent: *\nDisallow: /admin\n"),
    },
}
SITES[18919] = {  # WAF 挑战页（无登录表单、非 SPA）→ 待人工审计
    "/": (200, "text/html",
          b"<html><head><title>Just a moment...</title></head><body>"
          b"<p>Checking your browser before accessing the site.</p></body></html>"),
}
SITES[18916] = {  # 根路径返回非 HTML 文本（接口/网关/健康检查响应）：不是纯静态网页，应保留
    "/": (200, "text/plain", b"ok@8802"),
}
SITES[18917] = {  # 正常 HTML 页面，但 Round2 敏感路径探测全部被服务端断开（WAF）：不能算疑似静态
    "/": (200, "text/html",
          b"<html><head><title>Normal School Page</title></head><body><p>hello world</p></body></html>"),
}
SITES[18918] = {  # 首页 HTTP 405（方法不允许）：不可访问，归不可达
    "/": (405, "text/html", b"<html><head><title>405</title></head><body>405 Method Not Allowed</body></html>"),
}
SITES[18911] = {  # 纯静态页，但含跳转到另一个站点的链接（应被淘汰，同时跳转目标被跟进评估）
    "/": (200, "text/html",
          "<html><head><title>旧版学院官网</title></head><body><p>已迁移</p>"
          "<a href='http://127.0.0.1:18912/index.html'>点击进入新站</a></body></html>".encode()),
}
SITES[18912] = {  # 被 18911 跳转发现的管理系统（登录表单）
    "/": (200, "text/html",
          "<html><head><title>教务成绩管理系统</title></head><body>"
          "<form action='/login' method='post'><input name='u'><input type='password' name='p'></form></body></html>".encode()),
}
SITES[18913] = {  # SPA 壳 + 管理系统标题（此前会误入待审计；现在应保留进标准池）
    "/": (200, "text/html",
          b"<html><head><title>\xe5\xad\xa6\xe7\x94\x9f\xe4\xbf\xa1\xe6\x81\xaf\xe7\xae\xa1\xe7\x90\x86\xe7\xb3\xbb\xe7\xbb\x9f</title></head>"
          b"<body><div id='app'></div><script src='/assets/mgmt.js'></script></body></html>"),
    "/assets/mgmt.js": (200, "application/javascript", b"console.log('boot');"),
}
SITES[18914] = {  # CRA/React SPA 壳（含 noscript "enable JavaScript"）+ JS 里藏接口：不能误判 WAF 待审计
    "/": (200, "text/html",
          b'<!doctype html><html lang="en"><head><meta charset="utf-8"/>'
          b'<meta name="description" content="Web site created using create-react-app"/>'
          b'<script defer src="/static/js/main.abc123.js"></script></head><body>'
          b'<noscript>You need to enable JavaScript to run this app.</noscript>'
          b'<div id="root"></div></body></html>'),
    "/static/js/main.abc123.js": (200, "application/javascript",
          b'fetch("/api/authentication/readerLogin");fetch("/api/authentication/getCurrentUser");'
          b'fetch("/api/authentication/logout");var cas="/user/caslogin";'),
}
SITES[18915] = {  # 学校官网 CMS（博杉网站群）：JS 无 Referer 返回 403，带 Referer 正常；必须判动态不待审
    "/": (200, "text/html",
          b'<html><head><title>\xe5\x8d\x97\xe4\xba\xac\xe5\xb8\x88\xe8\x8c\x83\xe5\xa4\xa7\xe5\xad\xa6\xe4\xb8\xad\xe5\x8c\x97\xe5\xad\xa6\xe9\x99\xa2</title>'
          b'<meta name="Generator" content="\xe5\x8d\x9a\xe6\x9d\x89\xe9\x9b\x86\xe7\xba\xa6\xe5\x8c\x96\xe7\xbd\x91\xe7\xab\x99\xe7\xbe\xa4\xe5\x86\x85\xe5\xae\xb9\xe7\xae\xa1\xe7\x90\x86\xe4\xba\x91\xe5\xb9\xb3\xe5\x8f\xb0"/>'
          b'<script src="/zbcms/front/ui/jquery.js"></script><script src="/DFS/template/main.js"></script></head>'
          b'<body><h1>\xe5\xae\x98\xe7\xbd\x91</h1></body></html>'),
    "/zbcms/front/ui/jquery.js": (200, "application/javascript", b"var jq=1;fetch('/zbcms/api/menu');"),
    "/DFS/template/main.js": (200, "application/javascript", b"console.log('sitegroup');"),
}
UNREACHABLE_PORT = 18999


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: D102
        pass

    def do_GET(self):  # noqa: N802
        port = self.server.server_address[1]
        site = SITES.get(port, {})
        path = self.path.split("?")[0]
        if path == "/index.html" and "/" in site:
            path = "/"
        if port == 18917 and path != "/":
            # 模拟站点 WAF 对敏感路径探测直接断开连接
            try:
                self.connection.close()
            except Exception:
                pass
            return
        if path in site:
            status, ctype, body = site[path]
            if port == 18915 and path == "/zbcms/front/ui/jquery.js" and not self.headers.get("Referer"):
                status, ctype, body = 403, "text/html", b"<html><body>Forbidden</body></html>"
        elif port == 18904 and path == "/login":
            status, ctype, body = 200, "text/html", b"<html><title>login</title></html>"
        else:
            status, ctype, body = 404, "text/html", b"<html><title>404</title></html>"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_HEAD = do_GET


def _start_sites():
    servers = []
    for port in [*SITES.keys()]:
        srv = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
    return servers


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


async def main() -> None:
    from app.db.session import SessionLocal, init_db
    from app.recon import api as recon_api
    from app.recon import models as rm
    from app.recon import service
    from app.recon.probe import probe_site
    from app.agents import collector
    from app.engines.base import EngineResult
    from app.engines.fofa import FofaEngine
    from app.db.models import Target, Task

    servers = _start_sites()
    try:
        # 1) probe_site 单点验证
        cases = [
            (18901, "pure_static"), (18902, "surface"), (18903, "surface"), (18904, "surface"),
            (18905, "uncertain"), (18906, "uncertain"), (18907, "surface"), (18908, "surface"),
            (18910, "pure_static"), (18911, "pure_static"), (18913, "uncertain"),
            (18914, "surface"), (18915, "surface"),
            (18916, "surface"), (18918, "uncertain"), (18919, "uncertain"),
        ]
        print("[1] probe_site 两轮快测")
        for port, expect in cases:
            r = probe_site(f"127.0.0.1:{port}", f"http://127.0.0.1:{port}")
            got = r["verdict"]
            print(f"  port {port}: verdict={got:10s} site_type={r['site_type']:15s} "
                  f"hits={[h['type'] for h in r['signals']['confirmed_hits']]} "
                  f"surfaces={[s['type'] for s in r['signals']['surface_signals']]}")
            assert got == expect, f"port {port}: expect {expect}, got {got} ({r['verdict_reason']})"
        # 额外断言：.env 命中
        r3 = probe_site("127.0.0.1:18903", "http://127.0.0.1:18903")
        assert any(h["type"] == "env_leak" for h in r3["signals"]["confirmed_hits"])
        r1 = probe_site("127.0.0.1:18901", "http://127.0.0.1:18901")
        assert r1["site_type"] == "static_showcase" and r1["signals"]["round2"]["checks"]
        r11 = probe_site("127.0.0.1:18911", "http://127.0.0.1:18911")
        jumps = r11["signals"]["round1"]["jump_candidates"]
        assert any(j["host"] == "127.0.0.1:18912" and j["via"] == "link" for j in jumps), jumps
        # CRA SPA 壳 + noscript 不能再被当成 WAF 挑战页
        r14 = probe_site("127.0.0.1:18914", "http://127.0.0.1:18914")
        assert r14["verdict"] == "surface" and r14["signals"]["uncertain_reason"] == "", r14["verdict_reason"]
        assert r14["signals"]["round1"].get("api_paths_count", 0) >= 3
        # JS 需要 Referer 的学校 CMS 站：带 Referer 重试成功 + 命中网站群 CMS 指纹，不误入待审计
        r15 = probe_site("127.0.0.1:18915", "http://127.0.0.1:18915")
        assert r15["verdict"] == "surface" and r15["signals"]["uncertain_reason"] == "", r15["verdict_reason"]
        assert "网站群CMS" in (r15["signals"]["round1"].get("frameworks") or []), r15["signals"]["round1"].get("frameworks")
        assert r15["signals"]["round1"].get("js_failed") == 0
        # 指纹库规则匹配（关键词 / 响应头 / Cookie）
        from app.recon import fingerprints as _fp
        _r1 = _fp.detect(title="", url="https://x.edu.cn", body="<a href='/wui/index.html'>OA</a> ecology 泛微",
                         headers={"server": "nginx"}, cookies="", js_texts=[], api_paths=["/wui/index.html"])
        assert any(h["id"] == "weaver-ecology" and h["management"] for h in _r1["hits"]), _r1["hits"]
        _r2 = _fp.detect(title="", url="", body="", headers={"set-cookie": "rememberMe=deleteMe; Path=/"},
                         cookies="rememberMe=deleteMe", js_texts=[], api_paths=[])
        assert any(h["id"] == "shiro" for h in _r2["hits"]), _r2["hits"]
        _r3 = _fp.detect(title="", url="", body="plain html", headers={}, cookies="", js_texts=[], api_paths=[])
        assert _r3["hits"] == []
        assert any(f.get("id") == "sitegroup-cms" for f in (r15["signals"]["round1"].get("fingerprints") or []))
        # 非 HTML 响应 → 接口/网关类服务，按动态保留
        r16 = probe_site("127.0.0.1:18916", "http://127.0.0.1:18916")
        assert r16["verdict"] == "surface" and any(
            x.get("type") == "non_html_service" for x in r16["signals"]["surface_signals"])
        # Round2 被 WAF 断开 → probe_blocked（保留进 standard，不进待审计）
        r17 = probe_site("127.0.0.1:18917", "http://127.0.0.1:18917")
        assert r17["verdict"] == "uncertain" and r17["signals"].get("probe_blocked") is True, r17["verdict_reason"]
        # 405 → 不可达
        r18 = probe_site("127.0.0.1:18918", "http://127.0.0.1:18918")
        assert r18["verdict"] == "uncertain" and r18["signals"]["fetch"]["status"] == 405

        # 2) 完整流水线（mock 引擎）
        await init_db()
        print("[2] 完整测绘流水线（mock 引擎）")
        rows = [
            ["http://127.0.0.1:18901", "127.0.0.1", "18901", "某大学官网", "test.edu.cn", "某大学"],
            ["http://127.0.0.1:18902", "127.0.0.1", "18902", "成绩教务管理系统", "jw.test.edu.cn", "某大学"],
            ["http://127.0.0.1:18903", "127.0.0.1", "18903", "某学院官网", "xy.test.edu.cn", "某大学"],
            ["http://127.0.0.1:18904", "127.0.0.1", "18904", "实验教学平台", "lab.test.edu.cn", "某大学"],
            ["http://127.0.0.1:18905", "127.0.0.1", "18905", "Demo", "spa.test.edu.cn", "某大学"],
            ["http://127.0.0.1:18906", "127.0.0.1", "18906", "403站", "waf.test.edu.cn", "某大学"],
            ["http://127.0.0.1:18907", "127.0.0.1", "18907", "统一身份认证", "sso.test.edu.cn", "某大学"],
            ["http://127.0.0.1:18908", "127.0.0.1", "18908", "实验平台", "unk.test.cn", ""],
            ["http://127.0.0.1:18910", "127.0.0.1", "18910", "学院概况", "old.test.edu.cn", "某大学"],
            ["http://127.0.0.1:18911", "127.0.0.1", "18911", "旧版学院官网", "old2.test.edu.cn", "某大学"],
            ["http://127.0.0.1:18913", "127.0.0.1", "18913", "学生信息管理系统", "mgmt.test.edu.cn", "某大学"],
            ["http://127.0.0.1:18914", "127.0.0.1", "18914", "", "auth.test.edu.cn", "某大学"],
            ["http://127.0.0.1:18915", "127.0.0.1", "18915", "南京师范大学中北学院", "www.test.edu.cn", "某大学"],
            ["http://127.0.0.1:18916", "127.0.0.1", "18916", "", "api.test.edu.cn", "某大学"],
            ["http://127.0.0.1:18917", "127.0.0.1", "18917", "Normal School Page", "normal.test.edu.cn", "某大学"],
            ["http://127.0.0.1:18918", "127.0.0.1", "18918", "405", "m405.test.edu.cn", "某大学"],
            ["http://127.0.0.1:18919", "127.0.0.1", "18919", "Just a moment...", "waf.test.edu.cn", "某大学"],
            [f"http://127.0.0.1:{UNREACHABLE_PORT}", "127.0.0.1", str(UNREACHABLE_PORT), "dead", "dead.test.edu.cn", "某大学"],
        ]
        calls = {"n": 0}

        async def fake_search(self, api_key, query, page=1, page_size=100, base_url=None, cursor=None):
            calls["n"] += 1
            if page == 1:
                return EngineResult(fields=["host", "ip", "port", "title", "domain", "org"],
                                    results=rows, size=len(rows), page=1, engine="fofa")
            return EngineResult(fields=["host", "ip", "port", "title", "domain", "org"],
                                results=[], size=len(rows), page=page, engine="fofa")

        FofaEngine.search = fake_search  # type: ignore[assignment]
        service.is_loopback_target = lambda *a, **k: False  # type: ignore[assignment]
        service.is_loopback_ip = lambda *a, **k: False      # type: ignore[assignment]

        async with SessionLocal() as session:
            job = rm.ReconTask(
                name="测试测绘", src_type="edusrc", engine="fofa",
                query='title="test" && domain="edu.cn"', intent_mode="syntax",
                max_pages=2, page_size=100, status="running", state={}, progress_text="",
            )
            session.add(job)
            await session.commit()
            job_id = job.id

        await service.manager.start(job_id)
        for _ in range(120):
            await asyncio.sleep(0.5)
            async with SessionLocal() as session:
                t = await session.get(rm.ReconTask, job_id)
                if t and t.status in ("done", "paused") and not service.manager.is_running(job_id):
                    break
        async with SessionLocal() as session:
            t = await session.get(rm.ReconTask, job_id)
            assets = (await session.execute(
                __import__("sqlalchemy").select(rm.ReconAsset).order_by(rm.ReconAsset.host)
            )).scalars().all()
            print(f"  task status={t.status} progress={t.progress_text!r} pages={t.pages_fetched} new={t.total_new}")
            got = {}
            for a in assets:
                port = a.host.rsplit(":", 1)[-1]
                got[port] = a
                print(f"  {a.host:22s} pool={a.pool:14s} score={a.score:5.1f} type={a.site_type:15s} "
                      f"edu={a.is_edu} conf={a.confidence}")
                print(f"      reason={a.pool_reason[:110]}")

            expect_pools = {
                "18901": "rejected", "18902": "standard", "18903": "standard", "18904": "standard",
                "18905": "standard", "18906": "unreachable", "18907": "standard",
                "18908": "standard", "18910": "rejected", "18911": "rejected",
                "18912": "standard", "18913": "standard", "18914": "standard", "18915": "standard",
                "18916": "standard", "18917": "standard", "18918": "unreachable", "18919": "pending_audit",
                str(UNREACHABLE_PORT): "unreachable",
            }
            for port, pool in expect_pools.items():
                assert port in got, f"missing asset for port {port}"
                assert got[port].pool == pool, f"port {port}: expect pool {pool}, got {got[port].pool} ({got[port].pool_reason})"
            assert got["18902"].score >= 5 and got["18903"].score >= 5
            assert got["18903"].signals["confirmed_hits"][0]["type"] == "env_leak"
            assert got["18907"].score < 5  # 低分但非静态 → 必须仍留 standard
            # 归属拿不准不再进待审计，保留标准池并标注
            assert got["18908"].signals["pool_decision"]["attribution_source"] == "none"
            assert "归属待定" in got["18908"].pool_reason
            # 待审计只留疑似静态的（SPA 无接口 / 403）
            pending_ports = sorted(a.host.rsplit(":", 1)[-1] for a in assets if a.pool == "pending_audit")
            assert pending_ports == ["18919"], pending_ports
            # 淘汰的静态页跳转目标被跟进评估
            assert got["18912"].signals.get("discovered_via") == "jump:127.0.0.1:18911"
            assert got["18912"].pool == "standard"
            # 管理系统 SPA 不再误入待审计
            assert any(sig.get("type") == "management_keyword" for sig in got["18913"].signals.get("surface_signals") or [])
            # 不可达单独池
            assert got[str(UNREACHABLE_PORT)].pool == "unreachable"
            # 审计池初始 audit_status=pending（仅 403 等疑似静态项留池）
            assert got["18919"].audit_status == "pending"
            print("  流水线断言全部通过")

            # 3) 人工审计流转
            print("[3] 待审计纯人工处置")
            audit_asset = got["18919"]
            recon_api._apply_audit(audit_asset, "standard", "人工确认是管理系统登录页，值得挖")
            await session.commit()
            assert audit_asset.pool == "standard" and audit_asset.audit_status == "accepted"
            reject_asset = got["18905"]
            recon_api._apply_audit(reject_asset, "reject", "人工确认纯静态演示页，淘汰")
            await session.commit()
            assert reject_asset.pool == "rejected"

            # 4) Hunter 从资产库取目标
            print("[4] Hunter 取目标（只取 hot/standard，hot 优先，不重复派发）")
            hunt = Task(name="hunt-test", src_type="edusrc", vuln_types=[], target_source="pool",
                        status="running", concurrency=2)
            session.add(hunt)
            await session.commit()

            prog_events = []

            async def cb(phase, text, payload):
                prog_events.append((phase, text))

            added = await collector.refill(session, hunt, low_watermark=5, progress_cb=cb)
            print(f"  refill added={added}")
            tgts = (await session.execute(
                __import__("sqlalchemy").select(Target).where(Target.task_id == hunt.id)
                .order_by(Target.priority_score.desc())
            )).scalars().all()
            print("  targets:", [(x.host, round(x.priority_score, 1), x.source) for x in tgts])
            assert added == len(tgts) == 12, f"expect 12 targets (5 hot + 7 standard), got {added}"
            assert tgts[0].priority_score >= 5  # hot 优先
            assert all(x.source == "recon" for x in tgts)
            hosts = {x.host for x in tgts}
            for want in ("127.0.0.1:18902", "127.0.0.1:18903", "127.0.0.1:18919", "127.0.0.1:18912",
                         "127.0.0.1:18914", "127.0.0.1:18904", "127.0.0.1:18907", "127.0.0.1:18908",
                         "127.0.0.1:18913", "127.0.0.1:18915", "127.0.0.1:18916", "127.0.0.1:18917"):
                assert want in hosts, f"missing target {want}"
            for skip in ("127.0.0.1:18905", "127.0.0.1:18906", "127.0.0.1:18901", "127.0.0.1:18910", "127.0.0.1:18911",
                         f"127.0.0.1:{UNREACHABLE_PORT}", "127.0.0.1:18918"):
                assert skip not in hosts, f"should not enqueue {skip}"
            # 第二次 refill 不重复派发剩余待审计/淘汰/不可达资产
            added2 = await collector.refill(session, hunt, low_watermark=5)
            assert added2 == 0, f"second refill should add 0, got {added2}"
            # 所有 hot/standard 都被标记 taken_by
            taken = (await session.execute(
                __import__("sqlalchemy").select(rm.ReconAsset).where(rm.ReconAsset.taken_by == hunt.id)
            )).scalars().all()
            assert len(taken) == 12
            # 低分非静态（测绘来源）不被派发前低分/静态特征闸门拦截：只按分数排后面
            from app.db.models import Target as _T
            from app.orchestrator import TaskRunner as _TR
            low = _T(task_id=hunt.id, host="low.test", url="http://low.test", source="recon",
                     priority_score=-8.0, priority_reason="[LOW] -4 pure_frontend 官网 静态")
            skip_txt = _TR._low_success_skip_reason(low, {"alive": True, "skip": True, "reason": "纯前端静态托管站"})
            assert skip_txt == "", f"recon low-score should not be skipped, got: {skip_txt}"
            low2 = _T(task_id=hunt.id, host="low2.test", url="http://low2.test", source="recon",
                       priority_score=0.0, priority_reason="[LOW] 静态")
            assert _TR._low_success_skip_reason(low2, {"alive": True, "skip": False}) == ""
            # 5xx 仍暂缓（不是静态判定问题）
            defer_txt = _TR._low_success_skip_reason(low2, {"alive": True, "skip": True, "reason": "服务异常(503)"})
            assert "服务异常" in defer_txt
            # 非测绘来源保持原行为
            old_src = _T(task_id=hunt.id, host="old.test", url="http://old.test", source="fofa",
                         priority_score=-8.0, priority_reason="[LOW] -4 pure_frontend")
            assert _TR._low_success_skip_reason(old_src, {"alive": True, "skip": False}) != ""
            print("  Hunter 取目标断言全部通过")

            # 5) 优化项回归：重启独立预算 / 路线轮数 / 手动清单跨任务去重
            print("[5] 优化项回归")
            _tr = _TR.__new__(_TR)
            t_restart = _T(task_id=hunt.id, host="restart.test", url="http://restart.test",
                           source="recon", retry_count=1, restart_count=0, status="scanning",
                           verdict="", dead_reason="", last_error="", assigned_worker="w-1")
            assert _tr._queue_or_dead_on_restart(t_restart, "重启恢复") is True
            assert t_restart.retry_count == 1 and t_restart.restart_count == 1 and t_restart.status == "queued"
            t_restart.restart_count = 3
            t_restart.status = "scanning"
            assert _tr._queue_or_dead_on_restart(t_restart, "重启恢复") is False
            assert t_restart.status == "dead" and t_restart.verdict == "error"

            from app.agents.worker import Worker as _W
            from app.config import worker_config as _wc
            assert _wc.soft_grace_rounds >= 0 and _wc.quick_max_rounds > 0
            _wk = _W.__new__(_W)
            _wk._enterprise = False
            _wk.target_meta = {"playbook_route": {"route_id": "generic_admin_api", "intensity": "quick"}}
            assert _wk._route_rounds(45, 25) == (30, 18), _wk._route_rounds(45, 25)
            _wk.target_meta = {"playbook_route": {"route_id": "generic_admin_api", "intensity": ""}}
            assert _wk._route_rounds(45, 25) == (45, 25)

            # 手动清单跨任务 host 去重
            ma = Task(name="manual-a", target_source="manual", status="running",
                      manual_targets=["http://dup-check.example.edu.cn"], concurrency=2)
            session.add(ma); await session.commit()
            assert await collector.refill(session, ma, low_watermark=5) == 1
            mb = Task(name="manual-b", target_source="manual", status="running",
                      manual_targets=["http://dup-check.example.edu.cn"], concurrency=2)
            session.add(mb); await session.commit()
            assert await collector.refill(session, mb, low_watermark=5) == 0, "cross-task dup should be skipped"
            mc = Task(name="manual-c", target_source="manual", status="running",
                      manual_targets=["http://dup-check.example.edu.cn"], concurrency=2,
                      fofa_config={"allow_duplicate_hosts": True})
            session.add(mc); await session.commit()
            assert await collector.refill(session, mc, low_watermark=5) == 1, "override should allow duplicate"
            print("  优化项回归断言通过")

        print("\nALL RECON INTEGRATION TESTS PASSED")
    finally:
        for srv in servers:
            srv.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
