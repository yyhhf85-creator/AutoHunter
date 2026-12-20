# AutoHunter 架构图 · hunt 版（只管挖 / 审 / 通杀）

> 一条完整链路：**建任务 → 资产测绘 → 挖掘 → AI 审核 → 人工复审 → 通杀验证**。
> 本文对应 `edition/hunt-pure` 分支：无补天提交、无截图取证、无截图 sidecar 服务。
> ★ = 2026-11-06 当天修掉的坑，见文末「今日修复」。

---

## 0. 一图流总览

```
                                    ┌──────────────────────────────────────────┐
                                    │           操作者（人 · 两个动作）          │
                                    │   ① 复审队列点「通过」→ 自动触发通杀验证     │
                                    └───────────────┬──────────────────────────┘
                                                    │ HTTPS  http://localhost:18800
┌───────────────────────────────────────────────────▼───────────────────────────────────────────────────┐
│  Vue3 前端（frontend/，构建产物 web/dist 由容器内 FastAPI 托管）                                        │
│  任务面板 │ 目标列表 │ 复审队列 │ AI未采纳归档 │ 漏洞库(待上报/已上报) │ 通杀验证 │ 设置             │
└───────────────────────────────────────────────────┬───────────────────────────────────────────────────┘
                                                    │ JSON REST  (X-AutoHunter-Token)
┌───────────────────────────────────────────────────▼───────────────────────────────────────────────────┐
│  FastAPI 应用层  app/main.py · app/api/*.py  (:18800)                                                 │
│  ┌──────────┬──────────┬──────────┬──────────┬──────────┬──────────┬──────────────┬───────────────┐  │
│  │ tasks    │ findings │ vulns    │ assets   │ killsweep│ settings │ /assets/*     │  │
│  │ 任务CRUD │ 复审队列 │ 漏洞库   │ 发布/回执│ 通杀     │ 模型/凭据│ 签名取图     │ CDP 反代(免鉴)│  │
│  └──────────┴──────────┴──────────┴──────────┴──────────┴──────────┴──────────────┴───────────────┘  │
└───────────────────────────────────────────────────┬───────────────────────────────────────────────────┘
                                                    │
┌───────────────────────────────────────────────────▼───────────────────────────────────────────────────┐
│  编排层  app/orchestrator.py                                                                          │
│  任务循环 │ 目标状态机 │ worker 并发池 │ 心跳/超时收割 │ 重启恢复 │ 自动通杀 │  escalate 触发          │
└───┬───────────────┬────────────────┬───────────────────┬────────────────────────┬──────────────────────┘
    │               │                │                   │                        │
    │ ①资产测绘      │ ②挖掘           │ ③审核              │ ④人工复审结果            │ ⑤扩面
┌───▼─────────┐ ┌───▼──────────┐ ┌───▼──────────────┐ ┌──▼────────────┐ ┌────────▼──────────┐
│ collector   │ │ worker agent │ │ reviewer agent   │ │ 人（前端）      │ │ killsweep(通杀)    │
│ FOFA 语法   │ │ LLM + 工具集  │ │ LLM 裁决         │ │ passed/rejected│ │ 同款指纹→批量复现  │
│ 归属判定    │ │ 扒JS/发包/取证│ │ + 迷你复现会话    │ │ /deepening     │ │ →受影响清单        │
│ 教育范围过滤│ │ →finding     │ │ （只判可利用性）  │ └────────────────┘ └───────────────────┘
└───┬─────────┘ └───┬──────────┘ └───┬──────────────┘
    │               │                │
    │               │ 工具           │ 复现工具（同款，逐请求写删闸 ★）
    │        ┌──────▼───────┐ ┌──────▼──────────────────────────────┐
    │        │ http_request │ │ evidence_term ──┐                   │
│        │ run_shell    │ │ eval_js         │                     │
│        │ decode_        │ │ (无截图 sidecar) │                     │
    │        │ analyze_js   │ │ submit_finding  │   Xvfb+xterm 真键入 │
    │        │ decode_xform │ │ finish          │   → evidence/*.png  │
    │        └──────┬───────┘ └─────────────────┘                     │
    │               │                                                  │
┌───▼───────────────▼─────────────────────────────────────────────────▼────────────────────────────┐
│  外部世界                                                                                       │
│  FOFA API │ LLM 端点池（多 base_url 故障切换）│ 目标站（edu 资产）│  无外部提交目标           │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘

                                     ┌───────────────────────────────┐
                                     │  SQLite /app/data/autohunter.db│
                                     │  tasks · targets · findings   │
                                     │  reviews · task_events        │
                                     │  killsweeps · intel · settings│
                                     └───────────────────────────────┘
```

---

## 1. 阶段①：建任务 → 资产入队

```
 操作者
   │ 填任务：SRC类型(edu/企业) · 漏洞类型 · 范围规则 · 目标来源(FOFA/手动清单)
   │        · 并发数 · 深挖上限 · 模型 · 是否自动通杀
   ▼
POST /api/tasks ──► tasks 行（status=idle）
   │
   ▼
orchestrator.start(task)
   │
   ├─► collector（FOFA 模式）
   │     ├─ gen_query：意图 → 1 条最优 FOFA 语法
   │     ├─ fofa_search（引擎可切 fofoapi/fofax）
   │     ├─ judge_edu：资产是否属于教育行业（高校/中小学/主管部门）+ 归属主体
   │     ├─ 去重（dedup_key）· 低分过滤 · 同簇折叠
   │     └─ 手动清单模式：直接清洗入队
   │
   └─► targets 行（status=queued, priority_score, school/org）
         │
         └─► 队列就绪，进入阶段②
```

---

## 2. 阶段②：worker 挖掘（单目标生命周期）

```
              ┌───────────────── targets 状态机 ─────────────────┐
  queued ──► running ──► done(found/no_vuln)                      │
              │  ▲                                                 │
              │  └──── deepen 回炉（带审核指令，目标拉到队首）────┐  │
              ▼                                                    │  │
           timeout/fail ──► retry(≤N) ──► 硬骨头库(dead)           │  │
              └────────────────────────────────────────────────────┘  │
                                                                    │
worker agent（LLM 循环，单目标独占一个 worker_id + heartbeat）        │
  │                                                                  │
  ├─ 侦察：指纹/首页/robots/swagger/actuator/nacos/druid/.git/.env    │
  ├─ SPA → analyze_javascript（路由表/鉴权方式/硬编码 secret）        │
  ├─ 打穿门限：未授权→死规矩数据 │ 注入→注出库名表名 │ LFI→读配置     │
  │            上传→getshell/存储XSS │ 认证绕过→登进账号拿会话        │
  ├─ 取证：http_request 原始请求/响应包 + run_shell 命令输出        │
  ├─ check_duplicate_finding（同目标历史查重）                        │
  └─ submit_finding ──► findings 行 + evidence 目录 + task_events     │
                          │                                          │
                          ▼                                          │
                    dedup_key 撞库 ──► 旧 finding 标 superseded ◄─────┘
                          │
                          ▼
                    进入阶段③ 审核
```

---

## 3. 阶段③：reviewer 审核（三层，缺一不能进人工队列）

```
 findings 行（worker 交上来的成品）
   │
   ▼
① LLM 裁决  submit_review  →  verdict=accepted / ignored / deepen
   │                          severity_final · score · confidence
   │                          verdict = accepted / ignore / deepen
   │
   ├─► 系统改判（规则层，防止误杀/误收）
   │     ├─ 教育轰炸/SRC范围 → ignored
   │     ├─ 图床CDN当被黑   → ignored
   │     ├─ 无害写删证据齐  → 强制 accepted（不许因"没破坏真数据"驳回）
   │     └─ 半成品但入口真  → ignored 改 deepen（附定向指令）
   │
   ▼
② 现场复现（仅 accepted 且 高危/严重）
   │   ├─ 破坏性形态（drop/truncate/delete from/rm -rf/sqlmap dump）→ 整体跳过
   │   ├─ 其余 → 迷你 worker 会话（怀疑者人格、同款工具）
   │   │        └─ 逐请求写删闸：写/删类命令单独拦，读类命令正常复现 ★
   │   └─ 读类洞被打回 → 下发「鉴权对照协议」（三组对照 + 旁路回读）★
   │
   ▼
③ 复现结论
   ├─ reproduced=true  → 保留 accepted（confidence 才允许 confirmed）
   └─ reproduced=false → 强制降级 deepen(≤3.9)，禁未证实结论进人工队列
   │
   ▼
reviews 行（verdict + score + severity_final + reviewer_notes + deepen_directive）
```

---

## 4. 阶段④：人工复审（唯一的人工决策点 1）

```
 前端「复审队列」  GET /api/tasks/{id}/review-queue
   条件：verdict=accepted 且 user_status=pending   按 score 倒序
   │
   ├─ 通过   PATCH /api/results/{id} {user_status:"passed"}   ──► 触发 killsweep（若开启）
   ├─ 驳回   PATCH /api/results/{id} {user_status:"rejected"} ──► 进「已驳回」可回捞
   ├─ 继续深挖 POST /api/results/{id}/deepen {directive}       ──► 原 finding 标 superseded
   └─ 改分/改级/改文案 PATCH（user_severity / user_edits / user_notes）
   │
   ▼
 漏洞库「未提交」  GET /api/tasks/{id}/submit-list?submitted=false
   （passed 且 submitted=0，等人工点提交）
```

> 被 AI 打回的洞不会消失：`ignored/deepen` 落「AI 未采纳归档」，可 `POST /api/results/{id}/restore` 一键救回复审队列。

---

## 7. 数据落盘一览

| 路径 | 内容 | 谁写 |
|---|---|---|
| `/app/data/autohunter.db` | 任务/目标/finding/审核/事件/通杀/情报 | 全链路 |
| `/app/data/evidence/_cache/` | `<sha1>.json` + `.txt`（真跑过的请求/命令旁证） | http_request / run_shell |
| `/app/data/evidence/_cache/` | worker 真跑命令的截图缓存（键=命令 sha1[:16]） | worker / 发布器 |
| `/app/data/evidence/_exhibits/` | 实物证据源图（人脸照/证件照/后台截图） | worker（run_shell 下载） |
| `/app/data/cdp/DevToolsActivePort` | Edge CDP 端口文件（只读挂载） | Docker compose |

---

## 8. 关键接口速查

| 方法 | 路径 | 作用 |
|---|---|---|
| GET | `/api/tasks/{id}/review-queue` | 人工复审队列（accepted+pending） |
| GET | `/api/tasks/{id}/deepen-list` | 打回深挖的线索（含指令） |
| GET | `/api/tasks/{id}/archived` | AI 未采纳归档（可救回） |
| GET | `/api/tasks/{id}/submit-list?submitted=` | 漏洞库（未提交/已提交） |
| PATCH | `/api/results/{id}` | 复审裁决 / 改分 / 标已提交 |
| POST | `/api/results/{id}/deepen` | 人工定向深挖（原 finding superseded） |
| POST | `/api/results/{id}/restore` | 归档洞救回复审队列 |
| GET | `/api/cdp-ws` | CDP 同源 ws 反代（免鉴权） |

---

## 9. 今日修复（★ 标注位）

| # | 位置 | 症状 | 修法 |
|---|---|---|---|
| 2 | `write_proof.is_write_finding` | 读类洞被判写类，要求补「自建哨兵增删改」 | 剥 `createTime/updateBy` 字段名 + 看**主请求**（方法/URL 动词），GET 读接口不算写类 |
| 3 | `reviewer` 降级分支 | 读类洞被打回时下发写类指令 → worker 原地重挖 | 读类下发 `AUTHZ_READ_PROTOCOL`（三组鉴权对照） |
| 4 | `reviewer` 改判打分 | `min(...,7.4)` 把 3 万条身份证封在严重档外 | 改判只托底不封顶（严重 8.5 / 高危 7.0） |
| 6 | `list_evidence` | 面板「证据截图」5 张、detail 里 7 个位置 | 识别 `exhibit_*` 纳入 `shots`，`_materialize_exhibits` 让预览/发布共用同一批文件 |
| 7 | `prompts` 定级口径 | 密钥/哈希/改密三类洞判不准 | 融进原条目：密钥能利用就算 · 哈希拿到即算 · 改密必须登录实锤（自建账号闭环） |

---

## 10. 已知不一致（待处理）

- `6db3ce22`：已 `submitted=1` 但回执为空 → 已人工打回 `pending`，修复后重提。
- 9 条 `deepening` 高分洞（8.0~10.0）为误杀修复前的存量，需重裁。