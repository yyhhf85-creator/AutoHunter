# AutoHunter · hunt 版（PostgreSQL）部署说明

> 这是 **只挖洞/只审核/只通杀** 的版本：不含补天提交链路、不含截图 sidecar。
> 数据库已从 SQLite 换成 **PostgreSQL**，多任务并行挖洞不再出现 `database is locked`。
>
> 只对**你有授权的资产**使用。平台会真实发包，扫未授权目标后果自负。

---

## 1. 你需要准备什么

| 项 | 要求 | 说明 |
|---|---|---|
| Docker | Docker Desktop（Win/macOS）或 docker + compose 插件（Linux） | 唯一硬依赖 |
| 硬件 | **4 核 8G 起**（想跑 20 并发就 8 核 8G），磁盘 ≥ 20G | 镜像约 1.1G + PG 数据随挖洞增长 |
| 大模型 Key | 任意支持 tool calling 的端点（DeepSeek / OpenAI / 兼容网关） | 不给 Key 平台起不来 |
| 浏览器 | 任意 | 只用来开面板 |

---

## 2. 三步启动

```bash
# 1) 配环境
cp .env.example .env          # Windows: Copy-Item .env.example .env

# 打开 .env，至少填这三项：
#   PG_PASSWORD=<自定义强密码>        ← 必填，不填 PG 容器直接起不来
#   LLM_API_KEY=sk-xxxx              ← 必填，挖掘全靠它
#   AUTOHUNTER_API_TOKEN=<随机长串>   ← 强烈建议，不设等于控制台裸奔

# 2) 构建并启动（首次 10~20 分钟，主要在拉依赖）
docker compose up -d --build

# 3) 看状态：两个容器都 Up，ah-pg 显示 healthy
docker compose ps
```

打开 **http://localhost:18800**，Token 填 `.env` 里的 `AUTOHUNTER_API_TOKEN`。

> 换端口：`.env` 里改 `AUTOHUNTER_HOST_PORT`。
> 换 PG 密码：改 `.env` 的 `PG_PASSWORD` 后，需要同时改 `DB_URL` 里的密码段，并重建 pg 卷（`docker volume rm <项目>_pg_data`）。

---

## 3. 架构

```
autohunter (18800)  ──asyncpg──>  postgres:16 (5432, 容器内网)
        │                              │
        └── 面板 + API + 挖洞引擎        └── 全部数据（9 张表）
```

- `ah-pg` 只在内网暴露，宿主不映射端口
- `DB_URL` 由 compose 自动拼装：`postgresql+asyncpg://${PG_USER}:${PG_PASSWORD}@postgres:5432/${PG_DB}`
- PG 参数已按 8G 机器调好：`shared_buffers=1GB`、`max_connections=100`

---

## 4. 从旧版 SQLite 迁移数据（可选）

如果你之前跑的是 SQLite 版本，想保留历史目标/漏洞：

```bash
# 1) 停任务（面板点停止），然后做一致性快照（不要硬拷正在写的库）
docker exec <旧容器名> python -c \
  "import sqlite3;s=sqlite3.connect('/app/data/autohunter.db',timeout=60);d=sqlite3.connect('/app/data/_old.db');s.backup(d);d.close()"

# 2) 起 PG（不启应用）
docker compose up -d postgres

# 3) 迁移 + 自动校验（9 张表行数/主键/抽样字段三项对比）
docker compose run --rm autohunter python scripts/pg_migrate.py \
  --sqlite /app/data/_old.db \
  --pg "postgresql+psycopg://${PG_USER}:${PG_PASSWORD}@postgres:5432/${PG_DB}"

# 4) 启动应用
docker compose up -d
```

说明：
- 迁移脚本会**先预检字段长度**（SQLite 不校验长度，PG 会），有问题会直接中止并打印是哪张表哪个列——不会产生半截数据
- 重复执行要加 `--truncate`（否则拒绝往非空表灌数据）
- 只校验不迁移：加 `--verify-only`

---

## 5. 并发调参

并发单位是**全系统 worker 总数**，不是单任务。

```ini
# 8 核 8G 机器的推荐值
AUTOHUNTER_WORKER_MAX_CONCURRENCY=24   # 全局信号量，系统自动算只有 16，要上 20+ 必须手动抬
TARGET_HEARTBEAT_INTERVAL=60           # 心跳写库间隔（秒）

# 工具级限流：8 核上限，别调太大，否则 CPU 全耗在扫描器互相抢片上
TOOL_LIMIT_NUCLEI=3
TOOL_LIMIT_NMAP=2
TOOL_LIMIT_SQLMAP=2
TOOL_LIMIT_HTTPX=4
```

注意：**各任务的 concurrency 之和要 ≥ 你想要的并发数**，否则全局信号量永远填不满（看着配了 20，实际 8 个在跑）。

---

## 6. 常见问题

**Q：`docker compose up` 报 `PG_PASSWORD` 缺失**
`.env` 里必须写 `PG_PASSWORD=...`。compose 里用了 `${PG_PASSWORD:?...}`，不填直接拒绝启动——这是故意的，不允许空密码跑起来。

**Q：端口 18800 被占**
`.env` 改 `AUTOHUNTER_HOST_PORT=18810`。

**Q：同时装了旧版和新版，容器打架**
服务器上旧版 compose 项目名可能是 `autohunter-hunt`。所有命令带上 `-p <项目名>` 明确指定，否则会起出一套**空数据卷**的新项目。

**Q：备份/恢复按钮报 `找不到 pg_dump`**
镜像里已装 `postgresql-client`。如果你是自己在旧镜像上改的，需要重新 `docker compose build`。

**Q：想清空重来**
```bash
docker compose down -v      # 连数据一起删，慎用
```

---

## 7. 数据与安全

- `.env` 含 LLM Key 与访问 Token，**不要发给别人**
- 数据卷（`*_pg_data` / `*_ah_data`）含目标与漏洞数据，迁移/分享时注意
- 面板默认鉴权由 `AUTOHUNTER_API_TOKEN` 控制，公网部署**必须设**
