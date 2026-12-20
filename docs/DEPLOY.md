# AutoHunter 部署教程（给别人看的那份）

> AI 自主漏洞挖掘平台。本教程假设你**没有源码**，只有发布包（镜像 tar + 配置模板 + 油猴脚本）。
> 全程只需要 Docker，不需要装 Python / Node。
>
> 只对**你有授权的资产**使用。平台会真实发包，扫未授权目标后果自负。

---

## 1. 你需要准备什么

| 项 | 要求 | 说明 |
|---|---|---|
| Docker | Docker Desktop（Win/macOS）或 docker + compose 插件（Linux） | 唯一硬依赖 |
| 硬件 | 4 核 8G 起，磁盘 ≥ 15G | 两个镜像打成一个 tar 约 570MB（解压后约 2.4G），数据卷会随挖洞增长 |
| 大模型 Key | 任意支持 tool calling 的端点（DeepSeek / OpenAI / 通义 / Kimi / 兼容网关） | 不给 Key 平台起不来（挖掘全靠它） |
| 浏览器 | 任意 | 只用来开面板；挖洞本身不需要浏览器 |

---

## 2. 方式 A：镜像包部署（推荐，5 分钟）

发布包解开后是这样的（文件名里的 `<版本>` 是日期串，如 `v20261106`）：

```
DEPLOY.md                      ← 本文
docker-compose.yml             ← 已配好 image:，不用改
.env.example                   ← 配置模板（不含任何密钥）
ah-images-<版本>.tar           ← 两个镜像（约 2.4GB）
README-START-HERE.txt          ← 三步速查
```

```bash
# 1) 载入镜像（约 570MB，1~3 分钟，之后不用再做）
docker load -i ah-images-<版本>.tar

# 2) 建配置
cp .env.example .env        # Windows PowerShell: Copy-Item .env.example .env
# 打开 .env，至少填这两项：
#   LLM_API_KEY=sk-xxxx                         ← 必填
#   AUTOHUNTER_API_TOKEN=<一串随机长串>          ← 强烈建议，不设等于控制台裸奔

# 3) 启动
docker compose up -d

# 4) 看状态（应显示 Up）
docker compose ps
```

打开 **http://localhost:18800**，Token 填 `.env` 里那个 `AUTOHUNTER_API_TOKEN`。

> 想换端口：`.env` 里改 `AUTOHUNTER_HOST_PORT=18800`。

---

## 3. 方式 B：源码构建（要改代码才用）

```bash
# 需要 Docker 即可（前端在镜像里构建，本机不用装 node）
cp .env.example .env     # 同样填 LLM_API_KEY / AUTOHUNTER_API_TOKEN
docker compose up -d --build
```

首次构建 10~20 分钟（要下 node/python 基础镜像 + nuclei/httpx/sqlmap）。
**改了 Python 代码**：`docker cp` 后 `docker restart autohunter` 只对容器生效，`docker compose up -d` 会把镜像里的旧代码盖回来——要么继续用 `docker restart`，要么重新 `--build`。

---

## 4. `.env` 关键项（其余保持默认即可）

```ini
# ---- 必填 ----
LLM_API_KEY=sk-xxxx
LLM_BASE_URL=https://api.deepseek.com/v1     # 换厂商就改这里
LLM_MODEL=deepseek-chat

# ---- 强烈建议 ----
AUTOHUNTER_API_TOKEN=用一串 32+ 位随机串         # 控制台全权限
# AUTOHUNTER_READ_TOKEN=...                    # 可选：只读账号（看板/GET）
# AUTOHUNTER_OBSERVER_TOKEN=...                # 可选：观摩（只看运行概况）

# ---- 想用 FOFA 自动找资产就填 ----
FOFA_KEY=你的fofa key

# ---- 端口 ----
AUTOHUNTER_HOST_PORT=18800
```

模型不支持原生 function calling 时（返回说不支持 tools），把它改成「提示词模拟」：

```ini
AUTOHUNTER_TOOL_COMPAT=prompt
```

多端点/多 Key 轮询：`LLM_PROVIDER_MODE=pool` + 填 `LLM_PROVIDERS_JSON`（模板里有注释示例）。

---

## 5. 自检：确认真的起来了

```bash
# 主服务（应返回 {"total":..,"submitted":..}）
curl -s http://localhost:18800/api/vulns/stats -H "X-AutoHunter-Token: 你的TOKEN"

curl -s http://localhost:18801/healthz
```

界面里能看到这些就说明链路正常：

- 左上 **任务** 能新建任务
- **复审队列 / 漏洞库** 标签能点开
- 右上设置里能「测试连接」模型

---

## 8. 数据、备份、迁移

| 内容 | 位置 | 说明 |
|---|---|---|
| 数据库 | Docker 卷 `ah_data` → `/app/data/autohunter.db` | 任务/目标/漏洞/审核记录 |
| 证据图 | 同卷 `/app/data/evidence/` | 终端截图、归属图、人脸照等实物证据 |

**日常备份**：界面「设置 → 导出数据库」；**迁移整机**：

```bash
docker run --rm -v ah_data:/data -v "$PWD":/backup alpine tar czf /backup/ah-data.tgz -C /data .
# 新机器恢复
docker run --rm -v ah_data:/data -v "$PWD":/backup alpine sh -c "tar xzf /backup/ah-data.tgz -C /data"
```

⚠ 数据卷里有别人系统的**真实身份证号/人脸照**。别打包发给别人，别传到公网。

---

## 9. 升级

```bash
docker load -i ah-images-<新版本>.tar
# compose 里的 AH_VERSION 改成新 tag（或保持 latest 重新打 tag）
docker compose up -d
```

数据在卷里，升级不动数据。回滚就是 `docker load` 回旧 tar 再 `up -d`。

---

## 10. 故障排查

| 现象 | 原因 / 处理 |
|---|---|
| 打开页面一直转圈 / 提示 token 无效 | 浏览器的 Token 与 `.env` 的 `AUTOHUNTER_API_TOKEN` 不一致；改完 `.env` 要 `docker compose up -d` 让容器重启 |
| 任务一直派不出去 / worker 无输出 | 看「运行日志」里的 LLM 报错：Key 无效、余额不足、或模型不支持 tools（改 `AUTOHUNTER_TOOL_COMPAT=prompt`） |
| 提交时报「网络不给力 113」 | **不是网络问题**，是极验「操作频繁」风控。等 30~120 秒再试，或降低批量条数 |
| 点了提交但页面刷新没了 | 脚本版本旧：真按钮是 `#tijiao`，旧版点的是摆设链接 `#btnSub`。更新脚本 |
| 滑块一直不过 | 确认 CDP 通（`/api/cdp-ws` 返回 ok）；确认浏览器**只有一条**远程调试连接（脚本已做多路复用，多开浏览器会打架） |
| 端口被占 | 改 `.env` 的 `AUTOHUNTER_HOST_PORT` |
| 容器起来就退出 | `docker compose logs --tail=80 autohunter`；多半是 `.env` 格式错（值里有空格或引号没转义） |

---

## 11. 用之前先看这三条

1. **只测授权资产**（自己单位 / SRC 范围 / 客户委托 / 靶场）。平台会真实发包、真实上传、真实提交，不看范围会出事。
2. **别把 `.env` 和数据卷发给别人**——前者是 Key，后者是别人的隐私数据。
3. **别对外网暴露控制台**。真要远程用，走 SSH 隧道或内网穿透 + 强 Token，别直接端口映射到公网。
