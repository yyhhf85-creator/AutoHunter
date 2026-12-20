# 打包 AutoHunter 发布件（镜像 + 编排 + 油猴 + 部署文档）

一次性把「别人装了 Docker 就能跑」的东西装进一个 zip。**不会**打包 `.env`（含 LLM Key）与数据卷（含目标与漏洞数据）。

## 用法

```powershell
# 在仓库根目录
pwsh -File scripts\export_release.ps1
# 指定版本号（默认取日期）与输出目录
pwsh -File scripts\export_release.ps1 -Tag v4b-20261106 -OutDir D:\release
# 只导出镜像 tar、不打 zip
pwsh -File scripts\export_release.ps1 -NoZip
```

产物（默认在 `release\` 下）：

```
release\
  ah-images-v4b-20261106.tar        两个镜像打在一个 tar 里（docker load 一次搞定）
  ah-release-v4b-20261106.zip       发给别人的完整包
    ├─ DEPLOY.md                    部署教程
    ├─ docker-compose.yml           发布版编排（image:，非 build:）
    ├─ .env.example                 配置模板（不含任何密钥）
    └─ README-先看这个.txt          三步启动速查
```

## 注意

- 镜像约 2.4 GB，`docker save` 出来的 tar 也差不多这么大；zip 基本压不动（层已压缩）。
- 导出前会先给镜像打上 `-Tag` 指定的版本 tag，导出不动你本地的 `:latest`。
- 目标机器需要 Docker Desktop（Windows/macOS）或 docker + compose 插件（Linux）。
