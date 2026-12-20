#requires -Version 5.1
<#
.SYNOPSIS
  打包 AutoHunter · hunt 版（PostgreSQL）发布件。

.DESCRIPTION
  默认打「源码包」：别人拿到后 docker compose up -d --build 即可，不需联网拉额外镜像层（除基础镜像）。
  加 -WithImage 会把本地 autohunter:latest 一起 docker save 进去（约 1.1GB），对方 docker load 后免构建。

  不打包：.env（含密钥）、数据卷（含目标/漏洞数据）、.git。
  默认只打包当前 git HEAD 的内容，避免把未提交的调试文件带出去。

.EXAMPLE
  pwsh -File scripts\export_release_hunt.ps1
  pwsh -File scripts\export_release_hunt.ps1 -Tag pg-v1 -WithImage
#>
param(
  [string]$Tag = ("v" + (Get-Date -Format "yyyyMMdd")),
  [string]$OutDir = "",
  [switch]$WithImage,
  [switch]$FromWorktree
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $RepoRoot "release" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$stage = Join-Path $OutDir "AutoHunter-hunt-pg-$Tag"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

function Step($m) { Write-Host "[export] $m" -ForegroundColor Cyan }

# ---------- 1. 导出来源 ----------
if ($FromWorktree) {
  Step "从工作树复制（含未提交改动）"
  $src = $RepoRoot
} else {
  Step "从 git HEAD 导出（保证是已提交的干净版本）"
  $src = Join-Path $OutDir ".src-$Tag"
  if (Test-Path $src) { Remove-Item -Recurse -Force $src }
  New-Item -ItemType Directory -Force -Path $src | Out-Null
  $tar = Join-Path $OutDir ".src-$Tag.tar"
  cmd /c "git -C `"$RepoRoot`" archive --format=tar --output=`"$tar`" HEAD"
  if ($LASTEXITCODE -ne 0) { throw "git archive 失败" }
  cmd /c "tar -xf `"$tar`" -C `"$src`""
  Remove-Item $tar -Force
}

$skipDirs = @('.git', '__pycache__', 'node_modules', 'release', 'data',
              '_data_tmp', '_work_tmp', '.venv', 'venv', 'dist')
$skipFiles = @('.env', '*.pyc', '*.db', '*.db-wal', '*.db-shm', '*.log')

$robocopyArgs = @($src, $stage, '/E', '/NFL', '/NDL', '/NJH', '/NJS', '/NP')
foreach ($d in $skipDirs) { $robocopyArgs += @('/XD', (Join-Path $src $d)) }
foreach ($f in $skipFiles) { $robocopyArgs += @('/XF', $f) }
Step "复制文件"
& robocopy @robocopyArgs | Out-Null
if ($LASTEXITCODE -ge 8) { throw "robocopy 失败（exit $LASTEXITCODE）" }

# 部署文档升到顶层，方便对方一眼看到
$deploy = Join-Path $stage "docs\DEPLOY-PG.md"
if (Test-Path $deploy) { Copy-Item $deploy (Join-Path $stage "DEPLOY.md") -Force }

# ---------- 2. 版本标记 ----------
$gitHead = (git -C $RepoRoot rev-parse --short HEAD)
$buildInfo = @"
AutoHunter · hunt 版（PostgreSQL）
版本      : $Tag
git       : $gitHead
打包时间  : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
数据库    : PostgreSQL 16（容器内网，不映射宿主端口）
包含      : 挖洞 / 审核 / 通杀（不含补天提交、不含截图 sidecar）
"@
Set-Content -Path (Join-Path $stage "BUILD-INFO.txt") -Value $buildInfo -Encoding UTF8

$startHere = @"
AutoHunter · hunt 版（PostgreSQL）$Tag
========================================

三步启动（需要 Docker Desktop 或 docker + compose）：

  1) 配环境
       cp .env.example .env          (Windows: Copy-Item .env.example .env)
     打开 .env 至少填三项：
       PG_PASSWORD=<自定义强密码>       ← 必填，不填 PG 起不来
       LLM_API_KEY=sk-xxxx             ← 必填
       AUTOHUNTER_API_TOKEN=<随机长串>  ← 强烈建议

  2) 构建并启动（首次 10~20 分钟）
       docker compose up -d --build

  3) 打开面板
       http://localhost:18800
       Token 填你设的 AUTOHUNTER_API_TOKEN

硬件建议：4 核 8G 起；想跑 20 并发用 8 核 8G。
并发口径：AUTOHUNTER_WORKER_MAX_CONCURRENCY 是「全系统 worker 总数」。

从旧 SQLite 版迁数据 → 见 DEPLOY.md 第 4 节（scripts/pg_migrate.py，自带校验）。
详细说明与排错 → DEPLOY.md

安全提醒：只对你有授权的资产使用。本包不含任何密钥与历史数据。
"@
Set-Content -Path (Join-Path $stage "START-HERE.txt") -Value $startHere -Encoding UTF8

# ---------- 3. 可选：带上镜像 ----------
$imageTar = $null
if ($WithImage) {
  Step "docker save autohunter:latest"
  $have = docker images --format "{{.Repository}}:{{.Tag}}"
  if ($have -notcontains "autohunter:latest") { throw "本地没有 autohunter:latest，先 build" }
  $imageTar = Join-Path $stage "ah-images-$Tag.tar"
  docker save -o $imageTar "autohunter:latest"
  if ($LASTEXITCODE -ne 0) { throw "docker save 失败" }
}

# ---------- 4. 清单 ----------
Step "生成 SHA256 清单"
$lines = Get-ChildItem $stage -Recurse -File | Where-Object { $_.Name -ne "MANIFEST.sha256" } | ForEach-Object {
  $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
  $rel = $_.FullName.Substring($stage.Length + 1).Replace('\', '/')
  "$h  $rel"
}
Set-Content -Path (Join-Path $stage "MANIFEST.sha256") -Value $lines -Encoding UTF8

# ---------- 5. 压缩 ----------
$zip = Join-Path $OutDir "AutoHunter-hunt-pg-$Tag.zip"
Step "压缩 → $zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
if ($WithImage) {
  cmd /c "tar -czf `"$OutDir\AutoHunter-hunt-pg-$Tag.tar.gz`" -C `"$OutDir`" `"AutoHunter-hunt-pg-$Tag`""
} else {
  Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -CompressionLevel Optimal
}

# 清理临时源
if (-not $FromWorktree) { Remove-Item -Recurse -Force $src -ErrorAction SilentlyContinue }

Step "完成，产物："
Get-ChildItem $OutDir -File | Sort-Object Name | ForEach-Object {
  "  {0,-46} {1,8:N1} MB" -f $_.Name, ($_.Length / 1MB)
}
Write-Host ""
Write-Host "发给别人：AutoHunter-hunt-pg-$Tag.zip" -ForegroundColor Green
Write-Host "不要发 .env（含 Key/Token），不要发数据卷（含目标与漏洞数据）" -ForegroundColor Yellow
