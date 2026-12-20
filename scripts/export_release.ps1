#requires -Version 5.1
<#
.SYNOPSIS
  打包 AutoHunter 发布件：两个镜像 + 发布版编排 + .env 模板 + 油猴脚本 + 部署教程 → 一个 zip。

.DESCRIPTION
  不会打包 .env（含 LLM Key / Token）与数据卷（含目标与漏洞数据）。
  导出不动你本地的 :latest tag，只额外打一个版本 tag。

.EXAMPLE
  pwsh -File scripts\export_release.ps1
  pwsh -File scripts\export_release.ps1 -Tag v4b-20261106 -OutDir D:\release
  pwsh -File scripts\export_release.ps1 -NoZip
#>
param(
  [string]$Tag = ("v" + (Get-Date -Format "yyyyMMdd")),
  [string]$OutDir = "",
  [switch]$NoZip
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $RepoRoot "release" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

function Step($msg) { Write-Host "[export] $msg" -ForegroundColor Cyan }

# ---------- 1. 检查镜像 ----------
Step "检查本地镜像 autohunter:latest / ah-shotter:latest"
$have = docker images --format "{{.Repository}}:{{.Tag}}" | ForEach-Object { $_.Trim() }
foreach ($need in @("autohunter:latest", "ah-shotter:latest")) {
  if ($have -notcontains $need) {
    throw "缺少镜像 $need —— 先在仓库根目录跑：docker compose -p autohunter build"
  }
}

# ---------- 2. 打版本 tag ----------
Step "打版本 tag：autohunter:$Tag / ah-shotter:$Tag"
docker tag autohunter:latest "autohunter:$Tag" | Out-Null
docker tag ah-shotter:latest "ah-shotter:$Tag" | Out-Null

# ---------- 3. 导出镜像（两个打进一个 tar） ----------
$tarPath = Join-Path $OutDir "ah-images-$Tag.tar"
Step "docker save → $tarPath（实测约 570MB，共用层会去重）"
docker save -o $tarPath "autohunter:$Tag" "ah-shotter:$Tag"
if ($LASTEXITCODE -ne 0) { throw "docker save 失败" }

# ---------- 4. 组装发布目录 ----------
$stage = Join-Path $OutDir "ah-release-$Tag"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path $stage | Out-Null
Step "组装发布目录 $stage"

function Copy-Required($src, $dstName) {
  if (-not (Test-Path $src)) { throw "缺少文件：$src" }
  Copy-Item $src (Join-Path $stage $dstName) -Force
}

Copy-Required (Join-Path $RepoRoot "docs\DEPLOY.md") "DEPLOY.md"
Copy-Required (Join-Path $RepoRoot "docker-compose.release.yml") "docker-compose.yml"
Copy-Required (Join-Path $RepoRoot ".env.example") ".env.example"
Copy-Required (Join-Path $RepoRoot "scripts\butian-userscript.user.js") "butian-userscript.user.js"
Copy-Item $tarPath (Join-Path $stage "ah-images-$Tag.tar") -Force

# 版本号写进 .env 模板，让 compose 用同名标签
$envExample = Join-Path $stage ".env.example"
$txt = Get-Content $envExample -Raw -Encoding UTF8
if ($txt -notmatch "(?m)^AH_VERSION=") {
  $txt = "`r`n# 本发布包的镜像版本（docker load 后 compose 用这个 tag）`r`nAH_VERSION=$Tag`r`n" + $txt
  Set-Content -Path $envExample -Value $txt -Encoding UTF8 -NoNewline
}

$startHere = @"
AutoHunter 发布包 $Tag
=====================================

三步启动（Windows 装 Docker Desktop / Linux 装 docker + compose 插件）：

  1) 载入镜像（约 2.4GB，第一次慢）
       docker load -i ah-images-$Tag.tar

  2) 建配置：把 .env.example 复制成 .env，然后至少填两项
       LLM_API_KEY        = 你的大模型 API Key（必填）
       AUTOHUNTER_API_TOKEN = 一串随机长串（强烈建议，不设等于控制台裸奔）

  3) 启动
       docker compose up -d

  4) 浏览器打开  http://localhost:18800
       Token 填你刚设的 AUTOHUNTER_API_TOKEN

详细步骤、补天自动提交与油猴安装、故障排查 → 看 DEPLOY.md

安全提醒：只对你有授权的资产使用。本包不含任何密钥与历史数据。
"@
Set-Content -Path (Join-Path $stage "README-START-HERE.txt") -Value $startHere -Encoding UTF8

# ---------- 5. 打包 zip ----------
if (-not $NoZip) {
  $zipPath = Join-Path $OutDir "ah-release-$Tag.zip"
  Step "压缩 → $zipPath"
  if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
  Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zipPath -CompressionLevel Fastest
}

# ---------- 6. 汇总 ----------
Step "完成。产物："
Get-ChildItem $OutDir | Sort-Object Name | ForEach-Object {
  "  {0,-42} {1,8:N1} MB" -f $_.Name, ($_.Length / 1MB)
}
Write-Host ""
Write-Host "发给别人：只发 ah-release-$Tag.zip 即可（内含镜像 tar）" -ForegroundColor Green
Write-Host "不要把 .env 发出去（含 LLM Key / Token），也不要把 data 卷发出去（含目标与漏洞数据）" -ForegroundColor Yellow
