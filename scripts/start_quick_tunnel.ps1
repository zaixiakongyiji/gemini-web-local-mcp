#Requires -Version 5.1
<#
.SYNOPSIS
    一键启动 gemini-web-local-mcp 本地服务与 Cloudflare 隧道（支持免费 trycloudflare.com 临时隧道与自有固定域名隧道）。

.DESCRIPTION
    自动检测项目虚拟环境、workspaces.json 配置文件、端口占用情况与 cloudflared 可执行文件，
    并拉起本地 Streamable HTTP MCP 服务及 HTTPS 公网隧道：
    - 默认模式：启动免费 trycloudflare.com 临时隧道（--quick-tunnel）
    - 自有域名 Named Tunnel：指定 -NamedTunnel <NAME_OR_UUID>（可配合 -PublicHostname）
    - 自有域名 Zero Trust Token：指定 -TunnelToken <TOKEN>（可配合 -PublicHostname）

.EXAMPLE
    .\scripts\start_quick_tunnel.ps1
    .\scripts\start_quick_tunnel.ps1 -Port 18766
    .\scripts\start_quick_tunnel.ps1 -RotateSecret
    .\scripts\start_quick_tunnel.ps1 -TunnelToken $env:CLOUDFLARE_TUNNEL_TOKEN -PublicHostname mcp.example.com
    .\scripts\start_quick_tunnel.ps1 -NamedTunnel gemini-local-mcp -PublicHostname mcp.example.com
#>
[CmdletBinding()]
param(
    [int]$Port = 18765,
    [string]$BindHost = "127.0.0.1",
    [string]$Config = "",
    [string]$Cloudflared = "",
    [string]$PublicHostname = "",
    [string]$NamedTunnel = "",
    [string]$TunnelToken = "",
    [switch]$RotateSecret
)

$ErrorActionPreference = "Stop"

# 统一终端 UTF-8 输出，避免中文日志乱码
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $OutputEncoding = [System.Text.Encoding]::UTF8
} catch {
    # 非交互宿主可能不支持设置 Console 编码，忽略即可
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VenvExe = Join-Path $RepoRoot ".venv\Scripts\gemini-web-local-mcp.exe"
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $VenvExe) -and -not (Test-Path $VenvPython)) {
    Write-Host "[错误] 未找到项目虚拟环境 (.venv)。请先在项目根目录执行：" -ForegroundColor Red
    Write-Host "  uv venv .venv" -ForegroundColor Yellow
    Write-Host "  uv pip install --python .\.venv\Scripts\python.exe -e ." -ForegroundColor Yellow
    exit 1
}

# 检测目标端口是否已被占用，提前给出清晰提示
$PortOccupied = $false
try {
    $TcpListener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Parse($BindHost), $Port)
    $TcpListener.Start()
    $TcpListener.Stop()
} catch {
    $PortOccupied = $true
}

if ($PortOccupied) {
    Write-Host "[错误] 本地地址 ${BindHost}:${Port} 已被其他进程占用。" -ForegroundColor Red
    Write-Host "请关闭占用进程，或改用其他端口启动，例如：" -ForegroundColor Yellow
    Write-Host "  .\scripts\start_quick_tunnel.ps1 -Port 18766" -ForegroundColor Cyan
    exit 1
}

# 查找 cloudflared 可执行文件：显式参数 -> PATH -> 仓库内 .tools\cloudflared.exe
$ResolvedCloudflared = ""
if ($Cloudflared) {
    if (Test-Path $Cloudflared) {
        $ResolvedCloudflared = (Resolve-Path $Cloudflared).Path
    } else {
        Write-Host "[错误] 指定的 cloudflared 路径不存在：$Cloudflared" -ForegroundColor Red
        exit 1
    }
} else {
    $Cmd = Get-Command cloudflared -ErrorAction SilentlyContinue
    if ($Cmd) {
        $ResolvedCloudflared = $Cmd.Source
    } else {
        $LocalTool = Join-Path $RepoRoot ".tools\cloudflared.exe"
        if (Test-Path $LocalTool) {
            $ResolvedCloudflared = $LocalTool
        }
    }
}

if (-not $ResolvedCloudflared) {
    Write-Host "[错误] 未找到 cloudflared。请任选以下方式安装后重试：" -ForegroundColor Red
    Write-Host "  方式 1（推荐）：winget install Cloudflare.cloudflared" -ForegroundColor Yellow
    Write-Host "  方式 2：从 Cloudflare Releases 下载 cloudflared-windows-amd64.exe 并放到 .tools\cloudflared.exe" -ForegroundColor Yellow
    exit 1
}

# 确定配置文件路径，如首次运行且未指定自定义路径则自动初始化
$EffectiveConfig = if ($Config) { $Config } else { Join-Path $RepoRoot "workspaces.json" }

function Invoke-BridgeCli {
    param([string[]]$CliArgs)
    if (Test-Path $VenvExe) {
        & $VenvExe @CliArgs
    } else {
        & $VenvPython -m gemini_web_local_mcp.cli @CliArgs
    }
}

if (-not (Test-Path $EffectiveConfig)) {
    Write-Host "[提示] 未检测到配置文件 $EffectiveConfig，正在自动初始化..." -ForegroundColor Cyan
    Invoke-BridgeCli -CliArgs @("init", "--config", $EffectiveConfig)
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[错误] 初始化配置文件失败。" -ForegroundColor Red
        exit $LASTEXITCODE
    }
    Write-Host "[提示] 请使用以下命令注册要开放给 Gemini 网页端的本地项目（支持免重启热生效）：" -ForegroundColor Yellow
    Write-Host "  .\.venv\Scripts\gemini-web-local-mcp.exe workspace add demo C:\Projects\demo-app --default" -ForegroundColor Cyan
}

if ($NamedTunnel -and $TunnelToken) {
    Write-Host "[错误] -NamedTunnel 与 -TunnelToken 不能同时指定，请仅选择其中一种固定域名隧道模式。" -ForegroundColor Red
    exit 1
}

# 组装启动参数
$ServeArgs = @(
    "serve",
    "--host", $BindHost,
    "--port", "$Port",
    "--config", $EffectiveConfig,
    "--cloudflared", $ResolvedCloudflared
)

if ($NamedTunnel) {
    $ServeArgs += @("--named-tunnel", $NamedTunnel)
    $TunnelModeLabel = "Cloudflare Named Tunnel ($NamedTunnel)"
} elseif ($TunnelToken) {
    $ServeArgs += @("--tunnel-token", $TunnelToken)
    $TunnelModeLabel = "Cloudflare Zero Trust Token 隧道"
} else {
    $ServeArgs += "--quick-tunnel"
    $TunnelModeLabel = "trycloudflare.com 临时隧道"
}

if ($PublicHostname) {
    $ServeArgs += @("--public-hostname", $PublicHostname)
}

if ($RotateSecret) {
    $ServeArgs += "--rotate-secret"
}

Write-Host "[启动] 正在拉起 gemini-web-local-mcp (${BindHost}:${Port}) 与 ${TunnelModeLabel}..." -ForegroundColor Green
Write-Host "[提示] 启动期间可另开终端执行 workspace add/remove 动态调整已注册项目，无需重启隧道。" -ForegroundColor DarkGray

Push-Location $RepoRoot
try {
    Invoke-BridgeCli -CliArgs $ServeArgs
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
