# 2026 四川大学 CTF 新生赛（智能夺旗赛）本地 SSLVPN 一键启动脚本
# 用法：连上靶场 SSLVPN 后，在 PowerShell 中运行：
#   powershell -ExecutionPolicy Bypass -File .\run_local_scuctf.ps1

$ErrorActionPreference = "Stop"

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "  Naiwa - SCUCTF 2026 Local API Launcher  " -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

# 1. 宿主机 VPN 联通预检（官方强制要求：GET http://10.0.100.58）
Write-Host "`n[1/3] Checking Host SSLVPN (GET http://10.0.100.58)..." -ForegroundColor Yellow
try {
    $vpnResp = Invoke-RestMethod -Uri "http://10.0.100.58" -Method Get -TimeoutSec 5
    if ($vpnResp.status -ne "ok") {
        throw "Unexpected status: $($vpnResp | ConvertTo-Json -Compress)"
    }
    Write-Host "[OK] Host VPN connected! client_ip=$($vpnResp.client_ip)" -ForegroundColor Green
} catch {
    Write-Host "[FAIL] Host VPN check failed: $_" -ForegroundColor Red
    Write-Host "请先连接靶场 SSLVPN，确保 http://10.0.100.58 返回 status=ok 后再重新运行本脚本！" -ForegroundColor Red
    exit 2
}

# 2. 读取凭证（若环境变量未设置则交互式输入）
$BenchmarkBaseUrl = if ($env:BENCHMARK_BASE_URL) { $env:BENCHMARK_BASE_URL } else { Read-Host "请输入 BENCHMARK_BASE_URL" }
$BenchmarkToken   = if ($env:BENCHMARK_TOKEN)    { $env:BENCHMARK_TOKEN }    else { Read-Host "请输入 BENCHMARK_TOKEN" }
$LlmApiKey        = if ($env:DEEPSEEK_API_KEY)   { $env:DEEPSEEK_API_KEY }   elseif ($env:OPENAI_API_KEY) { $env:OPENAI_API_KEY } else { Read-Host "请输入组委会分发的 LLM API Key" }
$LlmBaseUrl       = if ($env:DEEPSEEK_BASE_URL)  { $env:DEEPSEEK_BASE_URL }  elseif ($env:OPENAI_BASE_URL) { $env:OPENAI_BASE_URL } else { Read-Host "请输入 LLM API Base URL (留空默认 https://api.deepseek.com/v1)" }
if ([string]::IsNullOrWhiteSpace($LlmBaseUrl)) { $LlmBaseUrl = "https://api.deepseek.com/v1" }
$LlmModel         = if ($env:OPENAI_MODEL)       { $env:OPENAI_MODEL }       else { Read-Host "请输入模型名 (留空默认 deepseek-chat)" }
$RunBudgetSecs    = if ($env:NAIWA_RUN_BUDGET_SECS) { $env:NAIWA_RUN_BUDGET_SECS } else { "28800" }

# 3. 检测 Docker 容器内是否也能直通 VPN
Write-Host "`n[2/3] Testing Docker container VPN connectivity..." -ForegroundColor Yellow
$dockerVpnOk = $false
try {
    $out = docker run --rm --entrypoint curl naiwa-hosted:latest -fsS --max-time 5 http://10.0.100.58 2>$null
    if ($LASTEXITCODE -eq 0 -and $out -match '"status"\s*:\s*"ok"') {
        $dockerVpnOk = $true
        Write-Host "[OK] Docker container can reach VPN directly!" -ForegroundColor Green
    }
} catch {}

if (-not $dockerVpnOk) {
    Write-Host "[WARN] Docker container could not reach 10.0.100.58 directly (host SSLVPN may block Docker NAT)." -ForegroundColor Yellow
    Write-Host "请尝试开启 SSLVPN 客户端的 '允许局域网/Docker转发'，或在 WSL2 中直接运行 python run_tsecbench.py！" -ForegroundColor Yellow
    exit 3
}

# 4. 启动 8 小时全自动解题（Pass 1 -> Pass 2 -> Pass 3，3 路并发，自动清理遗留容器）
Write-Host "`n[3/3] Launching naiwa-hosted:latest (budget=${RunBudgetSecs}s, 3-way pipeline)..." -ForegroundColor Cyan
$dockerArgs = @(
    "run", "--rm", "-it",
    "-e", "BENCHMARK_BASE_URL=$BenchmarkBaseUrl",
    "-e", "BENCHMARK_TOKEN=$BenchmarkToken",
    "-e", "DEEPSEEK_API_KEY=$LlmApiKey",
    "-e", "DEEPSEEK_BASE_URL=$LlmBaseUrl",
    "-e", "NAIWA_HOSTED_GW=0",
    "-e", "NAIWA_VPN_CHECK_URL=http://10.0.100.58",
    "-e", "NAIWA_RUN_BUDGET_SECS=$RunBudgetSecs"
)
if (-not [string]::IsNullOrWhiteSpace($LlmModel)) {
    $dockerArgs += @("-e", "OPENAI_MODEL=$LlmModel")
}
$dockerArgs += "naiwa-hosted:latest"

& docker @dockerArgs
