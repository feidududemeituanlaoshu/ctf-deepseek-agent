param(
    [switch]$BuildImage
)

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

$dockerBin = "docker"
$localDocker = "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin\docker.exe"
if (-not (Get-Command docker -ErrorAction SilentlyContinue) -and (Test-Path $localDocker)) {
    $env:PATH = "$(Split-Path $localDocker);$env:PATH"
}

Write-Host "=== 1. 创建环境变量文件 .env（如不存在） ===" -ForegroundColor Cyan
if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "已从 .env.example 生成 .env，请填入你的 DEEPSEEK_API_KEY！" -ForegroundColor Yellow
}

Write-Host "=== 2. 安装 Python 依赖与本地可编辑包 ===" -ForegroundColor Cyan
python -m pip install -e .
python -m pip uninstall -y pathlib 2>$null | Out-Null

Write-Host "=== 3. 检查并创建 Docker 隔离网络 ctfnet ===" -ForegroundColor Cyan
$nets = docker network ls --format "{{.Name}}"
if ($nets -notcontains "ctfnet") {
    docker network create ctfnet
    Write-Host "已创建网络: ctfnet" -ForegroundColor Green
} else {
    Write-Host "网络 ctfnet 已存在，跳过。" -ForegroundColor Green
}

if ($BuildImage) {
    Write-Host "=== 4. 构建全方向离线沙箱镜像 ctfenv:multiagent ===" -ForegroundColor Cyan
    docker build -t ctfenv:multiagent -f docker/multiagent/Dockerfile docker/multiagent
} else {
    Write-Host "提示: 如需构建离线工具箱镜像（含 Ghidra / radare2 / SageMath / pwntools），请运行: .\setup_windows.ps1 -BuildImage" -ForegroundColor Yellow
}

Write-Host "=== 5. 运行环境自检 ===" -ForegroundColor Cyan
python check_env.py
