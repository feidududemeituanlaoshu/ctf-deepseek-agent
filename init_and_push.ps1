$ErrorActionPreference = "Stop"
$RepoUrl = "https://github.com/feidududemeituanlaoshu/ctf-deepseek-agent.git"

Set-Location -Path $PSScriptRoot

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    $gitDirs = @(
        "C:\Program Files\Git\cmd",
        "C:\Program Files (x86)\Git\cmd",
        "$env:LOCALAPPDATA\Programs\Git\cmd"
    )
    foreach ($dir in $gitDirs) {
        if (Test-Path (Join-Path $dir "git.exe")) {
            $env:PATH = "$dir;$env:PATH"
            break
        }
    }
}

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Error "未检测到 git 命令。请先在管理员终端运行: winget install --id Git.Git -e （在弹出的权限框点击“是”），然后再执行 .\init_and_push.ps1"
}

if (-not (Test-Path ".git")) {
    git init
}

# 确保配置了本地提交身份（若全局未配置则设置仓库级默认值）
$userName = git config user.name
if (-not $userName) {
    git config user.name "feidududemeituanlaoshu"
}
$userEmail = git config user.email
if (-not $userEmail) {
    git config user.email "feidududemeituanlaoshu@users.noreply.github.com"
}

git add .
git status

$hasCommit = git rev-parse --verify HEAD 2>$null
if (-not $hasCommit) {
    git commit -m "chore: initialize CTF DeepSeek Agent project structure"
}

git branch -M main

$existingOrigin = git remote get-url origin 2>$null
if ($existingOrigin) {
    git remote set-url origin $RepoUrl
} else {
    git remote add origin $RepoUrl
}

Write-Host "正在推送到远程仓库: $RepoUrl （首次推送可能会弹出 GitHub 登录授权窗口）..." -ForegroundColor Cyan
git push -u origin main
Write-Host "推送完成！" -ForegroundColor Green
