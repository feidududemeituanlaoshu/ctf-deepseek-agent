# CTF DeepSeek Agent

面向**断网环境 + 全方向（Web / Crypto / Misc / Reverse / Pwn）**自动化评测的轻量级 CTF 智能体框架。

## 目录结构

```text
ctf-deepseek-agent/
├── agent/              # 核心引擎（LLM双模解析、ReAct主循环、Router分流、R1反思钩子）
├── docker/             # 全方向离线工具箱 Dockerfile 与辅助脚本（Ghidra Headless等）
├── knowledge/          # 五大方向高密度离线速查卡（Markdown，零依赖按需注入）
├── tasks/              # 赛题输入配置示例与本地测试题清单
├── logs/               # 运行轨迹（JSONL）与断点续跑状态（已加入 .gitignore）
├── .env.example        # 环境变量配置模板（进场 10 秒适配内网接口）
├── requirements.txt    # 宿主机极简 Python 依赖
└── init_and_push.ps1   # 首次关联 GitHub 远程仓库并推送的脚本
```

## 快速启动

1. 复制环境变量模板并填入接口配置：
   ```powershell
   Copy-Item .env.example .env
   ```
2. 安装依赖（断网环境可使用离线 `wheels/` 目录安装）：
   ```powershell
   pip install -r requirements.txt
   ```
3. 运行批量解题任务（Day 1 核心代码就绪后启用）：
   ```powershell
   python -m agent.main --tasks tasks/sample_tasks.json
   ```

## 安全声明

本项目仅用于官方授权的 CTF 网络安全竞赛与隔离靶场基准测试（如 Cybench / TSecBench）。
