# CTF DeepSeek Agent

基于官方推荐的开源评测框架 **[NYU CTF / D-CIPHER](https://github.com/NYU-LLM-CTF/nyuctf_agents)** 深度适配 **Windows + Docker + 离线内网 DeepSeek（R1 规划 + V3 执行）** 的参赛版智能体工程。

## 核心改造亮点

1. **原生 DeepSeek 双模型后端（[deepseek_backend.py](nyuctf_multiagent/backends/deepseek_backend.py)）**：
   - 默认采用 **`deepseek-reasoner`（Planner 规划师）+ `deepseek-chat`（Executor 执行手）** 协同架构。
   - 支持 `.env` 环境变量直接覆盖内网接口地址（`DEEPSEEK_BASE_URL`）与内网自定义模型名（`DEEPSEEK_CHAT_MODEL` / `DEEPSEEK_REASONER_MODEL`）。
   - 内置 429/网络抖动指数退避重试，修复了严格 OpenAI 代理下 `content: null` 校验报错与 R1 采样参数兼容问题。
2. **Windows 宿主机兼容修复**：
   - 修复了宿主机向 Linux 容器拷贝附件时的 POSIX 路径斜杠问题（[environment.py](nyuctf_multiagent/environment.py)）。
   - 修复了中文 Windows 默认 GBK 编码导致的 YAML 提示词加载与 JSON 日志落盘 `UnicodeEncodeError` 问题。
   - 修复了 [Dockerfile](docker/multiagent/Dockerfile) 缺失 `unzip` 及 Shell 脚本 CRLF 换行符问题。
3. **开箱即用的六大方向配置（`configs/deepseek/`）**：
   - 预置 `crypto`、`web`、`rev`、`pwn`、`forensics`、`misc` 全方向 Planner-Executor 配置文件。

---

## 快速上手（Windows PowerShell）

### 1. 一键安装 Python 依赖与创建 Docker 网络
```powershell
.\setup_windows.ps1
```

### 2. 配置 DeepSeek API Key
编辑项目根目录生成的 `.env` 文件，填入你的 `DEEPSEEK_API_KEY`（若是赛场内网接口，同时修改 `DEEPSEEK_BASE_URL`），然后测试连通性：
```powershell
python check_env.py --ping-api
```

### 3. 构建全方向离线工具箱沙箱镜像
> 镜像内置 Ubuntu 22.04 + Ghidra 11 无头反编译脚本、radare2、GDB、SageMath、pwntools、angr、sqlmap 等全套工具，首次构建约需 10～20 分钟，赛前构建好后可通过 `docker save -o ctfenv_multiagent.tar ctfenv:multiagent` 导出离线包带入断网考场。
```powershell
.\setup_windows.ps1 -BuildImage
```

### 4. 运行单题评测（D-CIPHER 双模型模式）
```powershell
# 自动按题目方向加载 configs/deepseek/<category>_planner_executor.yaml
python run_dcipher.py --dataset <你的赛题dataset.json路径> --challenge <题目名称> --debug

# 若考场只提供一个通用对话模型，可命令行一键指定全部使用 deepseek-chat：
python run_dcipher.py --dataset <dataset.json> --challenge <题目名称> --planner-model deepseek-chat --executor-model deepseek-chat
```

---

## 合规与开源许可声明

- 本项目仅限在官方授权的 CTF 竞赛与隔离基准评测环境（如 NYU CTF Bench / Cybench / TSecBench）中运行。
- 底层多智能体与评测框架遵循原仓库 [LICENSE](LICENSE) 开源协议。
