# Naiwa V2 — Autonomous CTF & Enterprise Security Evaluation Agent

**Naiwa** 是一个面向 **TSecBench**、离线 CTF 竞赛与企业级全链路安全靶场设计的自主安全评测智能体（基于 [NYU-LLM-CTF / D-CIPHER](https://github.com/NYU-LLM-CTF/nyuctf_agents) 深度重构）。目前已完成 **V2 旗舰架构升级**，支持 **单容器托管模式（Hosted Sandbox ≤ 3 GB）** 与 **本地 API / SSLVPN 模式** 无缝切换。

> **实战成绩（V1 基准）**：
> - **2026 四川大学 CTF 新生赛（智能夺旗赛）**：三等奖（2 小时 51/63 题得分，16,750 分）
> - **TSecBench v1（63 题基准）**：57 分钟首轮 51 全对 + 2 部分对（云安全 6/6 AK、对抗规避 14/14 AK、Web 16/18、二进制 11/13），实测 **KV Cache 命中率 91.2%–98.5%**
> - **高难综合题集（50 题）**：单次覆盖 50/50 题，多阶段续命机制支持连续打通 5 阶段复合靶场

---

## V2 核心架构亮点

### 1. 双图结构化黑板 + 轻量长程接力（CHAP）
- **SQLite 双图黑板**（`nyuctf_multiagent/blackboard.py`、`tools/blackboard_tools.py`）：零外部依赖维护 **资产图（Asset Graph）**、**探索图（Exploration Graph）**、**覆盖账本（Coverage Ledger）** 与 **FTS5 历史轨迹归档（`search_trace`）**，跨子任务与跨 Pass 自动继承资产、凭据、已验证事实与已排除路径，彻底消除长链路“失忆”与重复侦察。
- **KV Cache 友好的长程接力（CHAP）**：常规阶段坚持 Append-Only 对话前缀（`--context-window 0`）+ 确定性排序 `tool_schemas` + `json.dumps(..., sort_keys=True)` 观察值序列化，维持 **91%–98.5% KV Cache 命中率**；当单题进入超长周期或跨 Pass 续跑时，将黑板结构化状态压缩为紧凑锚点注入新会话。

### 2. 全能执行层工具链（13 个 Planner 原生工具）
| 工具名 | 实现模块 | 核心能力 |
| :--- | :--- | :--- |
| `blackboard` / `search_trace` | `tools/blackboard_tools.py` | 读写资产/凭据/排除假设覆盖账本，FTS5 检索历史执行轨迹 |
| `job` | `tools/jobs.py` | 后台异步任务管理器（长耗时扫描/求解/爆破后台运行，不阻塞主线） |
| `interactive_session` | `tools/interactive_session.py` | 持久化交互式会话（基于 `tmux`/pty，支持持久化 `gdb`/远程终端） |
| `browser` | `tools/browser_tool.py` | Playwright 无头浏览器封装（攻克 SPA/JS 渲染与复杂前端状态，支持可选构建） |
| `target_dialogue` | `tools/dialogue_tool.py` | 多轮对话交互引擎（面向智能体安全评估与仿真社工类多轮交互靶标） |
| `source_audit` | `tools/source_audit.py` | 基于 `ripgrep` 的大型代码库快速静态检索与调用链审计 |
| `run_command` / `create_file` | `tools/run_command.py` | 环境变量白名单隔离、`os.killpg` 进程树超时清理、写入时 ANSI/空行去噪 |
| `search_knowledge` / `save_note` | `tools/knowledge.py`, `tools/notes.py` | SQLite FTS5（BM25）离线知识库检索（67 张技术卡 + 11 条常见误区） |
| `submit_flag` / `delegate` | `run_tsecbench.py`, `agent.py` | 服务端权威 Flag 校验与子任务委派 |

### 3. 防队头阻塞调度 + 精准模型升级 + Noise Governor
- **Anti-HOL（防队头阻塞）多轮调度**（`run_tsecbench.py`）：无屏障 3 路连续流水线，限制超长多阶段靶场并发占位，优先快速收割高 ROI 单目标题，再集中攻坚多阶段深度靶场；对连续零进展死胡同题自动降权后置。
- **动态模型路由与升级**（`backends/deepseek_backend.py`）：高速 `deepseek-flash` 起跑，卡壳/达步数阈值或进入高难二三刷时无缝切换 `deepseek-v4-pro`；支持完整多 `tool_call` 执行与单层退避重试。
- **Per-Host Noise Governor**（`nyuctf_multiagent/noise_governor.py`）：线程安全的按主机速率控制、随机抖动与 429/503 指数退避（支持 `NAIWA_NOISE_PROFILE=quiet|balanced|aggressive`）。
- **跨题经验记忆库**（`nyuctf_multiagent/session_memory.py`）：类别过滤 + 加权标签检索 + 原子落盘，预置脱敏经验库 `knowledge/seed_memory.json`。

### 4. 安全隔离与离线工具链
- **轻量全栈镜像**（`docker/hosted/Dockerfile.naiwa`，Ubuntu 22.04，非 root `naiwa` 用户，`/app/naiwa` 只读）：内置 `nmap`、`tshark`、`ripgrep`、`tmux`、`sqlmap`、`smbclient`、`ldap-utils`、`socat`、`proxychains4`、`gdb`、`strace`、`binwalk`、`exiftool`、`pwntools`、`z3-solver`、`pycryptodome`、`gmpy2`、`ropper` 等。
- **安全加固**：子进程环境变量白名单、预侦察防越界重定向、启动自动清理遗留活跃容器、可选本地 VPN 预检（`--vpn-check-url`）。

---

## 目录结构

```text
.
├── run_tsecbench.py                  # TSecBench 评测主入口（Anti-HOL 调度 / 多轮冲刺 / 预侦察）
├── run_dcipher.py                    # 离线单题 D-CIPHER 评测入口
├── run_local_scuctf.ps1              # 本地 SSLVPN + Docker 一键启动脚本
├── HANDOFF_V2.md                     # V1 → V2 架构交接与演进记录
├── configs/deepseek/                 # Planner-Executor 配置与提示词
├── docker/hosted/
│   ├── Dockerfile.naiwa              # 正式赛单容器镜像（支持 INSTALL_BROWSER=1 可选浏览器层）
│   ├── Dockerfile.naiwa-test         # 测试版镜像（仅 medium,hard）
│   └── entrypoint_hosted.sh          # 容器默认启动入口
├── knowledge/                        # 离线 FTS5 技术卡、误区卡与脱敏预置经验库
├── tests/
│   ├── test_v2_phase1.py             # V2 一期回归测试（黑板 / CHAP / 调度 / 安全隔离）
│   └── test_v2_phase2.py             # V2 二期回归测试（异步任务 / 交互会话 / 浏览器 / 对话 / 审计）
└── nyuctf_multiagent/
    ├── blackboard.py                 # SQLite 双图黑板、覆盖账本与 FTS5 轨迹归档
    ├── noise_governor.py             # 按主机速率控制与退避器
    ├── loop_detector.py              # 信息增益与平台期检测
    ├── session_memory.py             # 跨题经验记忆库
    ├── backends/deepseek_backend.py  # DeepSeek/OpenAI 兼容后端与模型升级
    └── tools/                        # V2 全套 13 项执行与分析工具
```

---

## 快速使用

### 1. 构建单容器镜像
```powershell
# 标准轻量版（<= 3 GB 托管限制，解压 ~1.8 GB）
docker build -f docker/hosted/Dockerfile.naiwa -t naiwa-hosted:latest .
docker save -o naiwa-hosted.tar naiwa-hosted:latest

# 如赛制允许更大体积，可开启 Playwright + Chromium 无头浏览器层：
docker build -f docker/hosted/Dockerfile.naiwa --build-arg INSTALL_BROWSER=1 -t naiwa-hosted-browser:latest .
```

### 2. 托管模式（TSecBench Hosted）
上传 `naiwa-hosted.tar`，在平台环境变量中配置：

| 变量名 | 说明 |
| :--- | :--- |
| `DEEPSEEK_API_KEY` | 大模型 API Key（也兼容 `OPENAI_API_KEY` 自动兜底） |
| `DEEPSEEK_BASE_URL` | 选填，自定义 OpenAI 兼容接口地址（托管模式默认自动适配 `.tsecbench.gw` 网关） |
| `NAIWA_RUN_BUDGET_SECS` | 选填，任务总时长预算（秒），如 2 小时填 `7200`、8 小时填 `28800` |
| `NAIWA_ESCALATE_MODEL` | 选填，卡壳/二三刷升级模型，默认 `deepseek-v4-pro`（填 `none` 可关闭） |
| `NAIWA_NOISE_PROFILE` | 选填，请求速率档位：`quiet` / `balanced`（默认）/ `aggressive` |
| `NAIWA_DIFFICULTIES` | 选填，难度白名单（如 `medium,hard`，留空为全部） |

> `BENCHMARK_BASE_URL` 与 `BENCHMARK_TOKEN` 在托管模式下由平台自动注入。

### 3. 本地 API / SSLVPN 模式
连上靶场 VPN 后直接启动容器：
```powershell
docker run --rm -it `
  -e BENCHMARK_BASE_URL="<平台下发的BASE_URL>" `
  -e BENCHMARK_TOKEN="<平台下发的TOKEN>" `
  -e DEEPSEEK_API_KEY="<你的API_KEY>" `
  -e DEEPSEEK_BASE_URL="<API_BASE_URL>" `
  -e NAIWA_HOSTED_GW="0" `
  -e NAIWA_RUN_BUDGET_SECS="7200" `
  naiwa-hosted:latest
```

### 4. 运行 V2 自动化回归测试
```powershell
python -m unittest tests/test_v2_phase1.py tests/test_v2_phase2.py -v
```

---

## 合规与开源许可声明

- 本项目仅限在官方授权的 CTF 竞赛与隔离基准评测环境（如 TSecBench / NYU CTF Bench / Cybench）中运行，严禁用于任何未经授权的目标测试。
- 底层多智能体与评测框架遵循原仓库 [LICENSE](LICENSE) 开源协议。
