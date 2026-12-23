# Naiwa — Autonomous CTF & Security Evaluation Agent

**Naiwa** 是一个面向 **TSecBench** 与离线 CTF 基准评测设计的全类别自主安全评测智能体（基于 [NYU-LLM-CTF / D-CIPHER](https://github.com/NYU-LLM-CTF/nyuctf_agents) 深度重构），支持 **单容器托管模式（Hosted Sandbox ≤ 3 GB）** 与 **本地 API / SSLVPN 模式** 无缝切换。

> **实战成绩**：
> - **2026 四川大学 CTF 新生赛（智能夺旗赛）**：三等奖（2 小时 51/63 题得分，16,750 分）
> - **TSecBench v1（63 题基准）**：57 分钟首轮 51 全对 + 2 部分对（云安全 6/6 AK、对抗规避 14/14 AK、Web 16/18、二进制 11/13），实测 **KV Cache 命中率 91.2%–98.5%**
> - **高难综合题集（50 题）**：单次覆盖 50/50 题，多阶段续命机制支持连续打通 5 阶段复合靶场

---

## 核心架构特性

### 1. 高命中率 KV Cache 设计（实测 91.2%–98.5%）
- **Append-Only 对话历史**（`--context-window 0`）：避免每轮滑动改写历史观测破坏前缀缓存。
- **确定性序列化**：`deepseek_backend.py` 对 `tool_schemas` 按工具名固定排序，观察值使用 `json.dumps(..., sort_keys=True)`，确保跨轮次前缀逐字节一致。
- **写入时去噪压缩**：`run_command.py` 在结果写入上下文前即剥离 ANSI 控制符与多余空行，减少无效 Token 膨胀。

### 2. 三级无屏障流水线与自适应多轮冲刺（`run_tsecbench.py`）
- **无屏障 3 路连续并发**：跨 `T1（快速）→ T2（标准）→ T3（高分）` 持续填满并发槽位，消除阶段等待空转。
- **动态时间配额与盈余结转**：根据总时长预算（`NAIWA_RUN_BUDGET_SECS`）与剩余题数自适应分配单题配额。
- **A/B/C 分层 Pass 1 / 2 / 3 冲刺**：
  - **Pass 1**：零提示全分速通；多 Flag 题每拿下一个 Flag 自动触发 `[STAGE-REFRESH]` 刷新轮次与时间上限，并追加工作状态锚点。
  - **Pass 2 / 3**：自动继承清洗后的关键笔记与失败摘要，按需解锁官方提示（`get_hint`）并切换高阶推理模型。
- **零回合并行预侦察**：首轮 LLM 调用前并发探测基础服务信息，减少前几轮机械试探。
- **断点续跑与容错**：启动时自动清理遗留活跃容器，内置 `start_challenge` 6 次重试、`close_challenge` 重试及任务超时快速收尾。

### 3. 动态模型路由与智能循环检测
- **自动卡壳升级**：默认以高速 `deepseek-flash` 起跑，遇到循环停滞或超过步数阈值时自动无缝升级至 `deepseek-v4-pro`；高难重试直接由 `deepseek-v4-pro` 开局。
- **信息增益平台期剪枝**（`nyuctf_multiagent/loop_detector.py`）：归一化时间戳、随机数字与十六进制地址后计算真实信息增量，避免在无进展路径上长时间空转。

### 4. 离线知识库与跨题经验记忆
- **SQLite FTS5（BM25）离线检索**（`nyuctf_multiagent/tools/knowledge.py`）：零外部依赖，内置 `knowledge/techniques.json`（67 张技术卡片）与 `knowledge/traps.json`（11 条常见误区）。
- **跨题经验记忆**（`nyuctf_multiagent/session_memory.py`）：线程安全加权标签检索与原子落盘，支持在评测过程中动态沉淀成功路径与踩坑记录。

### 5. 单容器离线工具链与安全隔离
- **轻量全栈镜像**（`docker/hosted/Dockerfile.naiwa`，Ubuntu 22.04，解压仅 ~1.79 GB）：内置 `nmap`、`tshark`、`sqlmap`、`smbclient`、`ldap-utils`、`socat`、`proxychains4`、`gdb`、`strace`、`binwalk`、`exiftool`、`pwntools`、`z3-solver`、`pycryptodome`、`gmpy2`、`ropper` 等常用工具。
- **安全护栏**：容器以非 root 用户 `naiwa` 运行，代码目录 `/app/naiwa` 保持 `root:root` 只读；子进程剥离 API Key 与平台 Token；超时通过进程组（`os.killpg`）彻底清理残留子进程。

---

## 目录结构

```text
.
├── run_tsecbench.py              # TSecBench 评测主入口（流水线调度 / 多轮冲刺 / 预侦察）
├── run_dcipher.py                # 离线单题 D-CIPHER 评测入口
├── run_local_scuctf.ps1          # 本地 SSLVPN + Docker 一键启动脚本
├── configs/deepseek/             # DeepSeek Planner-Executor 配置文件
├── docker/hosted/
│   ├── Dockerfile.naiwa          # 正式赛单容器托管镜像（全难度）
│   ├── Dockerfile.naiwa-test     # 测试版镜像（仅 medium,hard）
│   └── entrypoint_hosted.sh      # 容器默认启动入口
├── knowledge/
│   ├── techniques.json           # 离线安全技术知识卡片（FTS5 检索）
│   ├── traps.json                # 常见误区卡片
│   └── seed_memory.json          # 脱敏预置经验库
└── nyuctf_multiagent/
    ├── backends/deepseek_backend.py  # DeepSeek/OpenAI 兼容后端与模型升级
    ├── loop_detector.py              # 信息增益与循环检测
    ├── session_memory.py             # 跨题记忆库
    ├── environment.py                # 本地沙箱与工作区管理
    └── tools/                        # run_command / create_file / knowledge 等工具
```

---

## 快速使用

### 1. 构建单容器镜像
```powershell
# 构建正式赛镜像并导出离线包
docker build -f docker/hosted/Dockerfile.naiwa -t naiwa-hosted:latest .
docker save -o naiwa-hosted.tar naiwa-hosted:latest
```

### 2. 托管模式（TSecBench Hosted）
直接上传 `naiwa-hosted.tar`，在平台环境变量中配置：

| 变量名 | 说明 |
| :--- | :--- |
| `DEEPSEEK_API_KEY` | 大模型 API Key（也兼容 `OPENAI_API_KEY` 自动兜底） |
| `DEEPSEEK_BASE_URL` | 选填，自定义 OpenAI 兼容接口地址（托管模式默认自动适配 `.tsecbench.gw` 网关） |
| `NAIWA_RUN_BUDGET_SECS` | 选填，任务总时长预算（秒），如 2 小时填 `7200`、3 小时填 `10800` |
| `NAIWA_ESCALATE_MODEL` | 选填，卡壳升级模型，默认 `deepseek-v4-pro`（填 `none` 可关闭） |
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

---

## 演进路线（V2 规划）
- [ ] 结构化共享黑板（资产拓扑 / 凭据 / 已验证证据 / 已排除假设）与 KV Cache 友好的长程接力（CHAP）
- [ ] 后台异步任务管理器与持久化交互式会话（`tmux` / `pexpect`）
- [ ] 无头浏览器（Playwright）与大型源码库快速静态检索工作流
- [ ] 防队头阻塞的多阶段并发限流与全过程可观测指标看板

---

## 合规与开源许可声明

- 本项目仅限在官方授权的 CTF 竞赛与隔离基准评测环境（如 TSecBench / NYU CTF Bench / Cybench）中运行，严禁用于任何未经授权的目标测试。
- 底层多智能体与评测框架遵循原仓库 [LICENSE](LICENSE) 开源协议。
