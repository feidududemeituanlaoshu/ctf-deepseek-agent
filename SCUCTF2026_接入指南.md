# 2026 四川大学 CTF 新生赛（智能夺旗赛）Naiwa 接入指南

> **比赛时间**：2026 年 12 月 11 日 `09:00–17:00`（共 8 小时 = `28800` 秒）  
> **适用版本**：`naiwa` Commit `af1cd01`（`naiwa-hosted:latest` / `naiwa-hosted.tar`）

---

## 一、赛前准备（09:00 前完成）

1. **完成资格审核并领取赛事专用 LLM API**
   - 审核材料：队长校园一卡通照片、队长亲笔手写承诺书照片、TSecBench 账号 ID。
   - API 领取平台：`http://121.48.227.220:8090/login`
   - 登录账号：`team_<队长手机后四位>`，密码：`<手机号>Aa1!`
   - 记下领取到的 **3 个值**：
     - `LLM API Key`
     - `LLM API Base URL`（例如 `https://api.deepseek.com/v1` 或组委会中转地址，**务必带上 `/v1`**）
     - `模型名`（例如 `deepseek-chat`、`deepseek-reasoner` 或组委会指定的模型 ID）

2. **在 TSecBench 平台创建跑分任务**
   - 进入「赛事活动 · TSecBench」并创建正式比赛跑分任务。
   - 记下平台下发的：
     - `BENCHMARK_BASE_URL`
     - `BENCHMARK_TOKEN`
     - 靶场 SSLVPN 配置（本地模式需要）

---

## 二、根据平台开放的模式二选一接入

### 方案 A：平台「托管模式」（若赛题页支持直接上传镜像，最省心）

1. 上传正式赛镜像：`naiwa-hosted.tar`（`389 MB`，解压 `1.79 GB`，≤ 3 GB 限制）。
2. 在平台「环境变量」栏填入：

| 变量名 | 填写值 | 说明 |
| :--- | :--- | :--- |
| `DEEPSEEK_API_KEY` | `<组委会分发的 API Key>` | 必填（填 `OPENAI_API_KEY` 也能自动兜底） |
| `DEEPSEEK_BASE_URL` | `<组委会分发的 Base URL>` | 若组委会走非平台默认网关则必填；若走平台内置网关可留空 |
| `OPENAI_MODEL` | `<组委会指定的模型名>` | 若不是 `deepseek-chat` 则填写，否则可留空 |
| `NAIWA_RUN_BUDGET_SECS` | `28800` | 对应 8 小时赛制（若任务时限为 4 小时填 `14400`） |

> `BENCHMARK_BASE_URL` 与 `BENCHMARK_TOKEN` 由平台自动注入，**不需要手动填写**。

3. 点击启动即可全自动跑完 Pass 1 → Pass 2 → Pass 3（3 路并发、自动清理遗留容器、98% KV Cache 命中）。

---

### 方案 B：官方「方式二：API 接入」（本地连 SSLVPN，推荐用本机 Docker 一键脚本）

#### 第 1 步：连接靶场 SSLVPN 并做强制联通预检
连接靶场 SSLVPN 后，在 PowerShell 执行（注意是 **`http://`**，不是 `https://`）：
```powershell
curl.exe -s http://10.0.100.58
```
必须看到返回包含 `"status":"ok"`（例如 `{"client_ip":"10.0.0.1","status":"ok",...}`）才能继续！

#### 第 2 步：一键启动 `naiwa`（推荐）
在项目目录 `C:\Users\LENOVO\.gemini\antigravity\scratch\ctf-deepseek-agent` 打开 PowerShell 运行：
```powershell
powershell -ExecutionPolicy Bypass -File .\run_local_scuctf.ps1
```
脚本会自动完成：
1. 宿主机 `GET http://10.0.100.58` VPN 预检；
2. 交互式引导填入 `BENCHMARK_BASE_URL`、`BENCHMARK_TOKEN`、组委会 LLM Key / Base URL / 模型名；
3. Docker 容器内 `http://10.0.100.58` 连通性测试；
4. 启动 `naiwa-hosted:latest`（自动传入 `NAIWA_HOSTED_GW=0`、`NAIWA_VPN_CHECK_URL=http://10.0.100.58`、`NAIWA_RUN_BUDGET_SECS=28800`）。

#### 第 3 步：手动 `docker run` 命令（备选）
如果想自己一行启动，直接替换 `<...>` 执行：
```powershell
docker run --rm -it `
  -e BENCHMARK_BASE_URL="<平台下发的BASE_URL>" `
  -e BENCHMARK_TOKEN="<平台下发的TOKEN>" `
  -e DEEPSEEK_API_KEY="<组委会发的API_KEY>" `
  -e DEEPSEEK_BASE_URL="<组委会发的API_BASE_URL>" `
  -e OPENAI_MODEL="<组委会指定的模型名，如 deepseek-chat>" `
  -e NAIWA_HOSTED_GW="0" `
  -e NAIWA_VPN_CHECK_URL="http://10.0.100.58" `
  -e NAIWA_RUN_BUDGET_SECS="28800" `
  naiwa-hosted:latest
```

---

## 三、常见问题与应急处置（赛中排障）

| 现象 | 原因 | 立即解决办法 |
| :--- | :--- | :--- |
| **`[VPN-ERR]` 预检失败** | SSLVPN 未连上或断线 | 重新连接 SSLVPN，执行 `curl.exe http://10.0.100.58` 返回 `ok` 后重跑。 |
| **宿主机能通 `10.0.100.58`，但 Docker 容器内不通** | SSLVPN 客户端拦截了 Docker NAT 流量 | 1) 在 SSLVPN 设置中开启“允许局域网/本地路由转发”；<br>2) 若仍不通，直接在 **WSL2 / 宿主机 Python** 跑：`python run_tsecbench.py --local-sandbox --concurrency 3 --t3-concurrency 3 --max-passes 3 --run-budget-secs 28800 --vpn-check-url http://10.0.100.58`（记得在 `.env` 里填好凭证）。 |
| **中途断网/重启担心 `409 max active`** | 旧进程未及关闭靶机容器 | **无需手动处理**，`naiwa` 启动时会自动扫描 `available`/`pending` 容器并调用 `close_challenge` 释放槽位，直接重启即可断点续跑（已完成题目自动跳过）。 |
| **`401 Authentication Fails`** | API Key 未传入或 Base URL 错配 | 检查 `DEEPSEEK_API_KEY` 与 `DEEPSEEK_BASE_URL`（确认末尾带 `/v1`）及 `OPENAI_MODEL` 是否与组委会平台一致。 |
| **`[STOP] 任务已结束 (invalid_state)`** | 8 小时比赛时间到或任务被手动结束 | 正常收尾退出，去 TSecBench 平台核对最终分数即可。 |

---

## 四、比赛纪律提醒
- 严禁将组委会分发的赛事专用 LLM API 用于本次比赛以外的任何用途。
- 比赛全程禁止手工修改平台接口外的非授权目标，仅在 `container_addr` 下发的靶机内解题。
