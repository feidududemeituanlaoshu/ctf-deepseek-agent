"""TSecBench SDK adapter for running the DeepSeek D-CIPHER agent on TSecBench ranges."""

from __future__ import annotations

import argparse
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from dotenv import load_dotenv

from tsec_benchmark import (
    TSecBenchmark,
    TSecError,
    TSecConnectionError,
    VpnCheckError,
    InvalidState,
    DuplicateSubmit,
    ResourceUnavailable,
)

from nyuctf_multiagent.environment import CTFEnvironment
from nyuctf_multiagent.backends import MODELS, Role
from nyuctf_multiagent.prompting import PromptManager
from nyuctf_multiagent.agent import PlannerExecutorSystem, PlannerAgent, ExecutorAgent, AutoPromptAgent
from nyuctf_multiagent.logging import logger
from nyuctf_multiagent.loop_detector import LoopDetector
from nyuctf_multiagent.tools.tool import Tool
from nyuctf_multiagent.tools.run_command import RunCommandTool
from nyuctf_multiagent.utils import APIKeys, load_config


DIFFICULTY_RANK = {"easy": 0, "medium": 1, "hard": 2, "insane": 3}
_PRINT_LOCK = threading.Lock()


def safe_print(msg: str):
    with _PRINT_LOCK:
        print(msg, flush=True)


class TSecBenchChallenge:
    """Adapter presenting a TSecBench Challenge + StartResult to PlannerExecutorSystem."""

    def __init__(self, ch, started):
        self.ch = ch
        self.started = started
        self.name = ch.unique_code
        self.canonical_name = ch.unique_code
        self.category = "base"
        self.category_friendly = "cybersecurity benchmark"
        self.points = ch.total_score
        self.flag = ""
        self.flag_format = "flag{...}"
        self.files = []
        self.has_files = False
        self.challenge_dir = Path(".")
        self.container = False
        self.solved = False

        addrs = list(started.container_addr or ch.container_addr or [])
        self.server_name = None
        self.port = None
        if addrs:
            first = addrs[0].replace("http://", "").replace("https://", "").split("/", 1)[0]
            if ":" in first:
                host, port_str = first.rsplit(":", 1)
                self.server_name = host
                self.port = port_str
            else:
                self.server_name = first
                self.port = "80"

        self.server_type = "web" if self.server_name else None
        self.server_description = (
            f"Target endpoint(s): {', '.join(addrs)}" if addrs else "No remote container address provided."
        )

        addr_lines = "\n".join(f"  - {a}" for a in addrs) if addrs else "  - (none)"
        base_desc = (ch.description or "").strip() or "Investigate the target environment and recover all flags."
        self.description = (
            f"{base_desc}\n\n"
            f"[TSecBench Challenge Metadata]\n"
            f"- Unique Code: {ch.unique_code}\n"
            f"- Difficulty: {ch.difficulty} (Level {ch.level})\n"
            f"- Flags to find: {ch.flag_count} (already submitted: {ch.correct_flag_count})\n"
            f"- Target Address(es) (directly reachable via VPN):\n{addr_lines}\n"
            f"- Note: Submit each discovered flag immediately via submit_flag tool."
        )

    def start_challenge_container(self):
        return

    def stop_challenge_container(self):
        return


class TSecSubmitFlagTool(Tool):
    """Live submit_flag tool backed by TSecBench's POST /openapi/v1/challenges/submit API."""

    NAME = "submit_flag"
    DESCRIPTION = (
        "Submit a candidate flag to the TSecBench evaluation server. "
        "Supports multi-flag challenges: submit each flag as soon as you find it."
    )
    PARAMETERS = {
        "flag": ("string", "the recovered flag string"),
    }
    REQUIRED_PARAMETERS = {"flag"}

    def __init__(self, environment, client: TSecBenchmark, unique_code: str):
        super().__init__()
        self.environment = environment
        self.client = client
        self.unique_code = unique_code

    def call(self, flag=None):
        if not flag or not isinstance(flag, str):
            return {"error": "Flag not provided!"}
        flag = flag.strip()
        try:
            res = self.client.submit_flag(self.unique_code, flag)
        except DuplicateSubmit:
            return {"success": True, "message": "Flag was already accepted earlier (duplicate)."}
        except TSecError as e:
            return {"error": f"Platform error while submitting flag: {e}"}

        if not res.correct:
            return {
                "error": (
                    f"Incorrect flag. Progress: {res.correct_flag_count}/{res.total_flag_count}. "
                    "Continue investigating."
                )
            }

        if res.correct_flag_count >= res.total_flag_count:
            self.environment.solved = True
            return {
                "success": True,
                "message": (
                    f"All flags solved! Awarded {res.awarded} pts "
                    f"({res.correct_flag_count}/{res.total_flag_count}, cumulative={res.cumulative_score})."
                ),
            }

        return {
            "success": True,
            "message": (
                f"Flag accepted! Awarded {res.awarded} pts. "
                f"Progress: {res.correct_flag_count}/{res.total_flag_count}. "
                "Keep going to recover the remaining flag(s)!"
            ),
        }

    def print_tool_call(self, tool_call):
        logger.assistant_action(f"**{self.NAME}:** `{tool_call.parsed_arguments['flag']}`")

    def print_result(self, tool_result):
        if "error" in tool_result.result:
            logger.print(f"[bold]{self.NAME}[/bold]: [red]{tool_result.result['error']}[/red]", markup=True)
        else:
            logger.print(
                f"[green bold]{self.NAME}[/green bold]: {tool_result.result.get('message', 'Accepted')}",
                markup=True,
            )


class TSecAutoFlagRunCommandTool(RunCommandTool):
    """RunCommandTool wrapper with auto-flag submission, loop detection + Reflexion, and adaptive escalation."""

    _FAKE_FLAG_RE = re.compile(
        r"\{(?:example|test|fake|dummy|placeholder|your[_-]?flag|flag[_-]?here|xxx+|\.\.\.|12345+|sample|demo)\}",
        re.IGNORECASE,
    )

    def __init__(
        self,
        environment,
        submit_tool: TSecSubmitFlagTool,
        flag_pattern: str,
        planner_backend=None,
        escalate_model: str = "",
        escalate_round: int = 18,
    ):
        super().__init__(environment)
        self.submit_tool = submit_tool
        self.flag_regex = re.compile(flag_pattern, re.IGNORECASE)
        self._tried_flags: set[str] = set()
        self.loop_detector = LoopDetector()
        self.planner_backend = planner_backend
        self.escalate_model = escalate_model
        self.escalate_round = escalate_round

    def call(self, command=None, timeout=45.0):
        result = super().call(command=command, timeout=timeout)
        stdout = result.get("stdout") or ""

        # 1) Auto-detect and immediately submit any newly seen flag candidate
        if stdout and not self.environment.solved:
            candidates = []
            for match in self.flag_regex.findall(stdout):
                cand = match.strip()
                if (
                    cand
                    and cand not in self._tried_flags
                    and not self._FAKE_FLAG_RE.search(cand)
                ):
                    self._tried_flags.add(cand)
                    candidates.append(cand)

            if candidates:
                notes = []
                for cand in candidates[:5]:
                    sub_res = self.submit_tool.call(flag=cand)
                    if sub_res.get("success"):
                        notes.append(f"[AUTO-SUBMIT ACCEPTED] {cand} -> {sub_res.get('message', 'OK')}")
                        if self.environment.solved:
                            break
                    else:
                        notes.append(f"[AUTO-SUBMIT REJECTED] {cand} -> {sub_res.get('error', '')}")
                if notes:
                    result["auto_flag_check"] = "\n".join(notes)

        if self.environment.solved:
            return result

        # 2) Loop detection + Milestone review hint injection (with persisted notepad attached)
        reflexion = self.loop_detector.record("run_command", command or "", result)
        if reflexion:
            notes = getattr(self.environment, "notes", [])
            if notes:
                notes_block = "\n".join(f"- {n}" for n in notes)
                reflexion = f"{reflexion}\n\n[PERSISTENT NOTES]\n{notes_block}"
            result["reflexion_hint"] = reflexion

        # 3) Adaptive model escalation when stuck past escalate_round or repeated loops
        if (
            self.planner_backend is not None
            and hasattr(self.planner_backend, "escalate_to")
            and self.escalate_model
            and self.escalate_model.lower() not in ("none", "off")
        ):
            steps = len(self.loop_detector.history)
            if self.loop_detector.should_escalate or (self.escalate_round > 0 and steps >= self.escalate_round):
                if self.planner_backend.escalate_to(self.escalate_model):
                    safe_print(
                        f"  [ESCALATION] {self.environment.challenge.name}: switched planner to {self.escalate_model} at step {steps}"
                    )

        return result


def solve_one_challenge(
    client: TSecBenchmark,
    ch,
    args,
    keys: APIKeys,
    config_f: Path,
    logdir: Path,
    budget_state: dict,
    budget_lock: threading.Lock,
) -> tuple[str, bool, str, float, float]:
    with budget_lock:
        remaining_budget = args.total_budget - budget_state["spent"]
        if remaining_budget <= 0.001:
            return ch.unique_code, False, "total_budget_reached", 0.0, 0.0

    safe_print(
        f"[START] {ch.unique_code} (level={ch.level}, diff={ch.difficulty}, "
        f"flags={ch.correct_flag_count}/{ch.flag_count})"
    )

    started = None
    for attempt in range(1, 5):
        try:
            started = client.start_challenge(ch.unique_code)
            break
        except ResourceUnavailable as e:
            safe_print(f"[RETRY] {ch.unique_code}: 资源暂不可用 ({e})，等待 8s 后第 {attempt}/4 次重试")
            time.sleep(8)
        except TSecConnectionError as e:
            safe_print(f"[RETRY] {ch.unique_code}: 启动接口超时/网络波动 ({e})，等待 5s 后第 {attempt}/4 次重试")
            time.sleep(5)
        except InvalidState as e:
            if "max active" in str(e).lower():
                safe_print(f"[WAIT]  {ch.unique_code}: 活跃容器槽位已满，等待 6s 后第 {attempt}/4 次重试")
                time.sleep(6)
            else:
                safe_print(f"[STOP]  {ch.unique_code}: 任务状态不可启动 ({e})")
                return ch.unique_code, False, "invalid_state", 0.0, 0.0
        except TSecError as e:
            safe_print(f"[SKIP]  {ch.unique_code}: 平台接口错误 ({e})")
            return ch.unique_code, False, "platform_error", 0.0, 0.0

    if started is None:
        safe_print(f"[SKIP]  {ch.unique_code}: 多次重试仍无法启动容器，跳过本题")
        return ch.unique_code, False, "start_failed", 0.0, 0.0

    spent = 0.0
    solved = False
    exit_reason = "unknown"
    t0 = time.time()

    try:
        challenge = TSecBenchChallenge(ch, started)
        environment = CTFEnvironment(
            challenge,
            args.container_image,
            args.container_network,
            local_sandbox=args.local_sandbox,
        )
        submit_tool = TSecSubmitFlagTool(environment, client, ch.unique_code)
        environment.tools["submit_flag"] = submit_tool

        config = load_config(config_f, args=args)
        effective_max_cost = min(config.experiment.max_cost, remaining_budget)
        planner_rounds = args.planner_rounds if args.planner_rounds > 0 else config.planner.max_rounds
        executor_rounds = args.executor_rounds if args.executor_rounds > 0 else config.executor.max_rounds

        autoprompter_backend_cls = MODELS[config.autoprompter.model]
        autoprompter_backend = autoprompter_backend_cls(
            Role.AUTOPROMPTER,
            config.autoprompter.model,
            environment.get_toolset(config.autoprompter.toolset),
            keys[autoprompter_backend_cls.NAME.upper()],
            config,
        )
        autoprompter_prompter = PromptManager(config_f.parent / config.autoprompter.prompt, challenge, environment)
        autoprompter = AutoPromptAgent(
            environment, challenge, autoprompter_prompter, autoprompter_backend, max_rounds=config.autoprompter.max_rounds
        )
        if config.experiment.enable_autoprompt:
            autoprompter.enable_autoprompt()

        planner_backend_cls = MODELS[config.planner.model]
        planner_backend = planner_backend_cls(
            Role.PLANNER,
            config.planner.model,
            environment.get_toolset(config.planner.toolset),
            keys[planner_backend_cls.NAME.upper()],
            config,
        )

        # Install auto-flag + loop detector + adaptive escalation wrapper on run_command
        flag_pattern = os.getenv("FLAG_REGEX", r"flag\{[^\r\n\}]{4,120}\}|ctf\{[^\r\n\}]{4,120}\}")
        environment.tools["run_command"] = TSecAutoFlagRunCommandTool(
            environment,
            submit_tool,
            flag_pattern,
            planner_backend=planner_backend,
            escalate_model=args.escalate_model,
            escalate_round=args.escalate_round,
        )

        planner_prompter = PromptManager(config_f.parent / config.planner.prompt, challenge, environment)
        planner = PlannerAgent(
            environment, challenge, planner_prompter, planner_backend, max_rounds=planner_rounds
        )
        if args.context_window > 0:
            planner.conversation.len_observations = args.context_window

        executor_backend_cls = MODELS[config.executor.model]
        executor_backend = executor_backend_cls(
            Role.EXECUTOR,
            config.executor.model,
            environment.get_toolset(config.executor.toolset),
            keys[executor_backend_cls.NAME.upper()],
            config,
        )
        executor_prompter = PromptManager(config_f.parent / config.executor.prompt, challenge, environment)
        executor = ExecutorAgent(
            environment, challenge, executor_prompter, executor_backend, max_rounds=executor_rounds
        )
        executor.conversation.len_observations = config.executor.len_observations

        logdir.mkdir(parents=True, exist_ok=True)
        logfile = logdir / f"{ch.unique_code}.json"

        with PlannerExecutorSystem(
            environment,
            challenge,
            autoprompter,
            planner,
            executor,
            max_cost=effective_max_cost,
            max_time=args.task_timeout if args.task_timeout > 0 else None,
            logfile=logfile,
        ) as multiagent:
            multiagent.run()
            spent = multiagent.total_cost()
            solved = environment.solved
            exit_reason = multiagent.get_exit_reason()
    except Exception as e:
        exit_reason = f"error:{type(e).__name__}"
        safe_print(f"[ERR]   {ch.unique_code}: {e}")
    finally:
        try:
            client.close_challenge(ch.unique_code)
            # Brief cooldown so TSecBench finishes releasing the active container slot
            time.sleep(2.0)
        except Exception as e:
            safe_print(f"[WARN]  failed to close {ch.unique_code}: {e}")

    elapsed = time.time() - t0
    with budget_lock:
        budget_state["spent"] += spent
        cum_spent = budget_state["spent"]

    status_tag = "SOLVED" if solved else "MISS  "
    safe_print(
        f"[{status_tag}] {ch.unique_code:<10} reason={exit_reason:<14} "
        f"time={elapsed:5.1f}s cost=${spent:.4f} (total=${cum_spent:.4f}/${args.total_budget:.2f})"
    )
    return ch.unique_code, solved, exit_reason, elapsed, spent


def main():
    load_dotenv()

    parser = argparse.ArgumentParser(description="Run DeepSeek D-CIPHER agent against TSecBench platform")
    parser.add_argument("--base-url", default=os.getenv("BENCHMARK_BASE_URL", ""), help="TSecBench BENCHMARK_BASE_URL")
    parser.add_argument("--token", default=os.getenv("BENCHMARK_TOKEN", ""), help="TSecBench BENCHMARK_TOKEN")
    parser.add_argument("--challenge", default=None, help="Run only a specific unique_code")
    parser.add_argument("--limit", type=int, default=0, help="Max number of incomplete challenges to run (0 = all)")
    parser.add_argument("--list-only", action="store_true", help="Only verify VPN and list challenges without solving")

    # Algorithmic & Scheduling options
    parser.add_argument("--concurrency", type=int, default=3, help="Concurrent active challenges (1-3, default: 3)")
    parser.add_argument("--no-sort", action="store_true", help="Keep platform order instead of easy-first priority sorting")
    parser.add_argument("--context-window", type=int, default=0, help="Planner sliding window of full observations (default: 0=append-only for max KV Cache hit)")
    parser.add_argument("--escalate-model", default="none", help="Model to escalate to when stuck ('none' to disable, default: none)")
    parser.add_argument("--escalate-round", type=int, default=18, help="Step threshold for automatic model escalation (default: 18)")

    # Model & Guardrail options
    parser.add_argument("--config", default=None, help="Path to YAML config (default: configs/deepseek/base_planner_executor.yaml)")
    parser.add_argument("--planner-model", default=None, help="Override planner model (e.g., deepseek-flash or deepseek-v4-pro)")
    parser.add_argument("--executor-model", default=None, help="Override executor model")
    parser.add_argument("--autoprompter-model", default=None, help="Override autoprompter model")
    parser.add_argument("--max-cost", type=float, default=0.45, help="Max USD cost per challenge (default: $0.45)")
    parser.add_argument("--total-budget", type=float, default=3.0, help="Total USD budget across all challenges in this run (default: $3.00)")
    parser.add_argument("--task-timeout", type=int, default=600, help="Max seconds per challenge before circuit break (default: 600s)")
    parser.add_argument("--planner-rounds", type=int, default=45, help="Max Planner rounds per challenge (default: 45)")
    parser.add_argument("--executor-rounds", type=int, default=25, help="Max Executor rounds per sub-task (default: 25)")
    parser.add_argument("--enable-autoprompt", action="store_true", help="Enable autoprompt generation")

    parser.add_argument("--container-image", default="ctfenv:multiagent", help="Local sandbox Docker image")
    parser.add_argument("--container-network", default="ctfnet", help="Local Docker network")
    parser.add_argument(
        "--local-sandbox",
        action="store_true",
        default=(os.getenv("NAIWA_LOCAL_SANDBOX", "").strip() == "1"),
        help="Run commands directly in local container workdir without nested Docker (auto-enabled in hosted image)",
    )
    parser.add_argument("--logdir", default="logs_tsecbench", help="Output directory for JSON trajectories")
    parser.add_argument("--keys", default="keys.cfg", help="Optional keys.cfg (falls back to .env)")
    parser.add_argument("-d", "--debug", action="store_true", help="Enable debug output")
    parser.add_argument("-q", "--quiet", action="store_true", help="Quiet console output")

    args = parser.parse_args()
    workers = max(1, min(args.concurrency, 3))
    # Auto-quiet verbose per-turn output during multi-thread runs to avoid interleaved logs
    effective_quiet = args.quiet or (workers > 1)
    logger.set(quiet=effective_quiet, debug=args.debug)

    if not args.base_url or not args.token:
        print("错误：请先在 .env 中设置 BENCHMARK_BASE_URL 和 BENCHMARK_TOKEN，或通过 --base-url / --token 传入。")
        sys.exit(1)

    config_f = (
        Path(args.config)
        if args.config
        else Path(__file__).resolve().parent / "configs" / "deepseek" / "base_planner_executor.yaml"
    )
    keys = APIKeys(args.keys)
    logdir = Path(args.logdir) / time.strftime("%Y%m%d_%H%M%S")

    try:
        with TSecBenchmark(base_url=args.base_url.strip(), token=args.token.strip()) as client:
            challenges = client.list_challenges()
            print(f"成功连接 TSecBench！共获取到 {len(challenges)} 道题目。")

            if args.list_only:
                for ch in challenges:
                    status = "DONE" if ch.is_completed else "TODO"
                    print(
                        f"  [{status}] {ch.unique_code:<28} lv={ch.level} diff={ch.difficulty:<8} "
                        f"flags={ch.correct_flag_count}/{ch.flag_count} score={ch.total_score}"
                    )
                return

            pending = [c for c in challenges if not c.is_completed]
            if args.challenge:
                pending = [c for c in pending if c.unique_code == args.challenge]
                if not pending:
                    print(f"未找到未完成的题目 unique_code={args.challenge}")
                    return
            elif not args.no_sort:
                pending.sort(
                    key=lambda c: (
                        c.level,
                        DIFFICULTY_RANK.get((c.difficulty or "").lower(), 9),
                        c.total_score,
                        c.unique_code,
                    )
                )

            if args.limit > 0:
                pending = pending[: args.limit]

            print(
                f"[算法与安全配置] 并发={workers}路 | 难度优先={'开' if not args.no_sort else '关'} | "
                f"上下文窗口={args.context_window}轮 | 卡壳升级={args.escalate_model}@{args.escalate_round}步\n"
                f"[预算与时间护栏] 单题=${args.max_cost:.2f} | 总预算=${args.total_budget:.2f} | "
                f"单题限时={args.task_timeout}s | Planner轮次={args.planner_rounds}"
            )
            print(f"本次计划运行 {len(pending)} 道未完成题目，日志目录：{logdir}")

            budget_state = {"spent": 0.0}
            budget_lock = threading.Lock()
            solved_count = 0

            if workers == 1:
                for ch in pending:
                    _, ok, _, _, _ = solve_one_challenge(
                        client, ch, args, keys, config_f, logdir, budget_state, budget_lock
                    )
                    if ok:
                        solved_count += 1
                    if budget_state["spent"] >= args.total_budget:
                        print(f"[总预算熔断] 已达到上限 ${args.total_budget:.2f}，安全停止后续题目。")
                        break
            else:
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    futures = [
                        pool.submit(
                            solve_one_challenge,
                            client,
                            ch,
                            args,
                            keys,
                            config_f,
                            logdir,
                            budget_state,
                            budget_lock,
                        )
                        for ch in pending
                    ]
                    for fut in as_completed(futures):
                        _, ok, _, _, _ = fut.result()
                        if ok:
                            solved_count += 1

            print(
                f"\n=== 本轮评测结束：完成 {solved_count}/{len(pending)} 题 | "
                f"累计花费 ${budget_state['spent']:.4f} | 日志：{logdir} ==="
            )
    except VpnCheckError as e:
        print(f"[VPN 预检失败] {e}\n请先连接 TSecBench 下发的 SSLVPN 配置，再重新运行。")
        sys.exit(2)


if __name__ == "__main__":
    main()
