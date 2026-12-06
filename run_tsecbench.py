"""TSecBench SDK adapter for running the DeepSeek D-CIPHER agent on TSecBench ranges."""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
from pathlib import Path
from dotenv import load_dotenv

from tsec_benchmark import (
    TSecBenchmark,
    TSecError,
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
from nyuctf_multiagent.tools.tool import Tool
from nyuctf_multiagent.tools.run_command import RunCommandTool
from nyuctf_multiagent.utils import APIKeys, load_config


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
        # Managed remotely by TSecBench platform
        return

    def stop_challenge_container(self):
        # Closed in run_tsecbench.py finally block via client.close_challenge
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
    """RunCommandTool wrapper that auto-detects and auto-submits flag{...} patterns in stdout."""

    def __init__(self, environment, submit_tool: TSecSubmitFlagTool, flag_pattern: str):
        super().__init__(environment)
        self.submit_tool = submit_tool
        self.flag_regex = re.compile(flag_pattern, re.IGNORECASE)
        self._tried_flags: set[str] = set()

    def call(self, command=None, timeout=45.0):
        result = super().call(command=command, timeout=timeout)
        stdout = result.get("stdout") or ""
        if not stdout or self.environment.solved:
            return result

        candidates = []
        for match in self.flag_regex.findall(stdout):
            cand = match.strip()
            if cand and cand not in self._tried_flags and cand != "flag{...}":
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
        return result


def solve_one_challenge(client: TSecBenchmark, ch, args, keys: APIKeys, config_f: Path, logdir: Path, remaining_budget: float) -> float:
    logger.print(
        f"\n================ Starting TSecBench Challenge: {ch.unique_code} "
        f"(difficulty={ch.difficulty}, flags={ch.correct_flag_count}/{ch.flag_count}) ================",
        force=True,
        style="cyan bold",
    )

    try:
        started = client.start_challenge(ch.unique_code)
    except ResourceUnavailable as e:
        logger.print(f"[yellow]资源暂不可用，跳过 {ch.unique_code}: {e}[/yellow]", force=True, markup=True)
        return 0.0
    except InvalidState as e:
        logger.print(f"[red]无法启动 {ch.unique_code}: {e}[/red]", force=True, markup=True)
        if "max active" not in str(e).lower():
            raise
        return 0.0

    logger.print(f"Target container_addr: {started.container_addr}", force=True)
    spent = 0.0

    try:
        challenge = TSecBenchChallenge(ch, started)
        environment = CTFEnvironment(challenge, args.container_image, args.container_network)
        # Replace local static flag check with live TSecBench submission API + auto-submit hook
        submit_tool = TSecSubmitFlagTool(environment, client, ch.unique_code)
        environment.tools["submit_flag"] = submit_tool
        flag_pattern = os.getenv("FLAG_REGEX", r"flag\{[^\r\n\}]{4,120}\}|ctf\{[^\r\n\}]{4,120}\}")
        environment.tools["run_command"] = TSecAutoFlagRunCommandTool(environment, submit_tool, flag_pattern)

        config = load_config(config_f, args=args)
        # Apply strict default guardrails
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
        planner_prompter = PromptManager(config_f.parent / config.planner.prompt, challenge, environment)
        planner = PlannerAgent(
            environment, challenge, planner_prompter, planner_backend, max_rounds=planner_rounds
        )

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
    finally:
        try:
            client.close_challenge(ch.unique_code)
            logger.print(f"Closed TSecBench remote container for {ch.unique_code}", force=True)
        except Exception as e:
            logger.print(f"[yellow]Warning: failed to close {ch.unique_code}: {e}[/yellow]", force=True, markup=True)

    return spent


def main():
    load_dotenv()

    parser = argparse.ArgumentParser(description="Run DeepSeek D-CIPHER agent against TSecBench platform")
    parser.add_argument("--base-url", default=os.getenv("BENCHMARK_BASE_URL", ""), help="TSecBench BENCHMARK_BASE_URL")
    parser.add_argument("--token", default=os.getenv("BENCHMARK_TOKEN", ""), help="TSecBench BENCHMARK_TOKEN")
    parser.add_argument("--challenge", default=None, help="Run only a specific unique_code")
    parser.add_argument("--limit", type=int, default=0, help="Max number of incomplete challenges to run (0 = all)")
    parser.add_argument("--list-only", action="store_true", help="Only verify VPN and list challenges without solving")

    parser.add_argument("--config", default=None, help="Path to YAML config (default: configs/deepseek/base_planner_executor.yaml)")
    parser.add_argument("--planner-model", default=None, help="Override planner model (e.g., deepseek-reasoner or deepseek-chat)")
    parser.add_argument("--executor-model", default=None, help="Override executor model (e.g., deepseek-chat)")
    parser.add_argument("--autoprompter-model", default=None, help="Override autoprompter model")
    parser.add_argument("--max-cost", type=float, default=0.3, help="Max USD cost per challenge (default: $0.30)")
    parser.add_argument("--total-budget", type=float, default=3.0, help="Total USD budget across all challenges in this run (default: $3.00)")
    parser.add_argument("--task-timeout", type=int, default=420, help="Max seconds per challenge before circuit break (default: 420s)")
    parser.add_argument("--planner-rounds", type=int, default=35, help="Max Planner rounds per challenge (default: 35)")
    parser.add_argument("--executor-rounds", type=int, default=25, help="Max Executor rounds per sub-task (default: 25)")
    parser.add_argument("--enable-autoprompt", action="store_true", help="Enable autoprompt generation")

    parser.add_argument("--container-image", default="ctfenv:multiagent", help="Local sandbox Docker image")
    parser.add_argument("--container-network", default="ctfnet", help="Local Docker network")
    parser.add_argument("--logdir", default="logs_tsecbench", help="Output directory for JSON trajectories")
    parser.add_argument("--keys", default="keys.cfg", help="Optional keys.cfg (falls back to .env)")
    parser.add_argument("-d", "--debug", action="store_true", help="Enable debug output")
    parser.add_argument("-q", "--quiet", action="store_true", help="Quiet console output")

    args = parser.parse_args()
    logger.set(quiet=args.quiet, debug=args.debug)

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
                        f"  [{status}] {ch.unique_code:<28} diff={ch.difficulty:<8} "
                        f"flags={ch.correct_flag_count}/{ch.flag_count} score={ch.total_score}"
                    )
                return

            pending = [c for c in challenges if not c.is_completed]
            if args.challenge:
                pending = [c for c in pending if c.unique_code == args.challenge]
                if not pending:
                    print(f"未找到未完成的题目 unique_code={args.challenge}")
                    return
            if args.limit > 0:
                pending = pending[: args.limit]

            print(
                f"[安全限额已开启] 单题费用上限=${args.max_cost:.2f} | "
                f"本次总预算上限=${args.total_budget:.2f} | 单题限时={args.task_timeout}s | "
                f"轮次上限=Planner {args.planner_rounds} / Executor {args.executor_rounds}"
            )
            print(f"本次计划运行 {len(pending)} 道未完成题目（配置：{config_f.name}）。")
            total_spent = 0.0
            for ch in pending:
                remaining = args.total_budget - total_spent
                if remaining <= 0.001:
                    print(f"[总预算熔断] 已累计消耗 ${total_spent:.4f}，达到上限 ${args.total_budget:.2f}，安全停止后续题目。")
                    break
                spent = solve_one_challenge(client, ch, args, keys, config_f, logdir, remaining)
                total_spent += spent
                print(f"[预算进度] 累计已消耗 ${total_spent:.4f} / ${args.total_budget:.2f}")
    except VpnCheckError as e:
        print(f"[VPN 预检失败] {e}\n请先连接 TSecBench 下发的 SSLVPN 配置，再重新运行。")
        sys.exit(2)


if __name__ == "__main__":
    main()
