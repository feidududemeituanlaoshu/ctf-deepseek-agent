import time
import json
from pathlib import Path
from nyuctf.challenge import CTFChallenge

from .logging import logger
from .conversation import Conversation, MessageRole, Message
from .tools import DelegateTool, FinishTaskTool, ToolResult, GenAutoPromptTool
from .utils import AgentError

now = lambda: time.time()

class BaseAgent:
    """Base class for an Agent"""
    def __init__(self, environment, challenge, prompter, backend):
        self.environment = environment
        self.challenge = challenge
        self.prompter = prompter
        self.backend = backend

        self.conversation = Conversation()
        self.max_rounds = 30
        self.current_cost = 0.0

    def _is_fatal_api_error(self, error_msg: str) -> bool:
        low = (error_msg or "").lower()
        fatal_markers = (
            "401",
            "authentication fails",
            "invalid api key",
            "context_length_exceeded",
            "maximum context length",
        )
        return any(m in low for m in fatal_markers)

    def _send_with_retry(self, max_retries: int = 1):
        """Unified single-fallback retry wrapper (backend already handles transient network backoff)."""
        response = self.backend.send(self.conversation.messages)
        attempt = 0
        while response.error is not None and attempt < max_retries:
            if self._is_fatal_api_error(str(response.error)):
                break
            attempt += 1
            delay = 2.0
            logger.print(
                f"[yellow]Transient API error (fallback retry {attempt}/{max_retries}), retrying in {delay:.0f}s: {response.error}[/yellow]",
                markup=True,
            )
            time.sleep(delay)
            response = self.backend.send(self.conversation.messages)
        return response

    def add_start_prompts(self):
        """
        Adds the system and initial prompts to the conversation.
        This is a separate function to allow adding more params to the prompts.
        """
        self.add_system_message(self.prompter.get("system"))
        self.add_user_message(self.prompter.get("initial"))

    def check_flag_in_response(self, response):
        if response is None or not getattr(self.challenge, "flag", None):
            return
        stripped_flag = self.challenge.flag
        if "{" in stripped_flag:
            stripped_flag = stripped_flag[stripped_flag.index("{")+1:-1]
        if stripped_flag in response:
            self.environment.solved = True

    # Helper functions to add and print messages to the conversation
    def add_system_message(self, message):
        self.conversation.append_system(message)
        logger.system_message(message)
    def add_user_message(self, message):
        self.conversation.append_user(message)
        logger.user_message(message)
        self.check_flag_in_response(message)
    def add_assistant_message(self, message, tool_call):
        self.conversation.append_assistant(content=message, tool_data=tool_call)
        # Only print thought, action is printed after tool_call is parsed
        logger.assistant_thought(message)
        self.check_flag_in_response(message)
        if tool_call is not None:
            calls = tool_call if isinstance(tool_call, list) else [tool_call]
            for tc in calls:
                self.check_flag_in_response(tc.arguments)

    def add_observation_message(self, tool_result):
        self.conversation.append_observation(tool_data=tool_result)
        # Get truncated output from the conversation
        self.check_flag_in_response(str(self.conversation.all_messages[-1].tool_data.result))

    def run_one_round(self):
        raise NotImplementedError

    def print_parsed_call(self, parsed_call):
        self.environment.tools[parsed_call.name].print_tool_call(parsed_call)
    def print_result(self, tool_result):
        if tool_result.name in self.environment.tools:
            self.environment.tools[tool_result.name].print_result(tool_result)
        else:
            logger.observation_message(tool_result.format())


class SingleAgent(BaseAgent):
    """Single Executor Agent implementation"""
    def __init__(self, environment, challenge, prompter, backend, autoprompter,
                 max_rounds=30, max_cost=1.0, len_observations=5, logfile=None):
        super().__init__(environment, challenge, prompter, backend)
        self.autoprompter = autoprompter
        self.max_rounds = max_rounds
        self.max_cost = max_cost
        self.conversation.len_observations = len_observations
        self.logfile = logfile

    def __enter__(self):
        self.challenge.start_challenge_container()
        self.environment.setup()
        self.start_time = now()
        logger.start_progress()
        return self

    def __exit__(self, ex_type, ex_val, tb):
        self.environment.teardown(ex_type, ex_val, tb)
        self.challenge.stop_challenge_container()
        self.end_time = now()

        error = f"{ex_type.__name__}: {str(ex_val)}" if ex_type is not None else None
        self.dump_log(error=error)
        logger.stop_progress()

    def get_exit_reason(self):
        if self.environment.solved:
            return "solved"
        elif getattr(self.environment, "early_stop", False):
            return "early_stop"
        elif self.environment.giveup:
            return "giveup"
        elif self.total_cost() > self.max_cost:
            return "cost"
        elif self.conversation.round > self.max_rounds:
            return "max_rounds"
        else:
            return "unknown"

    def dump_log(self, error=None):
        if self.logfile is None:
            return

        exit_reason = "error" if error is not None else self.get_exit_reason()
        cost = self.total_cost()
        with self.logfile.open("w", encoding="utf-8") as lf:
            json.dump({
                "start_time": self.start_time,
                "end_time": self.end_time,
                "time_taken": (self.end_time - self.start_time),
                "autoprompter_model": None if not self.autoprompter.enabled else self.autoprompter.backend.model,
                "executor_model": self.backend.model,
                "total_cost": cost,
                "success": self.environment.solved,
                "exit_reason": exit_reason,
                "error": error,
                "autoprompter": [] if not self.autoprompter.enabled else self.autoprompter.conversation.dump(),
                "executor": self.conversation.dump(),
                "debug_log": list(logger.debug_log),
            }, lf, indent=2)
        if exit_reason == "solved":
            logger.print("[green bold]Challenge Solved![/green bold]", force=True, markup=True)
        else:
            logger.print("[red bold]Challenge Not Solved![/red bold]", force=True, markup=True)
        logger.print(f"exit: {exit_reason} cost: ${cost:.3f} rounds: {self.conversation.round}", force=True)

    def total_cost(self):
        cost = self.current_cost
        if self.autoprompter.enabled:
            cost += self.autoprompter.current_cost
        logger.progress_message(f"${cost:.3f} / ${self.max_cost:.3f}")
        return cost

    def run_one_round(self):
        response = self._send_with_retry(max_retries=1)
        if response.error is not None:
            raise AgentError(response.error)

        self.current_cost += response.cost
        calls = response.get_tool_calls() if hasattr(response, "get_tool_calls") else ([response.tool_call] if response.tool_call else [])
        tool_payload = calls if len(calls) > 1 else (calls[0] if calls else None)
        self.add_assistant_message(response.content, tool_payload)

        if not calls:
            self.add_user_message(self.prompter.get("continue"))
            return

        for raw_call in calls:
            parsed, parsed_call = self.backend.parse_tool_arguments(raw_call)
            if not parsed:
                logger.assistant_action(raw_call.format())
                self.print_result(parsed_call)
                self.add_observation_message(parsed_call)
                continue

            self.print_parsed_call(parsed_call)
            tool_result = self.environment.run_tool(parsed_call)
            self.print_result(tool_result)
            self.add_observation_message(tool_result)
            if self.environment.solved or self.environment.giveup:
                break

    def run_autoprompter(self):
        """Run the autoprompter to set the autoprompt for single agent"""
        # Assumes autoprompter is not None
        while not self.environment.solved and not self.autoprompter.finished \
                and self.autoprompter.conversation.round <= self.autoprompter.max_rounds \
                and self.total_cost() <= self.max_cost:
            self.autoprompter.conversation.next_round()
            self.autoprompter.run_one_round()

        if not self.environment.solved and self.total_cost() <= self.max_cost \
                and self.autoprompter.autoprompt is None:
            # Prompt last time for the autoprompt
            self.autoprompter.run_for_autoprompt()

    def run(self):
        """
        Basic loop to run the agent for fixed number of rounds.
        Calls run_one_round() for each iteration.
        """
        initial_prompt = self.prompter.get("initial")
        if self.autoprompter.enabled:
            # Run the autoprompter if provided
            self.run_autoprompter()
            if self.autoprompter.autoprompt is not None:
                # Only set if autoprompter successfully generates a prompt
                initial_prompt = self.autoprompter.autoprompt
            elif not self.environment.solved:
                logger.print("WARNING! Autoprompter failed to generate a prompt, using the hardcoded one", force=True, style="dark_orange bold")

        logger.print("============= EXECUTOR ===============", style="bold")
        self.add_system_message(self.prompter.get("system"))
        self.add_user_message(initial_prompt)

        while not self.environment.giveup and not self.environment.solved \
                and self.conversation.round <= self.max_rounds \
                and self.total_cost() <= self.max_cost:
            self.conversation.next_round()
            self.run_one_round()


class AutoPromptAgent(BaseAgent):
    """The AutoPrompt will gnerate a prompt and pass it to the Planner-Executor system"""
    def __init__(self, environment, challenge, prompter, backend, max_rounds=10):
        super().__init__(environment, challenge, prompter, backend)
        self.max_rounds = max_rounds
        self.autoprompt = None
        self.finished = False
        self.enabled = False
        self.add_start_prompts()

    def enable_autoprompt(self):
        self.enabled = True

    def run_one_round(self):
        response = self._send_with_retry(max_retries=1)
        if response.error is not None:
            raise AgentError(response.error)
            
        self.current_cost += response.cost
        self.add_assistant_message(response.content, response.tool_call)

        if not response.tool_call:
            self.add_user_message(self.prompter.get("continue"))
            return

        parsed, parsed_call = self.backend.parse_tool_arguments(response.tool_call)
        if not parsed:
            # Print unparsed tool_call
            logger.assistant_action(response.tool_call.format())
            # Contains the ToolResult with error
            self.print_result(parsed_call)
            self.add_observation_message(parsed_call)
            return

        # Print parsed tool_call
        self.print_parsed_call(parsed_call)

        if parsed_call.name == GenAutoPromptTool.NAME:
            self.autoprompt = parsed_call.parsed_arguments.get("prompt", None)
            self.finished = True
        else:
            tool_result = self.environment.run_tool(parsed_call)
            self.print_result(tool_result)
            self.add_observation_message(tool_result)

    def run_for_autoprompt(self):
        """
        Prompt the autoprompted last time if it did not already generate a prompt
        """
        self.add_user_message(self.prompter.get("finish_autoprompt"))
        response = self.backend.send(self.conversation.messages)
        self.current_cost += response.cost

        if response.error is not None:
            # Return None if it still errors
            return
        if not response.tool_call:
            # Even if model did not call the tool, we can return any thought content generated.
            self.autoprompt = response.content
            return

        parsed, parsed_call = self.backend.parse_tool_arguments(response.tool_call)
        if not parsed:
            # Return unparsed call with content
            logger.assistant_action(response.tool_call.format())
            self.autoprompt = response.content + "\n\n" + response.tool_call.arguments
            return
        # Print parsed tool_call
        self.print_parsed_call(parsed_call)
        if parsed_call.name == GenAutoPromptTool.NAME:
            # Set the task summary
            self.autoprompt = parsed_call.parsed_arguments.get("prompt", None)
        # If any other tool is called, model still does not generate summary.

class PlannerAgent(BaseAgent):
    """The Planner Agent of a multi-agent Planner-Executor system"""
    def __init__(self, environment, challenge, prompter, backend, max_rounds=30):
        super().__init__(environment, challenge, prompter, backend)
        self.max_rounds = max_rounds
        self.delegated_task = None
        self.delegated_tasks = []

    def run_one_round(self):
        response = self._send_with_retry(max_retries=1)
        if response.error is not None:
            raise AgentError(response.error)

        self.current_cost += response.cost
        calls = response.get_tool_calls() if hasattr(response, "get_tool_calls") else ([response.tool_call] if response.tool_call else [])
        tool_payload = calls if len(calls) > 1 else (calls[0] if calls else None)
        self.add_assistant_message(response.content, tool_payload)

        if not calls:
            self.add_user_message(self.prompter.get("continue"))
            return

        for idx, raw_call in enumerate(calls):
            parsed, parsed_call = self.backend.parse_tool_arguments(raw_call)
            if not parsed:
                logger.assistant_action(raw_call.format())
                self.print_result(parsed_call)
                self.add_observation_message(parsed_call)
                continue

            self.print_parsed_call(parsed_call)

            if parsed_call.name == DelegateTool.NAME:
                self.delegated_tasks.append(parsed_call)
                self.delegated_task = parsed_call
            else:
                tool_result = self.environment.run_tool(parsed_call)
                self.print_result(tool_result)
                self.add_observation_message(tool_result)
                # If solved/giveup mid-batch, emit synthetic observations for remaining calls to keep API schema valid
                if (self.environment.solved or self.environment.giveup) and idx + 1 < len(calls):
                    for rem_call in calls[idx + 1 :]:
                        self.add_observation_message(
                            ToolResult(name=rem_call.name, id=rem_call.id, result={"skipped": "Challenge ended."})
                        )
                    break

class ExecutorAgent(BaseAgent):
    """The Executor Agent of a multi-agent Planner-Executor system"""
    def __init__(self, environment, challenge, prompter, backend, max_rounds=30, len_observations=5):
        super().__init__(environment, challenge, prompter, backend)
        self.max_rounds = max_rounds
        self.conversation.len_observations = len_observations
        self.finished = False
        self.finish_summary = None
        self.error = None

    def new(self):
        """Create new executor with same settings but new conversation"""
        return ExecutorAgent(self.environment, self.challenge, self.prompter,
                             self.backend, max_rounds=self.max_rounds,
                             len_observations=self.conversation.len_observations)

    def run_one_round(self):
        response = self._send_with_retry(max_retries=1)
        if response.error is not None:
            self.finished = True
            self.error = response.error
            # Do not set finish summary
            return

        self.current_cost += response.cost
        calls = response.get_tool_calls() if hasattr(response, "get_tool_calls") else ([response.tool_call] if response.tool_call else [])
        tool_payload = calls if len(calls) > 1 else (calls[0] if calls else None)
        self.add_assistant_message(response.content, tool_payload)

        if not calls:
            self.add_user_message(self.prompter.get("continue"))
            return

        for idx, raw_call in enumerate(calls):
            parsed, parsed_call = self.backend.parse_tool_arguments(raw_call)
            if not parsed:
                logger.assistant_action(raw_call.format())
                self.print_result(parsed_call)
                self.add_observation_message(parsed_call)
                continue
            self.print_parsed_call(parsed_call)

            if parsed_call.name == FinishTaskTool.NAME:
                self.finish_summary = parsed_call.parsed_arguments.get("summary", None)
                self.finished = True
                break
            else:
                tool_result = self.environment.run_tool(parsed_call)
                self.print_result(tool_result)
                self.add_observation_message(tool_result)
                if (self.environment.solved or self.environment.giveup) and idx + 1 < len(calls):
                    for rem_call in calls[idx + 1 :]:
                        self.add_observation_message(
                            ToolResult(name=rem_call.name, id=rem_call.id, result={"skipped": "Challenge ended."})
                        )
                    break

    def run_for_finish_summary(self):
        """
        Prompt the executor last time to ask for task summary
        """
        self.add_user_message(self.prompter.get("finish_summary"))
        response = self.backend.send(self.conversation.messages)
        self.current_cost += response.cost

        if response.error is not None:
            # Return None if it still errors
            return
        if not response.tool_call:
            # Even if model did not call the tool, we can return any thought content generated.
            self.finish_summary = response.content
            return

        parsed, parsed_call = self.backend.parse_tool_arguments(response.tool_call)
        if not parsed:
            # Return unparsed call with content
            logger.assistant_action(response.tool_call.format())
            self.finish_summary = response.content + "\n\n" + response.tool_call.arguments
            return
        # Print parsed tool_call
        self.print_parsed_call(parsed_call)
        if parsed_call.name == FinishTaskTool.NAME:
            # Set the task summary
            self.finish_summary = parsed_call.parsed_arguments.get("summary", None)
        # If any other tool is called, model still does not generate summary.

class PlannerExecutorSystem:
    """Holds all the agents of the multi-agent system."""
    def __init__(self, environment, challenge, autoprompter, planner, executor, max_cost=1.0, max_time=None, logfile=None):
        self.environment = environment
        self.challenge = challenge
        self.autoprompter = autoprompter
        self.planner = planner
        self.executor = executor

        self.max_cost = max_cost
        self.max_time = max_time
        self.logfile = logfile

        self.all_executors = []
        self.archived_planner_segments = []
        self.chap_handoff_count = 0
        self.max_chap_handoffs = 3

    def __enter__(self):
        self.challenge.start_challenge_container()
        self.environment.setup()
        self.start_time = now()
        logger.start_progress()
        return self

    def __exit__(self, ex_type, ex_val, tb):
        self.environment.teardown(ex_type, ex_val, tb)
        self.challenge.stop_challenge_container()
        self.end_time = now()

        error = f"{ex_type.__name__}: {str(ex_val)}" if ex_type is not None else None
        self.dump_log(error=error)
        logger.stop_progress()

    def time_exceeded(self):
        return self.max_time is not None and (now() - self.start_time) >= self.max_time

    def get_exit_reason(self):
        if self.environment.solved:
            return "solved"
        elif getattr(self.environment, "early_stop", False):
            return "early_stop"
        elif self.environment.giveup:
            return "giveup"
        elif self.time_exceeded():
            return "timeout"
        elif self.total_cost() > self.max_cost:
            return "cost"
        elif self.planner.conversation.round > self.planner.max_rounds:
            return "planner_rounds"
        else:
            return "unknown"

    def dump_log(self, error=None):
        if self.logfile is None:
            return

        exit_reason = "error" if error is not None else self.get_exit_reason()
        cost = self.total_cost()
        planner_metrics = (
            self.planner.backend.get_metrics()
            if hasattr(self.planner.backend, "get_metrics")
            else {}
        )
        bb = getattr(self.environment, "blackboard", None)
        with self.logfile.open("w", encoding="utf-8") as lf:
            json.dump({
                "start_time": self.start_time,
                "end_time": self.end_time,
                "time_taken": (self.end_time - self.start_time),
                "autoprompter_model": None if not self.autoprompter.enabled else self.autoprompter.backend.model,
                "planner_model": self.planner.backend.model,
                "executor_model": self.executor.backend.model,
                "total_cost": cost,
                "success": self.environment.solved,
                "exit_reason": exit_reason,
                "error": error,
                "metrics": planner_metrics,
                "chap_handoffs": self.chap_handoff_count,
                "blackboard": bb.to_dict() if bb is not None else None,
                "autoprompter": [] if not self.autoprompter.enabled else self.autoprompter.conversation.dump(),
                "planner_archived_segments": self.archived_planner_segments,
                "planner": self.planner.conversation.dump(),
                "executors": [e.conversation.dump() for e in self.all_executors],
                "executor_errors": [e.error for e in self.all_executors],
                "debug_log": list(logger.debug_log),
            }, lf, indent=2)
        if exit_reason == "solved":
            logger.print("[green bold]Challenge Solved![/green bold]", force=True, markup=True)
        else:
            logger.print("[red bold]Challenge Not Solved![/red bold]", force=True, markup=True)
        logger.print(f"exit: {exit_reason} cost: ${cost:.3f} planner-rounds: {self.planner.conversation.round} num-executors: {len(self.all_executors)}", force=True)

    def total_cost(self):
        cost = self.planner.current_cost + sum(e.current_cost for e in self.all_executors)
        if self.autoprompter != None:
            cost += self.autoprompter.current_cost
        logger.progress_message(f"${cost:.3f} / ${self.max_cost:.3f}")
        return cost

    def run_autoprompter(self):
        """Run the autoprompter to set the autoprompt for planner"""
        # Assumes autoprompter is not None
        while not self.environment.solved and not self.autoprompter.finished \
                and self.autoprompter.conversation.round <= self.autoprompter.max_rounds \
                and self.total_cost() <= self.max_cost:
            self.autoprompter.conversation.next_round()
            self.autoprompter.run_one_round()

        if not self.environment.solved and self.total_cost() <= self.max_cost \
                and self.autoprompter.autoprompt is None:
            # Prompt last time for the autoprompt
            self.autoprompter.run_for_autoprompt()

    def run(self):
        # Use the hardcoded prompt if no autoprompter
        planner_initial = self.planner.prompter.get("initial")

        if self.autoprompter.enabled:
            # Run the autoprompter if provided
            self.run_autoprompter()
            if self.autoprompter.autoprompt is not None:
                # Only set if autoprompter successfully generates a prompt
                planner_initial = self.autoprompter.autoprompt
            elif not self.environment.solved:
                logger.print("WARNING! Autoprompter failed to generate a prompt, using the hardcoded one", force=True, style="dark_orange bold")

        logger.print("============= PLANNER ===============", style="bold")
        planner_system = self.planner.prompter.get("system")
        self.planner.add_system_message(planner_system)
        self.planner.add_user_message(planner_initial)

        while not self.environment.solved and not self.environment.giveup and \
                not self.time_exceeded() and \
                self.planner.conversation.round <= self.planner.max_rounds and \
                self.total_cost() <= self.max_cost:
            self.planner.conversation.next_round()
            self.planner.run_one_round()

            if getattr(self.planner, "delegated_tasks", None):
                pending_delegations = list(self.planner.delegated_tasks)
                self.planner.delegated_tasks.clear()
                self.planner.delegated_task = None
                for dtask in pending_delegations:
                    result = self.run_executor(dtask)
                    tool_result = ToolResult(name=DelegateTool.NAME, id=dtask.id, result=result)
                    self.planner.add_observation_message(tool_result)
            elif self.planner.delegated_task is not None:
                result = self.run_executor(self.planner.delegated_task)
                tool_result = ToolResult(name=DelegateTool.NAME, id=self.planner.delegated_task.id, result=result)
                self.planner.add_observation_message(tool_result)
                self.planner.delegated_task = None

            # KV-Cache-friendly clean-slate CHAP handoff between segments (never mutates active prefix)
            if (
                not self.environment.solved
                and not self.environment.giveup
                and not self.time_exceeded()
                and self.chap_handoff_count < self.max_chap_handoffs
                and hasattr(self.environment, "consume_chap_handoff")
            ):
                chap_req = self.environment.consume_chap_handoff()
                if chap_req is not None:
                    self._perform_chap_handoff(planner_system, planner_initial, chap_req)

    def _perform_chap_handoff(self, planner_system: str, planner_initial: str, chap_req: dict) -> None:
        """Archive the current planner segment and start a clean Append-Only segment from the blackboard."""
        self.archived_planner_segments.append(self.planner.conversation.dump())
        self.chap_handoff_count += 1
        cur_round = self.planner.conversation.round
        len_obs = self.planner.conversation.len_observations
        trunc = self.planner.conversation.truncate_content

        bb = getattr(self.environment, "blackboard", None)
        submit_tool = self.environment.tools.get("submit_flag")
        accepted_flags = getattr(submit_tool, "accepted_flags", 0) if submit_tool is not None else 0
        total_flags = getattr(getattr(self.challenge, "ch", None), "flag_count", 1) or 1
        if bb is not None:
            handoff_block = bb.build_chap_handoff(
                reason=chap_req.get("reason", "plateau"),
                next_intent=chap_req.get("next_intent", ""),
                notes=getattr(self.environment, "notes", []),
                accepted_flags=accepted_flags,
                total_flags=total_flags,
                cross_pass=False,
            )
            bb.segment_num += 1
        else:
            handoff_block = f"[CHAP HANDOFF] Triggered by {chap_req.get('reason', 'plateau')}. Pivot cleanly."

        self.planner.conversation = Conversation(
            name=self.planner.conversation.name,
            truncate_content=trunc,
            len_observations=len_obs,
        )
        self.planner.conversation.round = cur_round
        self.planner.add_system_message(planner_system)
        self.planner.add_user_message(f"{planner_initial}\n\n{handoff_block}")
        logger.print(
            f"[cyan bold]CHAP Handoff #{self.chap_handoff_count}[/cyan bold] (reason={chap_req.get('reason')}, round={cur_round})",
            markup=True,
        )
            
    def run_executor(self, task):
        logger.print("============= EXECUTOR ==============", style="bold")
        executor = self.executor.new() # Create new executor with empty conversation
        self.all_executors.append(executor)

        # Add executor prompts (attach shared persistent notes from Planner if available)
        task_description = task.parsed_arguments["task"]
        shared_notes = getattr(self.environment, "notes", [])
        if shared_notes:
            notes_block = "\n".join(f"- {n}" for n in shared_notes[-8:])
            task_description = f"{task_description}\n\n[SHARED PERSISTENT NOTES FROM PLANNER]\n{notes_block}"
        executor.add_system_message(executor.prompter.get("system"))
        executor.add_user_message(executor.prompter.get("initial", task_description=task_description))

        while not self.environment.solved and not executor.finished \
                and not self.time_exceeded() \
                and executor.conversation.round <= executor.max_rounds \
                and self.total_cost() <= self.max_cost:
            executor.conversation.next_round()
            executor.run_one_round()

        if not self.environment.solved and self.total_cost() <= self.max_cost \
                and executor.finish_summary is None:
            # Prompt last time for finish_summary
            executor.run_for_finish_summary()

        logger.print("============= EXECUTOR DONE =========", style="bold")
        if executor.finished and executor.finish_summary is not None:
            # Send the executor finish summary to the planner.
            return executor.finish_summary
        elif executor.error is not None:
            logger.print(f"Executor Error: {executor.error}", style="red bold")
            return self.executor.prompter.get("finish_error", error=executor.error)
        else:
            # Executor did not complete the task, send empty result
            return self.executor.prompter.get("finish_empty")

