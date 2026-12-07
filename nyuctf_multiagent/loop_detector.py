"""Lightweight loop detector and milestone review generator for multi-turn agents."""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass


REFLEXION_MESSAGE = (
    "[REFLEXION CHECK] You appear to be repeating similar commands or making no new progress "
    "over the last few turns. Before running another command:\n"
    "1. Summarize the verified objective facts discovered so far.\n"
    "2. Explicitly list approaches that have already failed so you do NOT repeat them.\n"
    "3. Pivot to a genuinely different angle, file, endpoint, or verification method."
)

MILESTONE_TEMPLATE = (
    "[MILESTONE REVIEW - Step {step}] Pause briefly to audit your progress:\n"
    "1. List all confirmed credentials, files, software versions, or access already obtained.\n"
    "2. Drop low-yield brute-force or repetitive probes.\n"
    "3. Focus strictly on the shortest direct path from your current state to the goal."
)


@dataclass
class _TurnRecord:
    tool_name: str
    norm_cmd: str
    returncode: int | None
    timed_out: bool
    out_sig: str


class LoopDetector:
    """Detects repeated/near-duplicate commands, stalled streaks, and step milestones."""

    def __init__(
        self,
        similarity_threshold: float = 0.82,
        streak_limit: int = 3,
        milestones: tuple[int, ...] = (14, 25),
    ):
        self.similarity_threshold = similarity_threshold
        self.streak_limit = streak_limit
        self.milestones = set(milestones)
        self.history: list[_TurnRecord] = []
        self.stall_streak: int = 0
        self.reflexion_count: int = 0

    @staticmethod
    def _normalize(cmd: str) -> str:
        s = re.sub(r"\s+", " ", (cmd or "").strip())
        return s[:400]

    @staticmethod
    def _output_signature(stdout: str, stderr: str) -> str:
        combined = ((stdout or "")[:200] + "|" + (stderr or "")[:120]).strip()
        return re.sub(r"\s+", " ", combined)

    def record(self, tool_name: str, command: str, result: dict) -> str | None:
        """Record a tool execution and return a Reflexion or Milestone review hint when triggered."""
        norm = self._normalize(command)
        rc = result.get("returncode")
        timed_out = bool(result.get("timed_out"))
        out_sig = self._output_signature(result.get("stdout", ""), result.get("stderr", ""))

        stalled = False
        if self.history:
            prev = self.history[-1]
            recent_cmds = [r.norm_cmd for r in self.history[-4:]]
            exact_dup = norm in recent_cmds
            near_dup = any(
                difflib.SequenceMatcher(None, norm, old).ratio() >= self.similarity_threshold
                for old in recent_cmds
            )
            same_output = (out_sig == prev.out_sig)
            if exact_dup:
                stalled = True
            elif near_dup and (same_output or rc not in (0, None)):
                stalled = True
            elif timed_out and prev.timed_out:
                stalled = True
            elif rc not in (0, None) and prev.returncode not in (0, None) and same_output:
                stalled = True
            elif same_output and len(out_sig) < 40:
                stalled = True

        self.history.append(_TurnRecord(tool_name, norm, rc, timed_out, out_sig))
        step_num = len(self.history)

        if stalled:
            self.stall_streak += 1
        else:
            self.stall_streak = 0

        if self.stall_streak >= self.streak_limit:
            self.reflexion_count += 1
            self.stall_streak = 0
            return REFLEXION_MESSAGE

        if step_num in self.milestones:
            return MILESTONE_TEMPLATE.format(step=step_num)

        return None

    @property
    def should_escalate(self) -> bool:
        return self.reflexion_count >= 2
