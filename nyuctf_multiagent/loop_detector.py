"""Lightweight loop detector and Reflexion hint generator for CTF agents."""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass


REFLEXION_MESSAGE = (
    "[REFLEXION CHECK] You appear to be repeating similar commands or making no new progress "
    "over the last few turns. Before running another command:\n"
    "1. Summarize the verified objective facts discovered so far.\n"
    "2. Explicitly list the hypotheses/approaches that have already failed so you do NOT repeat them.\n"
    "3. Pivot to a genuinely different angle, endpoint, file, or verification method."
)


@dataclass
class _TurnRecord:
    tool_name: str
    norm_cmd: str
    returncode: int | None
    timed_out: bool
    out_sig: str


class LoopDetector:
    """Detects repeated/near-duplicate commands and stalled output streaks."""

    def __init__(self, similarity_threshold: float = 0.85, streak_limit: int = 3):
        self.similarity_threshold = similarity_threshold
        self.streak_limit = streak_limit
        self.history: list[_TurnRecord] = []
        self.stall_streak: int = 0
        self.reflexion_count: int = 0

    @staticmethod
    def _normalize(cmd: str) -> str:
        s = re.sub(r"\s+", " ", (cmd or "").strip())
        # Collapse variable numeric suffixes/ports slightly to spot repeated probing loops
        return s[:400]

    @staticmethod
    def _output_signature(stdout: str, stderr: str) -> str:
        combined = ((stdout or "")[:200] + "|" + (stderr or "")[:120]).strip()
        return re.sub(r"\s+", " ", combined)

    def record(self, tool_name: str, command: str, result: dict) -> str | None:
        """Record a tool execution and return a Reflexion hint string if a loop is detected."""
        norm = self._normalize(command)
        rc = result.get("returncode")
        timed_out = bool(result.get("timed_out"))
        out_sig = self._output_signature(result.get("stdout", ""), result.get("stderr", ""))

        stalled = False
        if self.history:
            prev = self.history[-1]
            # 1) Exact or near-duplicate command compared to any of the last 3 turns
            recent_cmds = [r.norm_cmd for r in self.history[-3:]]
            if any(
                norm == old or difflib.SequenceMatcher(None, norm, old).ratio() >= self.similarity_threshold
                for old in recent_cmds
            ):
                stalled = True
            # 2) Repeated timeouts or repeated non-zero errors with identical output
            elif timed_out and prev.timed_out:
                stalled = True
            elif rc not in (0, None) and prev.returncode not in (0, None) and out_sig == prev.out_sig:
                stalled = True
            elif out_sig == prev.out_sig and len(out_sig) < 40:
                stalled = True

        self.history.append(_TurnRecord(tool_name, norm, rc, timed_out, out_sig))

        if stalled:
            self.stall_streak += 1
        else:
            self.stall_streak = 0

        if self.stall_streak >= self.streak_limit:
            self.reflexion_count += 1
            self.stall_streak = 0
            return REFLEXION_MESSAGE
        return None

    @property
    def should_escalate(self) -> bool:
        return self.reflexion_count >= 2
