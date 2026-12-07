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

PLATEAU_MESSAGE = (
    "[INFO-GAIN PLATEAU] Your last several commands yielded almost no new information "
    "(nearly identical tokens/responses despite different commands). Stop incremental tweaking:\n"
    "1. Save any verified credentials, endpoints, or artifacts via save_note.\n"
    "2. Discard the current dead-end hypothesis completely.\n"
    "3. Switch to an unexplored attack surface, service, file, or protocol."
)

MILESTONE_TEMPLATE = (
    "[MILESTONE REVIEW - Step {step}] Pause briefly to audit your progress:\n"
    "1. List all confirmed credentials, files, software versions, or access already obtained.\n"
    "2. Drop low-yield brute-force or repetitive probes.\n"
    "3. Focus strictly on the shortest direct path from your current state to the goal."
)

_FEATURE_RE = re.compile(r"[A-Za-z0-9_./:-]{4,40}")


@dataclass
class _TurnRecord:
    tool_name: str
    norm_cmd: str
    returncode: int | None
    timed_out: bool
    out_sig: str
    novelty: float = 1.0


class LoopDetector:
    """Detects repeated/near-duplicate commands, info-gain plateaus, and step milestones."""

    def __init__(
        self,
        similarity_threshold: float = 0.82,
        streak_limit: int = 3,
        plateau_limit: int = 4,
        novelty_threshold: float = 0.08,
        milestones: tuple[int, ...] = (14, 25),
    ):
        self.similarity_threshold = similarity_threshold
        self.streak_limit = streak_limit
        self.plateau_limit = plateau_limit
        self.novelty_threshold = novelty_threshold
        self.milestones = set(milestones)
        self.history: list[_TurnRecord] = []
        self.stall_streak: int = 0
        self.zero_gain_streak: int = 0
        self.last_gain_step: int = 0
        self.reflexion_count: int = 0
        self.seen_features: set[str] = set()

    @staticmethod
    def _normalize(cmd: str) -> str:
        s = re.sub(r"\s+", " ", (cmd or "").strip())
        return s[:400]

    @staticmethod
    def _output_signature(stdout: str, stderr: str) -> str:
        combined = ((stdout or "")[:200] + "|" + (stderr or "")[:120]).strip()
        return re.sub(r"\s+", " ", combined)

    @staticmethod
    def _extract_features(stdout: str, stderr: str, rc: int | None) -> set[str]:
        combined = ((stdout or "")[:2400] + "\n" + (stderr or "")[:600]).lower()
        feats = set(_FEATURE_RE.findall(combined))
        feats.add(f"rc:{rc}")
        return feats

    def record(self, tool_name: str, command: str, result: dict) -> str | None:
        """Record a tool execution and return a Reflexion, Plateau, or Milestone hint when triggered."""
        norm = self._normalize(command)
        rc = result.get("returncode")
        timed_out = bool(result.get("timed_out"))
        stdout = result.get("stdout", "") or ""
        stderr = result.get("stderr", "") or ""
        out_sig = self._output_signature(stdout, stderr)

        # Compute information-gain novelty against all previously seen output features
        step_features = self._extract_features(stdout, stderr, rc)
        if not self.seen_features:
            novelty = 1.0
        elif not step_features:
            novelty = 0.0
        else:
            novelty = len(step_features - self.seen_features) / len(step_features)

        if len(self.seen_features) < 12000:
            self.seen_features.update(step_features)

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

        self.history.append(_TurnRecord(tool_name, norm, rc, timed_out, out_sig, novelty))
        step_num = len(self.history)

        if novelty < self.novelty_threshold:
            self.zero_gain_streak += 1
        else:
            self.zero_gain_streak = 0
            self.last_gain_step = step_num

        if stalled:
            self.stall_streak += 1
        else:
            self.stall_streak = 0

        if self.stall_streak >= self.streak_limit:
            self.reflexion_count += 1
            self.stall_streak = 0
            return REFLEXION_MESSAGE

        if self.zero_gain_streak >= self.plateau_limit:
            self.reflexion_count += 1
            self.zero_gain_streak = 0
            return PLATEAU_MESSAGE

        if step_num in self.milestones:
            return MILESTONE_TEMPLATE.format(step=step_num)

        return None

    def should_early_stop(
        self,
        has_notes: bool = False,
        has_partial_flag: bool = False,
        min_step: int = 24,
    ) -> bool:
        """Return True when the run is deeply stalled with zero verified progress."""
        steps = len(self.history)
        if steps < min_step or has_partial_flag or has_notes:
            return False
        return self.reflexion_count >= 2 and (steps - self.last_gain_step) >= 6

    def has_active_progress(
        self,
        has_notes: bool = False,
        has_partial_flag: bool = False,
        recent_window: int = 6,
    ) -> bool:
        """Return True when the agent is actively making progress and warrants horizon extension."""
        if has_partial_flag:
            return True
        steps = len(self.history)
        since_gain = steps - self.last_gain_step
        if has_notes and since_gain <= recent_window:
            return True
        return since_gain <= 3 and self.reflexion_count < 2

    @property
    def should_escalate(self) -> bool:
        return self.reflexion_count >= 2
