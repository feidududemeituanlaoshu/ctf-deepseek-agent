"""Lightweight loop detector, info-gain plateau pruner, error-signature advisor, and milestone generator."""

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

HYPOTHESIS_CHECKPOINT = (
    "[HYPOTHESIS CHECK - Step 6] Before going deeper down a single path:\n"
    "1. Call `save_note` with at least 2 distinct attack hypotheses from your recon (primary + backup).\n"
    "2. Test the highest-signal hypothesis cleanly; if it fails, immediately switch to your backup."
)

MILESTONE_TEMPLATE = (
    "[MILESTONE REVIEW - Step {step}] Pause briefly to audit your progress:\n"
    "1. List all confirmed credentials, files, software versions, or access already obtained.\n"
    "2. Drop low-yield brute-force or repetitive probes.\n"
    "3. Focus strictly on the shortest direct path from your current state to the goal."
)

_FEATURE_RE = re.compile(r"[A-Za-z0-9_./:-]{4,40}")
_HEX_VOLATILE_RE = re.compile(r"\b0x[0-9a-f]{4,}\b|\b[0-9a-f]{12,}\b", re.IGNORECASE)
_TIME_VOLATILE_RE = re.compile(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b")
_NUM_VOLATILE_RE = re.compile(r"\b\d+\b")

_ERROR_SIGNATURES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "auth_denied",
        re.compile(r"\b(?:401\s+unauthorized|403\s+forbidden|permission denied|invalid token|not authenticated)\b", re.IGNORECASE),
        "[ERROR HINT] Repeated auth/permission rejection: inspect cookies, JWT/session headers, or unauthenticated routes instead of retrying the same credentials.",
    ),
    (
        "conn_fail",
        re.compile(r"(?:connection refused|could not connect|failed to connect|name or service not known|connection timed out|empty reply from server)", re.IGNORECASE),
        "[ERROR HINT] Repeated connection failure: verify target host:port, check HTTP vs HTTPS vs raw TCP, and confirm whether another port is open.",
    ),
    (
        "script_err",
        re.compile(r"(?:syntaxerror|indentationerror|modulenotfounderror|importerror|nameerror|typeerror):", re.IGNORECASE),
        "[ERROR HINT] Repeated script runtime/syntax error: fix the script cleanly with `create_file` or inspect the exact traceback before re-running.",
    ),
]


@dataclass
class _TurnRecord:
    tool_name: str
    norm_cmd: str
    returncode: int | None
    timed_out: bool
    out_sig: str
    novelty: float = 1.0
    error_tag: str = ""


class LoopDetector:
    """Detects repeated/near-duplicate commands, info-gain plateaus, error streaks, and milestones."""

    def __init__(
        self,
        similarity_threshold: float = 0.82,
        streak_limit: int = 3,
        plateau_limit: int = 4,
        novelty_threshold: float = 0.08,
        max_rounds: int = 36,
        max_features: int = 10000,
    ):
        self.similarity_threshold = similarity_threshold
        self.streak_limit = streak_limit
        self.plateau_limit = plateau_limit
        self.novelty_threshold = novelty_threshold
        self.max_features = max_features
        self.milestones: set[int] = set()
        self.set_max_rounds(max_rounds)
        self.history: list[_TurnRecord] = []
        self.stall_streak: int = 0
        self.zero_gain_streak: int = 0
        self.consecutive_gain_steps: int = 0
        self.last_gain_step: int = 0
        self.last_note_step: int = 0
        self._last_note_count: int = 0
        self.reflexion_count: int = 0
        # Insertion-ordered dict used as a bounded FIFO set so long runs keep tracking fresh features
        self.seen_features: dict[str, None] = {}
        self._emitted_error_hints: set[str] = set()

    def set_max_rounds(self, max_rounds: int) -> None:
        """Scale milestone review checkpoints proportionally to the task's round budget."""
        mr = max(12, int(max_rounds or 36))
        m1 = max(10, int(round(mr * 0.45)))
        m2 = max(m1 + 6, int(round(mr * 0.80)))
        self.milestones = {m1, m2}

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
        # Normalize volatile timestamps, random hex/addresses, and numbers to avoid fake novelty
        combined = _TIME_VOLATILE_RE.sub("<time>", combined)
        combined = _HEX_VOLATILE_RE.sub("<hex>", combined)
        combined = _NUM_VOLATILE_RE.sub("<num>", combined)
        feats = set(_FEATURE_RE.findall(combined))
        feats.add(f"rc:{rc}")
        return feats

    @staticmethod
    def _detect_error_tag(stdout: str, stderr: str) -> tuple[str, str]:
        sample = ((stdout or "")[:1200] + "\n" + (stderr or "")[:800])
        for tag, pat, hint in _ERROR_SIGNATURES:
            if pat.search(sample):
                return tag, hint
        return "", ""

    def sync_notes(self, note_count: int) -> None:
        """Track the latest step at which a new persistent note was recorded."""
        if note_count > self._last_note_count:
            self._last_note_count = note_count
            self.last_note_step = len(self.history)

    def record(self, tool_name: str, command: str, result: dict, note_count: int = 0) -> str | None:
        """Record a tool execution and return a Reflexion, Plateau, Error, or Milestone hint when triggered."""
        norm = self._normalize(command)
        rc = result.get("returncode")
        timed_out = bool(result.get("timed_out"))
        stdout = result.get("stdout", "") or ""
        stderr = result.get("stderr", "") or ""
        out_sig = self._output_signature(stdout, stderr)
        err_tag, err_hint = self._detect_error_tag(stdout, stderr)

        # Compute information-gain novelty against bounded rolling set of seen features
        step_features = self._extract_features(stdout, stderr, rc)
        if not self.seen_features:
            novelty = 1.0
        elif not step_features:
            novelty = 0.0
        else:
            new_count = sum(1 for f in step_features if f not in self.seen_features)
            novelty = new_count / len(step_features)

        for f in step_features:
            self.seen_features[f] = None
        if len(self.seen_features) > self.max_features:
            excess = len(self.seen_features) - self.max_features
            for old_key in list(self.seen_features.keys())[:excess]:
                self.seen_features.pop(old_key, None)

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
            elif same_output and len(out_sig) < 40 and (rc not in (0, None) or near_dup):
                stalled = True

        self.history.append(_TurnRecord(tool_name, norm, rc, timed_out, out_sig, novelty, err_tag))
        step_num = len(self.history)
        self.sync_notes(note_count)

        if novelty < self.novelty_threshold:
            self.zero_gain_streak += 1
            self.consecutive_gain_steps = 0
        else:
            self.zero_gain_streak = 0
            self.last_gain_step = step_num
            self.consecutive_gain_steps += 1
            # Decay stale reflexion_count after 3 consecutive high-novelty steps
            if self.consecutive_gain_steps >= 3 and self.reflexion_count > 0:
                self.reflexion_count = max(0, self.reflexion_count - 1)
                self.consecutive_gain_steps = 0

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

        # Error-signature aware micro-hint when the same hard error repeats on 2 consecutive turns
        if (
            err_tag
            and len(self.history) >= 2
            and self.history[-2].error_tag == err_tag
            and err_tag not in self._emitted_error_hints
        ):
            self._emitted_error_hints.add(err_tag)
            return err_hint

        # Step-6 early hypothesis checkpoint if agent hasn't saved any notes yet
        if step_num == 6 and self._last_note_count == 0:
            return HYPOTHESIS_CHECKPOINT

        if step_num in self.milestones:
            return MILESTONE_TEMPLATE.format(step=step_num)

        return None

    def should_early_stop(
        self,
        has_partial_flag: bool = False,
        min_step: int = 20,
    ) -> bool:
        """Return True when deeply stalled with zero recent info gain and no recent new notes."""
        steps = len(self.history)
        if steps < min_step or has_partial_flag:
            return False
        no_recent_gain = (steps - self.last_gain_step) >= 5
        no_recent_note = (steps - self.last_note_step) >= 8
        return self.reflexion_count >= 2 and no_recent_gain and no_recent_note

    def has_active_progress(
        self,
        has_partial_flag: bool = False,
    ) -> bool:
        """Strict criterion for horizon extension: only extend on hard verified progress."""
        if has_partial_flag:
            return True
        steps = len(self.history)
        recent_note = self._last_note_count > 0 and (steps - self.last_note_step) <= 4
        return recent_note and self.reflexion_count == 0 and (steps - self.last_gain_step) <= 3

    @property
    def should_escalate(self) -> bool:
        steps = len(self.history)
        return self.reflexion_count >= 2 or (self.reflexion_count >= 1 and steps >= 8)
