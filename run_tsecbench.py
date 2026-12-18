"""TSecBench SDK adapter for running the DeepSeek D-CIPHER agent on TSecBench ranges."""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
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
from nyuctf_multiagent.loop_detector import LoopDetector, REFLEXION_MESSAGE, PLATEAU_MESSAGE
from nyuctf_multiagent.session_memory import SessionMemory, extract_tech_tags
from nyuctf_multiagent.tools.tool import Tool
from nyuctf_multiagent.tools.run_command import RunCommandTool
from nyuctf_multiagent.utils import APIKeys, load_config


DIFFICULTY_RANK = {"easy": 0, "medium": 1, "hard": 2, "insane": 3}
_NON_RETRYABLE_REASONS = {"invalid_state", "platform_error", "start_failed", "total_budget_reached"}
_PRINT_LOCK = threading.Lock()


def safe_print(msg: str):
    with _PRINT_LOCK:
        print(msg, flush=True)


def classify_challenges_into_tiers(challenges: list) -> dict[str, list]:
    """Classify challenges into T1 (fast sweep), T2 (standard), and T3 (hard/high-value)."""
    tiers: dict[str, list] = {"T1": [], "T2": [], "T3": []}
    if not challenges:
        return tiers

    scores = sorted((getattr(c, "total_score", 0) or 0) for c in challenges)
    scores_vary = len(set(scores)) > 1
    use_percentiles = len(challenges) >= 6 and scores_vary
    p33 = scores[len(scores) // 3] if use_percentiles else 250
    p67 = scores[(2 * len(scores)) // 3] if use_percentiles else 600

    for c in challenges:
        diff = (getattr(c, "difficulty", "") or "").lower()
        score = getattr(c, "total_score", 0) or 0
        level = getattr(c, "level", 1) or 1
        flags = getattr(c, "flag_count", 1) or 1

        if use_percentiles:
            if diff == "insane" or flags >= 2 or (score >= p67 and score >= 400):
                tiers["T3"].append(c)
            elif diff in ("easy", "low") or (score <= p33 and flags <= 1 and diff != "insane"):
                tiers["T1"].append(c)
            else:
                tiers["T2"].append(c)
        else:
            if diff == "insane" or flags >= 2 or score >= 600 or level >= 3:
                tiers["T3"].append(c)
            elif diff in ("easy", "low") or (score <= 250 and diff != "hard"):
                tiers["T1"].append(c)
            else:
                tiers["T2"].append(c)

    # T1 & T2: easiest / lowest-score first for fast points; T3: highest-value first
    for key in ("T1", "T2"):
        tiers[key].sort(
            key=lambda c: (
                getattr(c, "level", 1),
                DIFFICULTY_RANK.get((getattr(c, "difficulty", "") or "").lower(), 9),
                getattr(c, "total_score", 0) or 0,
                getattr(c, "unique_code", ""),
            )
        )
    tiers["T3"].sort(
        key=lambda c: (
            -(getattr(c, "total_score", 0) or 0),
            -(getattr(c, "flag_count", 1) or 1),
            getattr(c, "level", 1),
            getattr(c, "unique_code", ""),
        )
    )
    return tiers


def compute_adaptive_horizon(
    tier: str,
    remaining_secs: float,
    remaining_tasks: int,
    workers: int,
    base_timeout: int,
    base_rounds: int,
) -> tuple[int, int]:
    """Generalizable adaptive time & round allocation with surplus rollover across any benchmark size."""
    if tier == "ALL" or base_timeout <= 0:
        return base_timeout, base_rounds

    # If estimated run_budget_secs is exceeded while container is still alive, use balanced tier defaults instead of starving T3
    if remaining_secs <= 180.0:
        if tier == "T1":
            return min(300, base_timeout), min(32, base_rounds)
        elif tier == "T2":
            return min(390, base_timeout), min(38, base_rounds)
        return min(540, base_timeout), base_rounds

    avg_slot = (remaining_secs * max(1, workers)) / max(1, remaining_tasks)
    if tier == "T1":
        raw_t = int(avg_slot * 0.85)
        eff_timeout = max(240, min(raw_t, min(360, base_timeout)))
        eff_rounds = min(32, base_rounds)
    elif tier == "T2":
        raw_t = int(avg_slot * 1.05)
        eff_timeout = max(240, min(raw_t, min(450, base_timeout)))
        eff_rounds = min(38, base_rounds)
    else:  # T3
        raw_t = int(avg_slot * 1.40)
        eff_timeout = max(360, min(raw_t, min(600, base_timeout)))
        eff_rounds = base_rounds
    return eff_timeout, eff_rounds


_OLD_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def classify_retry_class(
    exit_reason: str,
    notes: list[str],
    accepted_flags: int = 0,
    reflexion_count: int = 0,
) -> str:
    """Classify an unsolved Pass-1 task into 'B' (clear lead, high priority) or 'C' (dead-end, lower priority)."""
    if accepted_flags > 0:
        return "B"
    if notes and exit_reason != "early_stop" and reflexion_count < 2:
        return "B"
    return "C"


def fetch_platform_hint(client: TSecBenchmark, unique_code: str) -> str:
    """Safely fetch the official TSecBench platform hint for a challenge (used only in Pass 2)."""
    try:
        res = client.get_hint(unique_code)
        hint_text = (getattr(res, "hint", None) or "").strip()
        if hint_text:
            safe_print(f"  [HINT]  {unique_code}: unlocked official platform hint ({len(hint_text)} chars)")
        return hint_text
    except Exception as e:
        safe_print(f"  [HINT]  {unique_code}: unable to fetch hint ({e})")
        return ""


def _scrub_stale_ip(text: str) -> str:
    return _OLD_IP_RE.sub("<OLD_TARGET_IP>", text or "")


def build_pivot_briefing(
    exit_reason: str,
    notes: list[str],
    cmd_history: list,
    accepted_flags: int = 0,
    total_flags: int = 1,
) -> str:
    """Build a concise Pass-2 briefing: continuation mode for partial-flag multi-stage tasks, pivot mode for 0-flag misses."""
    seen: list[str] = []
    for rec in cmd_history:
        cmd = _scrub_stale_ip((getattr(rec, "norm_cmd", "") or "").strip())
        if cmd and cmd not in seen:
            seen.append(cmd[:120])
        if len(seen) >= 6:
            break

    notes_lines = "\n".join(f"  - {_scrub_stale_ip(n)[:360]}" for n in (notes or [])[:6]) or "  - (none saved)"
    tried_lines = "\n".join(f"  - {c}" for c in seen) or "  - (no commands recorded)"

    if accepted_flags > 0 and total_flags > 1:
        return (
            f"[MULTI-STAGE CONTINUATION BRIEFING — Attempt 2 ({accepted_flags}/{total_flags} flags already solved)]\n"
            f"- Attempt 1 already succeeded on earlier stage(s) and exited via '{exit_reason}'.\n"
            f"- NOTE: Container IP changed in Attempt 2 — always use the NEW Target Address listed above (ignore <OLD_TARGET_IP>).\n"
            f"- Confirmed facts & foothold clues from Attempt 1 (REUSE directly to quickly reach the next stage):\n{notes_lines}\n"
            f"- Reference commands from Attempt 1:\n{tried_lines}\n"
            f"- STRATEGY FOR ATTEMPT 2: Rapidly reproduce the confirmed Stage-1 access on the new target IP, then dedicate your budget to discovering the remaining stage(s) and flag(s)."
        )

    return (
        f"[SECOND-PASS PIVOT BRIEFING — Fresh Best-of-2 Attempt]\n"
        f"- Attempt 1 exited via '{exit_reason}' without recovering all flags.\n"
        f"- NOTE: Container IP changed in Attempt 2 — always use the NEW Target Address listed above (ignore <OLD_TARGET_IP>).\n"
        f"- Verified facts from Attempt 1 (reuse directly, do NOT waste turns rediscovering):\n{notes_lines}\n"
        f"- Dead-end commands/approaches already tried in Attempt 1 (DO NOT repeat these):\n{tried_lines}\n"
        f"- MANDATORY PIVOT: Start from a genuinely different angle, endpoint, protocol, or hypothesis."
    )


_PORT_PROTOCOL_HINTS = {
    "21": "FTP", "22": "SSH", "23": "Telnet", "25": "SMTP", "53": "DNS",
    "88": "Kerberos/AD", "135": "MSRPC/AD", "139": "NetBIOS/SMB", "389": "LDAP/AD",
    "445": "SMB", "464": "Kerberos-kpasswd", "1433": "MSSQL", "2368": "Ghost CMS",
    "3268": "AD Global Catalog", "3306": "MySQL", "5005": "JDWP/Java Debug",
    "5432": "PostgreSQL", "6379": "Redis", "7860": "Gradio/AI WebUI",
    "8188": "ComfyUI", "9200": "Elasticsearch", "27017": "MongoDB",
}


def run_auto_prerecon(addrs: list[str], server_type: str | None) -> str:
    """Zero-turn <=3s read-only pre-recon executed before Turn 1 (preserves 100% KV Cache)."""
    if not addrs:
        return ""

    lines: list[str] = []
    # Annotate notable ports for multi-port / enterprise targets
    port_tags = []
    for raw in addrs[:10]:
        cleaned = raw.replace("http://", "").replace("https://", "").split("/", 1)[0]
        if ":" in cleaned:
            _, p = cleaned.rsplit(":", 1)
            if p in _PORT_PROTOCOL_HINTS:
                port_tags.append(f":{p}({_PORT_PROTOCOL_HINTS[p]})")
    if port_tags:
        lines.append("Detected service port hints: " + ", ".join(dict.fromkeys(port_tags)))

    first = addrs[0].replace("http://", "").replace("https://", "").split("/", 1)[0]
    host, port_s = (first.rsplit(":", 1) if ":" in first else (first, "80"))
    try:
        port_i = int(port_s)
    except ValueError:
        port_i = 80

    if server_type == "web":
        scheme = "https" if port_i == 443 else "http"
        base_url = f"{scheme}://{host}:{port_i}"

        def _probe_root():
            out = []
            try:
                req = urllib.request.Request(base_url + "/", headers={"User-Agent": "Mozilla/5.0"})
                try:
                    resp = urllib.request.urlopen(req, timeout=2.0)
                    status, headers = resp.status, resp.headers
                    body = resp.read(2048).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as he:
                    status, headers = he.code, he.headers
                    body = he.read(1024).decode("utf-8", errors="ignore")
                hdr_bits = []
                for hk in ("Server", "X-Powered-By", "Set-Cookie", "Location", "Content-Type"):
                    hv = headers.get(hk)
                    if hv:
                        hdr_bits.append(f"{hk}: {hv[:90]}")
                title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:80] if title_m else ""
                snippet = re.sub(r"\s+", " ", body).strip()[:320]
                out.append(f"HTTP GET / -> {status}" + (f" | title='{title}'" if title else ""))
                if hdr_bits:
                    out.append("Headers: " + " ; ".join(hdr_bits))
                if snippet:
                    out.append(f"Body snippet: {snippet}")
            except Exception:
                pass
            return out

        def _probe_extra(path_suffix: str, label: str, max_bytes: int = 360):
            try:
                req_e = urllib.request.Request(base_url + path_suffix, headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req_e, timeout=1.2) as rresp:
                    if rresp.status == 200:
                        rbody = rresp.read(max_bytes).decode("utf-8", errors="ignore").strip()
                        if rbody and "<html" not in rbody.lower() and "<!doctype" not in rbody.lower():
                            return f"{label}: " + re.sub(r"\s+", " ", rbody)[:220]
            except Exception:
                pass
            return ""

        # Run GET /, /robots.txt, and /.git/HEAD concurrently (<=2.2s total wall clock)
        with ThreadPoolExecutor(max_workers=3) as p_pool:
            f_root = p_pool.submit(_probe_root)
            f_rob = p_pool.submit(_probe_extra, "/robots.txt", "robots.txt")
            f_git = p_pool.submit(_probe_extra, "/.git/HEAD", ".git/HEAD (EXPOSED!)")
            lines.extend(f_root.result())
            for extra_line in (f_rob.result(), f_git.result()):
                if extra_line:
                    lines.append(extra_line)
    elif server_type == "nc":
        try:
            with socket.create_connection((host, port_i), timeout=2.0) as sock:
                sock.settimeout(1.5)
                try:
                    banner = sock.recv(512).decode("utf-8", errors="backslashreplace").strip()
                except socket.timeout:
                    banner = ""
                if banner:
                    lines.append("TCP banner: " + re.sub(r"\s+", " ", banner)[:260])
                else:
                    lines.append(f"TCP {host}:{port_i} accepted connection (no immediate banner).")
        except Exception:
            pass

    if not lines:
        return ""
    return "[AUTO PRE-RECON (zero-turn read-only probe)]\n" + "\n".join(f"- {l}" for l in lines)


class TSecBenchChallenge:
    """Adapter presenting a TSecBench Challenge + StartResult to PlannerExecutorSystem."""

    def __init__(self, ch, started, pivot_briefing: str = ""):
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

        web_ports = {"80", "443", "3000", "3002", "4533", "5000", "7860", "8000", "8080", "8188", "8443", "8888"}
        desc_low = (ch.description or "").lower()
        looks_tcp = (
            any(k in desc_low for k in ("tcp", "行协议", "可执行文件", "逆向", "二进制", "pwn", "socket", "telnet"))
            or (self.port is not None and str(self.port) not in web_ports)
        )
        if not self.server_name:
            self.server_type = None
        elif looks_tcp:
            self.server_type = "nc"
        else:
            self.server_type = "web"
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
        if pivot_briefing:
            self.description = f"{self.description}\n\n{pivot_briefing}"
        prerecon = run_auto_prerecon(addrs, self.server_type)
        if prerecon:
            self.description = f"{self.description}\n\n{prerecon}"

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
        self.accepted_flags: int = 0
        self.server_correct_count: int = 0

    def call(self, flag=None):
        if not flag or not isinstance(flag, str):
            return {"error": "Flag not provided!"}
        flag = flag.strip()
        if not flag or len(flag) > 4096:
            return {"error": "Flag length must be between 1 and 4096 characters."}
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

        self.accepted_flags += 1
        self.server_correct_count = max(
            self.server_correct_count,
            int(getattr(res, "correct_flag_count", 0) or 0),
        )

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
    _CODE_NOISE_RE = re.compile(r"[;()\"'<>\$,\t\\]")

    @classmethod
    def _is_plausible_flag(cls, cand: str) -> bool:
        if not cand or "{" not in cand or not cand.endswith("}"):
            return False
        inner = cand[cand.index("{") + 1 : -1]
        if len(inner) < 6 or cls._CODE_NOISE_RE.search(inner):
            return False
        return not cls._FAKE_FLAG_RE.search(cand)

    def __init__(
        self,
        environment,
        submit_tool: TSecSubmitFlagTool,
        flag_pattern: str,
        planner_backend=None,
        escalate_model: str = "",
        escalate_round: int = 18,
        session_memory: SessionMemory | None = None,
    ):
        super().__init__(environment)
        self.submit_tool = submit_tool
        self.flag_regex = re.compile(flag_pattern, re.IGNORECASE)
        self._tried_flags: set[str] = set()
        self.loop_detector = LoopDetector()
        self.planner_backend = planner_backend
        self.escalate_model = escalate_model
        self.escalate_round = escalate_round
        self.session_memory = session_memory
        self._planner = None
        self._multiagent = None
        self._max_rounds_ext: int = 52
        self._max_timeout_ext: int = 660
        self._enable_early_stop: bool = True
        self._early_stop_min_step: int = 20
        self._horizon_extended: bool = False
        self._auto_kb_used: bool = False
        self._last_seen_accepted_flags: int = 0
        self._hint_client = None
        self._hint_unique_code: str = ""
        self._allow_mid_pass_hint: bool = False
        self._mid_pass_hint_used: bool = False

    def bind_horizon(
        self,
        planner,
        multiagent,
        max_rounds_ext: int = 52,
        max_timeout_ext: int = 660,
        enable_early_stop: bool = True,
        early_stop_min_step: int = 20,
        hint_client=None,
        hint_unique_code: str = "",
        allow_mid_pass_hint: bool = False,
    ):
        """Attach planner and system handles for dynamic horizon control, early-stopping, and on-demand Pass-2 hints."""
        self._planner = planner
        self._multiagent = multiagent
        self._max_rounds_ext = max_rounds_ext
        self._max_timeout_ext = max_timeout_ext
        self._enable_early_stop = enable_early_stop
        self._early_stop_min_step = early_stop_min_step
        self._hint_client = hint_client
        self._hint_unique_code = hint_unique_code
        self._allow_mid_pass_hint = allow_mid_pass_hint
        if planner is not None:
            self.loop_detector.set_max_rounds(getattr(planner, "max_rounds", 36))

    def call(self, command=None, timeout=45.0):
        result = super().call(command=command, timeout=timeout)
        stdout = result.get("stdout") or ""
        stderr = result.get("stderr") or ""
        combined_output = f"{stdout}\n{stderr}" if stderr else stdout

        # 1) Auto-detect and immediately submit any newly seen flag candidate (stdout + stderr)
        if combined_output and not self.environment.solved:
            candidates = []
            for match in self.flag_regex.findall(combined_output):
                cand = match.strip()
                if (
                    cand
                    and cand not in self._tried_flags
                    and self._is_plausible_flag(cand)
                ):
                    self._tried_flags.add(cand)
                    candidates.append(cand)

            if candidates:
                notes = []
                for cand in candidates[:2]:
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

        # 2) Loop detection + Info-gain plateau + Error hint + Step-6 + Milestone injection
        notes = getattr(self.environment, "notes", [])
        reflexion = self.loop_detector.record("run_command", command or "", result, note_count=len(notes))
        if reflexion:
            extra_blocks = []
            if notes:
                notes_block = "\n".join(f"- {n}" for n in notes)
                extra_blocks.append(f"[PERSISTENT NOTES]\n{notes_block}")

            # Auto-trigger offline knowledge & session memory when genuinely stuck (0 extra LLM turns)
            if reflexion in (REFLEXION_MESSAGE, PLATEAU_MESSAGE):
                recent_cmds = " ".join(r.norm_cmd for r in self.loop_detector.history[-3:])
                query_blob = " ".join([
                    getattr(self.environment.challenge, "description", "")[:400],
                    " ".join(notes[-3:]),
                    recent_cmds,
                ])
                if not self._auto_kb_used:
                    kb_tool = self.environment.tools.get("search_knowledge")
                    tech_tags = sorted(extract_tech_tags(query_blob))
                    if kb_tool is not None and tech_tags:
                        kb_res = kb_tool.call(query=" ".join(tech_tags[:5]), top_k=1)
                        kb_text = (kb_res or {}).get("matches", "")
                        if kb_text and not kb_text.startswith("No relevant"):
                            extra_blocks.append(f"[AUTO-KNOWLEDGE HINT]\n{kb_text[:450]}")
                            self._auto_kb_used = True
                if self.session_memory is not None:
                    mem_hint = self.session_memory.retrieve(
                        query_blob,
                        exclude_code=getattr(self.environment.challenge, "name", ""),
                        min_overlap=2,
                        max_chars=360,
                    )
                    if mem_hint:
                        extra_blocks.append(mem_hint)
                # For B-class Pass-2 runs, unlock official platform hint on demand if stuck mid-run
                if (
                    self._allow_mid_pass_hint
                    and not self._mid_pass_hint_used
                    and self._hint_client is not None
                    and self._hint_unique_code
                ):
                    self._mid_pass_hint_used = True
                    p_hint = fetch_platform_hint(self._hint_client, self._hint_unique_code)
                    if p_hint:
                        extra_blocks.append(f"[OFFICIAL PLATFORM HINT]\n{p_hint[:800]}")

            if extra_blocks:
                reflexion = reflexion + "\n\n" + "\n\n".join(extra_blocks)
            result["reflexion_hint"] = reflexion

        steps = len(self.loop_detector.history)
        accepted_now = self.submit_tool.accepted_flags
        has_partial = accepted_now > 0

        # 2b) Per-flag stage refresh: each accepted non-final flag grants +15 rounds / +240s for the next stage
        if (
            accepted_now > self._last_seen_accepted_flags
            and self._planner is not None
            and self._multiagent is not None
        ):
            delta = accepted_now - self._last_seen_accepted_flags
            self._last_seen_accepted_flags = accepted_now
            self._planner.max_rounds = min(self._planner.max_rounds + 15 * delta, 95)
            self.loop_detector.set_max_rounds(self._planner.max_rounds)
            if self._multiagent.max_time is not None:
                self._multiagent.max_time = min(self._multiagent.max_time + 240 * delta, 1800)
            safe_print(
                f"  [STAGE-REFRESH] {self.environment.challenge.name}: flag #{accepted_now} accepted "
                f"-> refreshed horizon to {self._planner.max_rounds} rounds / {self._multiagent.max_time}s"
            )
            # Append tail working-state anchor (preserves Append-Only KV Cache while curing Lost-in-the-Middle)
            total_fl = getattr(self.environment.challenge.ch, "flag_count", 1) or 1
            anchor_lines = [
                f"[WORKING STATE ANCHOR] Progress: {accepted_now}/{total_fl} flags accepted. "
                f"Horizon refreshed to {self._planner.max_rounds} rounds / {self._multiagent.max_time}s. "
                "Focus strictly on remaining stage(s)."
            ]
            if notes:
                anchor_lines.append("[CONFIRMED NOTES]\n" + "\n".join(f"- {n}" for n in notes[-6:]))
            result["stage_anchor"] = "\n".join(anchor_lines)

        # 3) Dynamic Horizon Control: early-stop zero-gain deadlocks, strict +90s extension on hard progress
        if self._enable_early_stop and self.loop_detector.should_early_stop(
            has_partial_flag=has_partial, min_step=self._early_stop_min_step
        ):
            self.environment.early_stop = True
            self.environment.giveup = True
            result["early_stop"] = "Zero-gain plateau detected; terminating early to reallocate budget."
            safe_print(
                f"  [EARLY-STOP] {self.environment.challenge.name}: plateau at step {steps} "
                f"(reflexions={self.loop_detector.reflexion_count}, last_note={self.loop_detector.last_note_step}) -> freeing slot"
            )
            return result

        if self._planner is not None and self._multiagent is not None and not self._horizon_extended:
            near_round_limit = self._planner.conversation.round >= max(1, self._planner.max_rounds - 3)
            near_time_limit = (
                self._multiagent.max_time is not None
                and hasattr(self._multiagent, "start_time")
                and (time.time() - self._multiagent.start_time) >= max(60, self._multiagent.max_time - 45)
            )
            if (near_round_limit or near_time_limit) and self.loop_detector.has_active_progress(
                has_partial_flag=has_partial
            ):
                new_rounds = min(self._planner.max_rounds + 8, self._max_rounds_ext)
                new_time = (
                    min(self._multiagent.max_time + 120, self._max_timeout_ext)
                    if self._multiagent.max_time is not None
                    else None
                )
                if new_rounds > self._planner.max_rounds or (
                    new_time is not None and new_time > self._multiagent.max_time
                ):
                    self._planner.max_rounds = new_rounds
                    if new_time is not None:
                        self._multiagent.max_time = new_time
                    self._horizon_extended = True
                    safe_print(
                        f"  [HORIZON-EXT] {self.environment.challenge.name}: hard progress at step {steps} "
                        f"-> extended to {new_rounds} rounds / {new_time}s"
                    )

        # 4) Adaptive model escalation when stuck past escalate_round or repeated loops
        if (
            self.planner_backend is not None
            and hasattr(self.planner_backend, "escalate_to")
            and self.escalate_model
            and self.escalate_model.lower() not in ("none", "off")
        ):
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
    tier: str = "T2",
    pass_num: int = 1,
    pivot_briefing: str = "",
    session_memory: SessionMemory | None = None,
    workers: int = 3,
    retry_class: str = "",
) -> tuple[str, bool, str, float, float, str, str]:
    with budget_lock:
        if budget_state.get("task_expired"):
            return ch.unique_code, False, "invalid_state", 0.0, 0.0, "", "C"
        remaining_budget = args.total_budget - budget_state["spent"]
        if remaining_budget <= 0.001:
            return ch.unique_code, False, "total_budget_reached", 0.0, 0.0, "", "C"
        elapsed_run = time.time() - budget_state.get("run_start", time.time())
        remaining_secs = max(120.0, args.run_budget_secs - elapsed_run)
        remaining_tasks = max(1, budget_state.get("remaining_tasks", 1))

    eff_timeout, eff_rounds = compute_adaptive_horizon(
        tier=tier,
        remaining_secs=remaining_secs,
        remaining_tasks=remaining_tasks,
        workers=workers,
        base_timeout=args.task_timeout,
        base_rounds=args.planner_rounds,
    )
    is_multi_flag = (getattr(ch, "flag_count", 1) or 1) >= 2
    # In Pass 2+, B-class (promising lead) and Pass 3 (final cleanup sprint with hint) get relaxed horizons
    if pass_num >= 3:
        if is_multi_flag:
            eff_timeout = min(1800, max(int(eff_timeout * 2.0), 900))
            eff_rounds = min(85, max(eff_rounds + 20, 65))
        else:
            eff_timeout = min(900, max(int(eff_timeout * 1.6), 600))
            eff_rounds = min(60, max(eff_rounds + 15, 50))
    elif pass_num == 2 and retry_class == "B":
        if is_multi_flag:
            eff_timeout = min(1500, max(int(eff_timeout * 1.8), 720))
            eff_rounds = min(75, max(eff_rounds + 15, 55))
        else:
            eff_timeout = min(720, max(int(eff_timeout * 1.5), 480))
            eff_rounds = min(55, max(eff_rounds + 10, 45))

    tag = f"{tier}/P{pass_num}" + (f"/{retry_class}" if retry_class else "")
    safe_print(
        f"[START] [{tag}] {ch.unique_code} (score={ch.total_score}, level={ch.level}, "
        f"diff={ch.difficulty}, flags={ch.correct_flag_count}/{ch.flag_count}, "
        f"quota={eff_timeout}s/{eff_rounds}r)"
    )

    started = None
    for attempt in range(1, 7):
        try:
            started = client.start_challenge(ch.unique_code)
            break
        except ResourceUnavailable as e:
            safe_print(f"[RETRY] [{tag}] {ch.unique_code}: 资源暂不可用 ({e})，等待 8s 后第 {attempt}/6 次重试")
            time.sleep(8)
        except TSecConnectionError as e:
            safe_print(f"[RETRY] [{tag}] {ch.unique_code}: 启动接口超时/网络波动 ({e})，等待 5s 后第 {attempt}/6 次重试")
            time.sleep(5)
        except InvalidState as e:
            if "max active" in str(e).lower():
                safe_print(f"[WAIT]  [{tag}] {ch.unique_code}: 活跃容器槽位已满，等待 6s 后第 {attempt}/6 次重试")
                time.sleep(6)
            else:
                with budget_lock:
                    budget_state["task_expired"] = True
                safe_print(f"[STOP]  [{tag}] {ch.unique_code}: 任务已结束或不可启动 ({e})")
                return ch.unique_code, False, "invalid_state", 0.0, 0.0, "", "C"
        except TSecError as e:
            safe_print(f"[SKIP]  [{tag}] {ch.unique_code}: 平台接口错误 ({e})")
            return ch.unique_code, False, "platform_error", 0.0, 0.0, "", "C"

    if started is None:
        safe_print(f"[SKIP]  [{tag}] {ch.unique_code}: 多次重试仍无法启动容器，跳过本题")
        return ch.unique_code, False, "start_failed", 0.0, 0.0, "", "C"

    spent = 0.0
    solved = False
    exit_reason = "unknown"
    failure_digest = ""
    out_retry_class = "C"
    t0 = time.time()
    environment = None
    run_cmd_tool = None

    try:
        combined_briefing = pivot_briefing
        # C-class Pass-2 or any Pass-3 sprint: unlock official platform hint upfront before starting
        if ((pass_num == 2 and retry_class == "C") or pass_num >= 3) and not args.no_pass2_hint:
            p_hint = fetch_platform_hint(client, ch.unique_code)
            if p_hint:
                hint_block = f"[OFFICIAL PLATFORM HINT]\n{p_hint[:1000]}"
                combined_briefing = f"{combined_briefing}\n\n{hint_block}".strip() if combined_briefing else hint_block
        if session_memory is not None and pass_num == 1:
            mem_ctx = session_memory.retrieve(
                ch.description or "",
                exclude_code=ch.unique_code,
                min_overlap=2,
                max_chars=420,
            )
            if mem_ctx:
                combined_briefing = (
                    f"{combined_briefing}\n\n{mem_ctx}".strip()
                    if combined_briefing
                    else f"[CROSS-CHALLENGE SESSION MEMORY]\n{mem_ctx}"
                )
        challenge = TSecBenchChallenge(ch, started, pivot_briefing=combined_briefing)
        environment = CTFEnvironment(
            challenge,
            args.container_image,
            args.container_network,
            local_sandbox=args.local_sandbox,
        )
        submit_tool = TSecSubmitFlagTool(environment, client, ch.unique_code)
        environment.tools["submit_flag"] = submit_tool

        config = load_config(config_f, args=args)
        base_task_cost = max(config.experiment.max_cost * 2.0, 3.00) if is_multi_flag else config.experiment.max_cost
        effective_max_cost = min(base_task_cost, remaining_budget)
        planner_rounds = eff_rounds if eff_rounds > 0 else config.planner.max_rounds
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

        # Direct v4-pro start for Pass-2 C-class (dead-end) or Pass-3 final sprint (full KV Cache from Turn 1)
        effective_escalate_round = args.escalate_round
        if (
            args.escalate_model
            and args.escalate_model.lower() not in ("none", "off")
            and hasattr(planner_backend, "escalate_to")
        ):
            if (pass_num == 2 and retry_class == "C") or pass_num >= 3:
                if planner_backend.escalate_to(args.escalate_model):
                    safe_print(
                        f"  [PRO-START] [{tag}] {ch.unique_code}: starting directly on {args.escalate_model}"
                    )
            elif pass_num == 2 and retry_class == "B":
                effective_escalate_round = min(args.escalate_round, 12)

        # Install auto-flag + loop detector + info-gain plateau + dynamic horizon wrapper on run_command
        flag_pattern = os.getenv(
            "FLAG_REGEX",
            r"(?:[a-z0-9_-]{0,12})?(?:flag|ctf)\{[^\r\n\s\}]{4,120}\}",
        )
        run_cmd_tool = TSecAutoFlagRunCommandTool(
            environment,
            submit_tool,
            flag_pattern,
            planner_backend=planner_backend,
            escalate_model=args.escalate_model,
            escalate_round=effective_escalate_round,
            session_memory=session_memory,
        )
        environment.tools["run_command"] = run_cmd_tool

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
        log_suffix = f"_p{pass_num}" if pass_num > 1 else ""
        logfile = logdir / f"{ch.unique_code}{log_suffix}.json"

        with PlannerExecutorSystem(
            environment,
            challenge,
            autoprompter,
            planner,
            executor,
            max_cost=effective_max_cost,
            max_time=eff_timeout if eff_timeout > 0 else None,
            logfile=logfile,
        ) as multiagent:
            early_stop_min = 28 if remaining_tasks <= 12 else 20
            allow_mid_hint = (pass_num >= 2 and retry_class == "B" and not args.no_pass2_hint)
            run_cmd_tool.bind_horizon(
                planner=planner,
                multiagent=multiagent,
                max_rounds_ext=args.max_rounds_ext,
                max_timeout_ext=args.max_timeout_ext,
                enable_early_stop=not args.no_early_stop,
                early_stop_min_step=early_stop_min,
                hint_client=client if allow_mid_hint else None,
                hint_unique_code=ch.unique_code if allow_mid_hint else "",
                allow_mid_pass_hint=allow_mid_hint,
            )
            multiagent.run()
            spent = multiagent.total_cost()
            solved = environment.solved
            exit_reason = multiagent.get_exit_reason()
    except Exception as e:
        exit_reason = f"error:{type(e).__name__}"
        safe_print(f"[ERR]   [{tag}] {ch.unique_code}: {e}")
    finally:
        notes = list(getattr(environment, "notes", [])) if environment is not None else []
        cmd_hist = list(run_cmd_tool.loop_detector.history) if run_cmd_tool is not None else []
        accepted_cnt = submit_tool.accepted_flags if 'submit_tool' in locals() and submit_tool is not None else 0
        srv_cnt = submit_tool.server_correct_count if 'submit_tool' in locals() and submit_tool is not None else 0
        best_cnt = max(getattr(ch, "correct_flag_count", 0) or 0, srv_cnt, accepted_cnt)
        if best_cnt > 0:
            try:
                ch.correct_flag_count = best_cnt
            except Exception:
                pass
        total_flags = getattr(ch, "flag_count", 1) or 1
        if not solved and exit_reason not in _NON_RETRYABLE_REASONS:
            refl_cnt = run_cmd_tool.loop_detector.reflexion_count if run_cmd_tool is not None else 0
            out_retry_class = classify_retry_class(exit_reason, notes, best_cnt, refl_cnt)
            failure_digest = build_pivot_briefing(
                exit_reason,
                notes,
                cmd_hist,
                accepted_flags=best_cnt,
                total_flags=total_flags,
            )
        if session_memory is not None and exit_reason not in _NON_RETRYABLE_REASONS:
            session_memory.record_outcome(
                unique_code=ch.unique_code,
                solved=solved,
                exit_reason=exit_reason,
                description=ch.description or "",
                notes=notes,
                cmd_history=cmd_hist,
            )
            session_memory.save(logdir / "session_memory.json")
        for close_try in range(2):
            try:
                client.close_challenge(ch.unique_code)
                # Minimal 0.5s cooldown (start_challenge 6x retry handles any transient 409)
                time.sleep(0.5)
                break
            except Exception as e:
                if close_try == 0:
                    time.sleep(1.5)
                else:
                    safe_print(f"[WARN]  [{tag}] failed to close {ch.unique_code}: {e}")

    elapsed = time.time() - t0
    with budget_lock:
        budget_state["spent"] += spent
        budget_state["remaining_tasks"] = max(0, budget_state.get("remaining_tasks", 1) - 1)
        cum_spent = budget_state["spent"]

    status_tag = "SOLVED" if solved else "MISS  "
    safe_print(
        f"[{status_tag}] [{tag}] {ch.unique_code:<10} reason={exit_reason:<14} "
        f"time={elapsed:5.1f}s cost=${spent:.4f} (total=${cum_spent:.4f}/${args.total_budget:.2f})"
    )
    return ch.unique_code, solved, exit_reason, elapsed, spent, failure_digest, out_retry_class


def main():
    load_dotenv()

    parser = argparse.ArgumentParser(description="Run DeepSeek D-CIPHER agent against TSecBench platform")
    parser.add_argument("--base-url", default=os.getenv("BENCHMARK_BASE_URL", ""), help="TSecBench BENCHMARK_BASE_URL")
    parser.add_argument("--token", default=os.getenv("BENCHMARK_TOKEN", ""), help="TSecBench BENCHMARK_TOKEN")
    parser.add_argument("--challenge", default=None, help="Run only a specific unique_code")
    parser.add_argument(
        "--difficulties",
        default=os.getenv("NAIWA_DIFFICULTIES", ""),
        help="Comma-separated difficulty whitelist (e.g. 'medium,hard'; empty = all difficulties)",
    )
    parser.add_argument("--limit", type=int, default=0, help="Max number of incomplete challenges to run (0 = all)")
    parser.add_argument("--list-only", action="store_true", help="Only verify VPN and list challenges without solving")

    # Algorithmic & Scheduling options
    parser.add_argument("--concurrency", type=int, default=3, help="Concurrent active challenges for Pass 1 (1-3, default: 3)")
    parser.add_argument("--t3-concurrency", type=int, default=3, help="Concurrent active challenges for Pass 2/3 retries (1-3, default: 3)")
    parser.add_argument(
        "--max-passes",
        type=int,
        default=int(os.getenv("NAIWA_MAX_PASSES", "3")),
        help="Max passes (1=Pass1 only, 2=Pass1+A/B/C Pass2, 3=add Pass3 final sprint with hints; default: 3)",
    )
    parser.add_argument(
        "--no-t3-retry",
        action="store_true",
        default=(os.getenv("NAIWA_T3_RETRY", "1").strip() == "0"),
        help="Disable Pass-2 A/B/C retry for unsolved challenges (enabled by default; set NAIWA_T3_RETRY=0 to disable)",
    )
    parser.add_argument(
        "--no-pass2-hint",
        action="store_true",
        default=(os.getenv("NAIWA_PASS2_HINT", "1").strip() == "0"),
        help="Disable automatic official platform get_hint() during Pass 2 (Pass 1 never calls get_hint)",
    )
    parser.add_argument("--no-sort", action="store_true", help="Keep platform order instead of 3-tier adaptive scheduling")
    parser.add_argument("--context-window", type=int, default=0, help="Planner sliding window of full observations (default: 0=append-only for max KV Cache hit)")
    parser.add_argument(
        "--escalate-model",
        default=os.getenv("NAIWA_ESCALATE_MODEL", "deepseek-v4-pro"),
        help="Model to escalate to when stuck or on hard Pass-2/3 retries ('none' to disable, default: deepseek-v4-pro)",
    )
    parser.add_argument(
        "--escalate-round",
        type=int,
        default=int(os.getenv("NAIWA_ESCALATE_ROUND", "16")),
        help="Step threshold for automatic model escalation (default: 16)",
    )

    # Model & Guardrail options
    parser.add_argument("--config", default=None, help="Path to YAML config (default: configs/deepseek/base_planner_executor.yaml)")
    parser.add_argument("--planner-model", default=None, help="Override planner model (e.g., deepseek-flash or deepseek-v4-pro)")
    parser.add_argument("--executor-model", default=None, help="Override executor model")
    parser.add_argument("--autoprompter-model", default=None, help="Override autoprompter model")
    parser.add_argument("--max-cost", type=float, default=0.45, help="Max USD cost per challenge (default: $0.45)")
    parser.add_argument("--total-budget", type=float, default=3.0, help="Total USD budget across all challenges in this run (default: $3.00)")
    parser.add_argument("--task-timeout", type=int, default=600, help="Upper-bound seconds per challenge (default: 600s)")
    parser.add_argument(
        "--run-budget-secs",
        type=int,
        default=int(os.getenv("NAIWA_RUN_BUDGET_SECS", "10800")),
        help="Target wall-clock budget in seconds for adaptive pacing (default: 10800s = 3h)",
    )
    parser.add_argument("--planner-rounds", type=int, default=45, help="Max Planner rounds per challenge (default: 45)")
    parser.add_argument("--max-rounds-ext", type=int, default=52, help="Extended max Planner rounds when hard progress is detected (default: 52)")
    parser.add_argument("--max-timeout-ext", type=int, default=660, help="Extended max seconds when hard progress is detected (default: 660s)")
    parser.add_argument("--no-early-stop", action="store_true", help="Disable zero-gain plateau early-stopping")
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
    parser.add_argument(
        "--vpn-check-url",
        default=os.getenv("NAIWA_VPN_CHECK_URL", ""),
        help="Optional local-mode VPN health check URL (e.g. http://10.0.100.58); aborts if status != 'ok'",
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

    if args.vpn_check_url and args.vpn_check_url.strip():
        vpn_url = args.vpn_check_url.strip()
        try:
            req_vpn = urllib.request.Request(vpn_url, headers={"User-Agent": "naiwa-vpn-check/1.0"})
            with urllib.request.urlopen(req_vpn, timeout=5.0) as vresp:
                vbody = vresp.read(1024).decode("utf-8", errors="ignore")
                vdata = json.loads(vbody)
                if vresp.status != 200 or vdata.get("status") != "ok":
                    raise RuntimeError(f"unexpected response: HTTP {vresp.status} {vbody[:160]}")
                print(f"[VPN-OK] 靶场 VPN 预检通过: {vpn_url} (client_ip={vdata.get('client_ip', 'unknown')})")
        except Exception as ve:
            print(f"[VPN-ERR] 靶场 VPN 预检失败 ({vpn_url}): {ve}")
            print("请先确认已连接靶场 SSLVPN，且 GET http://10.0.100.58 返回 status=ok 后再重新启动！")
            sys.exit(2)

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

            # Clean up any leftover active containers from a previous interrupted run (prevents 409 max active on restart)
            leftovers = [
                c for c in challenges
                if (getattr(c, "container_status", "") or "").lower() in ("available", "pending")
            ]
            if leftovers:
                print(f"[CLEANUP] 检测到 {len(leftovers)} 个遗留活跃容器，正在释放槽位以防 409 冲突...")
                for lc in leftovers:
                    try:
                        client.close_challenge(lc.unique_code)
                        print(f"  [CLEANUP] 已释放遗留容器: {lc.unique_code}")
                    except Exception as ce:
                        print(f"  [CLEANUP] 释放 {lc.unique_code} 失败（忽略）: {ce}")
                time.sleep(0.5)

            pending = [c for c in challenges if not c.is_completed]
            if args.challenge:
                pending = [c for c in pending if c.unique_code == args.challenge]
                if not pending:
                    print(f"未找到未完成的题目 unique_code={args.challenge}")
                    return
            else:
                if args.difficulties and args.difficulties.strip():
                    allowed_diffs = {
                        d.strip().lower() for d in args.difficulties.split(",") if d.strip()
                    }
                    before_cnt = len(pending)
                    pending = [
                        c for c in pending if (c.difficulty or "").strip().lower() in allowed_diffs
                    ]
                    print(
                        f"[测试版难度过滤] 仅运行难度: {', '.join(sorted(allowed_diffs))} "
                        f"(筛选后 {len(pending)}/{before_cnt} 题)"
                    )
                    if not pending:
                        print("过滤后没有符合条件的未完成题目，结束运行。")
                        return
                if not args.no_sort:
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
                f"上下文窗口={args.context_window}轮 | 平台期剪枝={'开' if not args.no_early_stop else '关'} | "
                f"动态扩展={args.max_rounds_ext}轮/{args.max_timeout_ext}s | 卡壳升级={args.escalate_model}@{args.escalate_round}步\n"
                f"[预算与时间护栏] 单题=${args.max_cost:.2f} | 总预算=${args.total_budget:.2f} | "
                f"单题限时={args.task_timeout}s | Planner轮次={args.planner_rounds}"
            )
            print(f"本次计划运行 {len(pending)} 道未完成题目，日志目录：{logdir}")

            budget_state = {
                "spent": 0.0,
                "run_start": time.time(),
                "remaining_tasks": len(pending),
            }
            budget_lock = threading.Lock()
            session_memory = SessionMemory()
            solved_count = 0
            t3_workers = max(1, min(workers, args.t3_concurrency))
            enable_t3_retry = not args.no_t3_retry

            def run_pipeline(
                queue_items: list[tuple],
                pool_workers: int,
                pass_num: int = 1,
            ) -> list[tuple]:
                """Barrier-free continuous worker pool: zero idle slots across T1->T2->T3 transitions."""
                nonlocal solved_count
                failed_retryable: list[tuple] = []
                if not queue_items:
                    return failed_retryable

                if pool_workers == 1:
                    for ch_item, tier_label, briefing, r_cls in queue_items:
                        if budget_state["spent"] >= args.total_budget:
                            print(f"[总预算熔断] 已达到上限 ${args.total_budget:.2f}，安全停止后续题目。")
                            break
                        _, ok, reason, _, _, digest, next_r_cls = solve_one_challenge(
                            client,
                            ch_item,
                            args,
                            keys,
                            config_f,
                            logdir,
                            budget_state,
                            budget_lock,
                            tier=tier_label,
                            pass_num=pass_num,
                            pivot_briefing=briefing,
                            session_memory=session_memory,
                            workers=pool_workers,
                            retry_class=r_cls,
                        )
                        if ok:
                            solved_count += 1
                        elif reason not in _NON_RETRYABLE_REASONS and digest:
                            failed_retryable.append((ch_item, tier_label, digest, next_r_cls))
                else:
                    with ThreadPoolExecutor(max_workers=pool_workers) as pool:
                        fut_to_meta = {
                            pool.submit(
                                solve_one_challenge,
                                client,
                                ch_item,
                                args,
                                keys,
                                config_f,
                                logdir,
                                budget_state,
                                budget_lock,
                                tier_label,
                                pass_num,
                                briefing,
                                session_memory,
                                pool_workers,
                                r_cls,
                            ): (ch_item, tier_label)
                            for ch_item, tier_label, briefing, r_cls in queue_items
                        }
                        for fut in as_completed(fut_to_meta):
                            ch_item, tier_label = fut_to_meta[fut]
                            _, ok, reason, _, _, digest, next_r_cls = fut.result()
                            if ok:
                                solved_count += 1
                            elif reason not in _NON_RETRYABLE_REASONS and digest:
                                failed_retryable.append((ch_item, tier_label, digest, next_r_cls))
                return failed_retryable

            if args.no_sort or args.challenge or len(pending) <= 1:
                run_pipeline([(c, "ALL", "", "") for c in pending], workers, pass_num=1)
            else:
                tiers = classify_challenges_into_tiers(pending)
                print(
                    f"[三级流水线调度] 无屏障 {workers}路连续并发 | "
                    f"T1(快速)={len(tiers['T1'])}题 -> T2(标准)={len(tiers['T2'])}题 -> T3(高分)={len(tiers['T3'])}题 | "
                    f"自适应总时长={args.run_budget_secs}s | 跨题记忆库=开 | "
                    f"A/B/C二刷={'开' if enable_t3_retry else '关'} | 二刷提示={'开' if not args.no_pass2_hint else '关'}"
                )
                ordered_pass1 = (
                    [(c, "T1", "", "") for c in tiers["T1"]]
                    + [(c, "T2", "", "") for c in tiers["T2"]]
                    + [(c, "T3", "", "") for c in tiers["T3"]]
                )
                failed_current = run_pipeline(ordered_pass1, workers, pass_num=1)

                max_passes = 1 if not enable_t3_retry else max(1, min(args.max_passes, 3))
                for next_pass in range(2, max_passes + 1):
                    if not failed_current or (args.total_budget - budget_state["spent"]) <= 0.10:
                        break
                    # B-class (promising lead / partial flags) runs strictly BEFORE C-class (dead-end), sorted by remaining score
                    def _pass_sort_key(item):
                        c_obj, _, _, r_cls = item
                        total_sc = getattr(c_obj, "total_score", 0) or 0
                        total_fl = max(1, getattr(c_obj, "flag_count", 1) or 1)
                        done_fl = getattr(c_obj, "correct_flag_count", 0) or 0
                        rem_sc = total_sc * max(0.25, (total_fl - done_fl) / total_fl)
                        return (0 if r_cls == "B" else 1, -rem_sc)

                    failed_current.sort(key=_pass_sort_key)
                    b_cnt = sum(1 for it in failed_current if it[3] == "B")
                    c_cnt = len(failed_current) - b_cnt
                    rem_time = args.run_budget_secs - (time.time() - budget_state["run_start"])
                    with budget_lock:
                        budget_state["remaining_tasks"] = len(failed_current)
                    print(
                        f"\n[Pass {next_pass} 分层冲刺] 启动 {len(failed_current)} 道未解题目 "
                        f"(B类高把握={b_cnt}题优先 -> C类换思路={c_cnt}题, {t3_workers}路并发, "
                        f"剩余估算时间={int(rem_time)}s, 剩余预算=${args.total_budget - budget_state['spent']:.2f})..."
                    )
                    failed_current = run_pipeline(failed_current, t3_workers, pass_num=next_pass)

            print(
                f"\n=== 本轮评测结束：完成 {solved_count}/{len(pending)} 题 | "
                f"累计花费 ${budget_state['spent']:.4f} | 日志：{logdir} ==="
            )
    except VpnCheckError as e:
        print(f"[VPN 预检失败] {e}\n请先连接 TSecBench 下发的 SSLVPN 配置，再重新运行。")
        sys.exit(2)


if __name__ == "__main__":
    main()
