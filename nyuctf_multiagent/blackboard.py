"""Lightweight SQLite dual-graph blackboard, coverage ledger, FTS5 trace archive, and CHAP handoff."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from pathlib import Path


_OLD_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_VALID_ASSET_KINDS = {"host", "port", "endpoint", "credential", "artifact", "flag_clue", "service"}
_VALID_COVERAGE_OUTCOMES = {"ruled_out", "no_issue", "vulnerable", "blocked"}


def _scrub_ips(text: str) -> str:
    return _OLD_IP_RE.sub("<OLD_TARGET_IP>", text or "")


class ChallengeBlackboard:
    """Per-challenge structured state: Asset Graph + Exploration Graph + Coverage Ledger + Trace FTS5.

    Inspired by ARTEX's dual-graph persistence and coverage_ledger, implemented with zero external
    dependencies using Python's built-in sqlite3 (supports both in-memory and disk-backed modes).
    """

    def __init__(self, challenge_code: str = "", db_path: Path | None = None):
        self.challenge_code = challenge_code
        self.db_path = Path(db_path) if db_path else None
        self._lock = threading.Lock()
        self._fts_ready = False
        self.segment_num = 1
        self.pass_num = 1

        if self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn_target = str(self.db_path)
        else:
            conn_target = ":memory:"

        self._conn = sqlite3.connect(conn_target, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS assets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    source_step INTEGER NOT NULL DEFAULT 0,
                    evidence TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    UNIQUE(kind, value)
                );

                CREATE TABLE IF NOT EXISTS exploration_nodes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    node_type TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    parent_id INTEGER,
                    edge_type TEXT NOT NULL DEFAULT '',
                    source_step INTEGER NOT NULL DEFAULT 0,
                    evidence TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS coverage_ledger (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_surface TEXT NOT NULL,
                    risk_class TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    evidence TEXT NOT NULL DEFAULT '',
                    source_step INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    UNIQUE(target_surface, risk_class)
                );

                CREATE TABLE IF NOT EXISTS trace_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pass_num INTEGER NOT NULL DEFAULT 1,
                    segment_num INTEGER NOT NULL DEFAULT 1,
                    step_num INTEGER NOT NULL DEFAULT 0,
                    tool_name TEXT NOT NULL,
                    command TEXT NOT NULL,
                    returncode INTEGER,
                    stdout TEXT NOT NULL DEFAULT '',
                    stderr TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL
                );
                """
            )
            try:
                cur.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS trace_fts USING fts5(
                        trace_id UNINDEXED,
                        command,
                        stdout,
                        stderr,
                        tokenize='unicode61'
                    )
                    """
                )
                self._fts_ready = True
            except Exception:
                self._fts_ready = False
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    # --- Asset Graph ("What exists?") ---
    def add_asset(
        self,
        kind: str,
        value: str,
        detail: str = "",
        source_step: int = 0,
        evidence: str = "",
    ) -> int:
        norm_kind = (kind or "artifact").strip().lower()
        if norm_kind not in _VALID_ASSET_KINDS:
            norm_kind = "artifact"
        norm_val = (value or "").strip()[:300]
        if not norm_val:
            return 0
        norm_detail = (detail or "").strip()[:300]
        norm_ev = (evidence or "").strip()[:240]
        ts = time.time()
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                INSERT INTO assets(kind, value, detail, source_step, evidence, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(kind, value) DO UPDATE SET
                    detail = CASE WHEN excluded.detail != '' THEN excluded.detail ELSE assets.detail END,
                    evidence = CASE WHEN excluded.evidence != '' THEN excluded.evidence ELSE assets.evidence END,
                    source_step = CASE WHEN excluded.source_step > 0 THEN excluded.source_step ELSE assets.source_step END
                """,
                (norm_kind, norm_val, norm_detail, int(source_step or 0), norm_ev, ts),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    # --- Exploration Graph ("What was tried, verified, or spawned?") ---
    def add_node(
        self,
        node_type: str,
        summary: str,
        status: str = "verified",
        parent_id: int | None = None,
        edge_type: str = "",
        source_step: int = 0,
        evidence: str = "",
    ) -> int:
        norm_type = (node_type or "fact").strip().lower()
        if norm_type not in {"fact", "hypothesis", "intent", "finding"}:
            norm_type = "fact"
        norm_status = (status or "verified").strip().lower()
        if norm_status not in {"active", "verified", "ruled_out"}:
            norm_status = "verified"
        text = (summary or "").strip()[:400]
        if not text:
            return 0
        norm_ev = (evidence or "").strip()[:240]
        ts = time.time()
        with self._lock:
            cur = self._conn.cursor()
            existing = cur.execute(
                "SELECT id FROM exploration_nodes WHERE node_type = ? AND summary = ? LIMIT 1",
                (norm_type, text),
            ).fetchone()
            if existing:
                cur.execute(
                    "UPDATE exploration_nodes SET status = ?, evidence = CASE WHEN ? != '' THEN ? ELSE evidence END WHERE id = ?",
                    (norm_status, norm_ev, norm_ev, int(existing["id"])),
                )
                self._conn.commit()
                return int(existing["id"])
            cur.execute(
                """
                INSERT INTO exploration_nodes(
                    node_type, summary, status, parent_id, edge_type, source_step, evidence, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (norm_type, text, norm_status, parent_id, (edge_type or "")[:32], int(source_step or 0), norm_ev, ts),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    # --- Coverage Ledger ("Explicit negative/positive coverage") ---
    def record_coverage(
        self,
        target_surface: str,
        risk_class: str,
        outcome: str = "ruled_out",
        evidence: str = "",
        source_step: int = 0,
    ) -> int:
        surface = (target_surface or "").strip()[:200]
        rclass = (risk_class or "general").strip().lower()[:80]
        out = (outcome or "ruled_out").strip().lower()
        if out not in _VALID_COVERAGE_OUTCOMES:
            out = "ruled_out"
        if not surface:
            return 0
        ev = (evidence or "").strip()[:240]
        ts = time.time()
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                INSERT INTO coverage_ledger(target_surface, risk_class, outcome, evidence, source_step, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(target_surface, risk_class) DO UPDATE SET
                    outcome = excluded.outcome,
                    evidence = CASE WHEN excluded.evidence != '' THEN excluded.evidence ELSE coverage_ledger.evidence END,
                    source_step = CASE WHEN excluded.source_step > 0 THEN excluded.source_step ELSE coverage_ledger.source_step END,
                    created_at = excluded.created_at
                """,
                (surface, rclass, out, ev, int(source_step or 0), ts),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    # --- Trace Archive (ARTEX search_all_worker_traces equivalent) ---
    def record_trace(
        self,
        step_num: int,
        tool_name: str,
        command: str,
        returncode: int | None,
        stdout: str,
        stderr: str,
    ) -> int:
        cmd_s = (command or "")[:600]
        out_s = (stdout or "")[:4000]
        err_s = (stderr or "")[:1500]
        ts = time.time()
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                INSERT INTO trace_entries(
                    pass_num, segment_num, step_num, tool_name, command, returncode, stdout, stderr, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (self.pass_num, self.segment_num, int(step_num or 0), tool_name, cmd_s, returncode, out_s, err_s, ts),
            )
            tid = int(cur.lastrowid or 0)
            if self._fts_ready and tid > 0:
                try:
                    cur.execute(
                        "INSERT INTO trace_fts(trace_id, command, stdout, stderr) VALUES (?, ?, ?, ?)",
                        (tid, cmd_s, out_s, err_s),
                    )
                except Exception:
                    pass
            self._conn.commit()
            return tid

    def search_traces(self, query: str, limit: int = 3) -> list[dict]:
        """Keyword/BM25 search across historical tool outputs without bloating active context."""
        raw_q = (query or "").strip()
        if not raw_q:
            return []
        k = min(max(int(limit or 3), 1), 6)
        tokens = [
            re.sub(r"[^a-zA-Z0-9_\u4e00-\u9fff]", "", tok)
            for tok in re.split(r"[\s,;/|:\-]+", raw_q)
        ]
        tokens = [t for t in tokens if len(t) >= 2][:8]

        with self._lock:
            rows = []
            if self._fts_ready and tokens:
                match_expr = " OR ".join(f'"{t}"' for t in tokens)
                try:
                    rows = self._conn.execute(
                        """
                        SELECT t.id, t.pass_num, t.segment_num, t.step_num, t.tool_name,
                               t.command, t.returncode, t.stdout, t.stderr
                        FROM trace_fts f
                        JOIN trace_entries t ON t.id = f.trace_id
                        WHERE trace_fts MATCH ?
                        ORDER BY bm25(trace_fts, 3.0, 2.0, 1.5) ASC, t.id DESC
                        LIMIT ?
                        """,
                        (match_expr, k),
                    ).fetchall()
                except Exception:
                    rows = []
            if not rows:
                like_pat = f"%{raw_q[:80]}%"
                rows = self._conn.execute(
                    """
                    SELECT id, pass_num, segment_num, step_num, tool_name,
                           command, returncode, stdout, stderr
                    FROM trace_entries
                    WHERE command LIKE ? OR stdout LIKE ? OR stderr LIKE ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (like_pat, like_pat, like_pat, k),
                ).fetchall()

        results = []
        for r in rows:
            out_snip = (r["stdout"] or "").strip()
            err_snip = (r["stderr"] or "").strip()
            results.append(
                {
                    "trace_id": int(r["id"]),
                    "pass": int(r["pass_num"]),
                    "segment": int(r["segment_num"]),
                    "step": int(r["step_num"]),
                    "command": (r["command"] or "")[:200],
                    "returncode": r["returncode"],
                    "stdout_snippet": out_snip[:600],
                    "stderr_snippet": err_snip[:260],
                }
            )
        return results

    def counts(self) -> dict[str, int]:
        with self._lock:
            return {
                "assets": int(self._conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]),
                "nodes": int(self._conn.execute("SELECT COUNT(*) FROM exploration_nodes").fetchone()[0]),
                "coverage": int(self._conn.execute("SELECT COUNT(*) FROM coverage_ledger").fetchone()[0]),
                "traces": int(self._conn.execute("SELECT COUNT(*) FROM trace_entries").fetchone()[0]),
            }

    def format_summary(self, max_chars: int = 2200, scrub_ips: bool = False) -> str:
        """Render a compact, deterministic markdown summary for CHAP handoff or tool readback."""
        clean = _scrub_ips if scrub_ips else (lambda s: s or "")
        with self._lock:
            assets = self._conn.execute(
                "SELECT kind, value, detail, source_step FROM assets ORDER BY id ASC LIMIT 20"
            ).fetchall()
            facts = self._conn.execute(
                "SELECT node_type, summary, status, source_step, evidence FROM exploration_nodes ORDER BY id ASC LIMIT 20"
            ).fetchall()
            covs = self._conn.execute(
                "SELECT target_surface, risk_class, outcome, evidence, source_step FROM coverage_ledger ORDER BY id ASC LIMIT 16"
            ).fetchall()

        sections: list[str] = []
        if assets:
            lines = ["[ASSETS]"]
            for a in assets:
                step_tag = f" (s{a['source_step']})" if a["source_step"] else ""
                det = f" — {clean(a['detail'])[:120]}" if a["detail"] else ""
                lines.append(f"- ({a['kind']}) {clean(a['value'])[:140]}{det}{step_tag}")
            sections.append("\n".join(lines))

        verified = [f for f in facts if f["status"] != "ruled_out"]
        if verified:
            lines = ["[VERIFIED FACTS & LEADS]"]
            for f in verified:
                step_tag = f" (s{f['source_step']})" if f["source_step"] else ""
                ev = f" [ev: {clean(f['evidence'])[:100]}]" if f["evidence"] else ""
                lines.append(f"- [{f['node_type']}] {clean(f['summary'])[:220]}{ev}{step_tag}")
            sections.append("\n".join(lines))

        ruled_out_lines = []
        for c in covs:
            ev = f" ({clean(c['evidence'])[:100]})" if c["evidence"] else ""
            ruled_out_lines.append(
                f"- {clean(c['target_surface'])[:100]} :: {c['risk_class']} => {c['outcome']}{ev}"
            )
        for f in facts:
            if f["status"] == "ruled_out":
                ruled_out_lines.append(f"- [ruled_out] {clean(f['summary'])[:180]}")
        if ruled_out_lines:
            sections.append("[COVERAGE LEDGER — DO NOT REPEAT RULED-OUT PATHS]\n" + "\n".join(ruled_out_lines))

        if not sections:
            return "(blackboard empty)"
        text = "\n\n".join(sections)
        if len(text) > max_chars:
            text = text[: max_chars - 32] + "\n... [blackboard truncated]"
        return text

    def build_chap_handoff(
        self,
        reason: str,
        next_intent: str = "",
        notes: list[str] | None = None,
        accepted_flags: int = 0,
        total_flags: int = 1,
        cross_pass: bool = False,
    ) -> str:
        """Build a clean-slate CHAP handoff prompt block (preserving KV Cache on the new segment)."""
        summary = self.format_summary(max_chars=1800, scrub_ips=cross_pass)
        clean = _scrub_ips if cross_pass else (lambda s: s or "")
        lines = [
            f"[CHAP CONTEXT HANDOFF — Segment {self.segment_num + 1} (trigger={reason}, flags={accepted_flags}/{total_flags})]",
            "- Previous raw terminal stdout was archived to keep your context sharp and cost-efficient.",
            "- Call `search_trace(query=...)` if you need to inspect any earlier raw command output, headers, or error stack.",
        ]
        if cross_pass:
            lines.append("- Target container IP changed in this pass; ALWAYS use the NEW Target Address above.")
        if summary and summary != "(blackboard empty)":
            lines.append(summary)
        elif notes:
            notes_str = "\n".join(f"- {clean(n)[:260]}" for n in notes[-6:])
            lines.append(f"[CONFIRMED NOTES]\n{notes_str}")
        if next_intent:
            lines.append(f"[ANCHORED NEXT INTENT]\n- {next_intent.strip()}")
        else:
            lines.append(
                "[ANCHORED NEXT INTENT]\n"
                "- Pivot strictly away from ruled-out paths in the Coverage Ledger; target an unexplored surface or verified lead."
            )
        return "\n\n".join(lines)

    def to_dict(self) -> dict:
        """Export blackboard state to a JSON-serializable dict for logs and checkpoints."""
        with self._lock:
            assets = [dict(r) for r in self._conn.execute("SELECT * FROM assets ORDER BY id ASC").fetchall()]
            nodes = [dict(r) for r in self._conn.execute("SELECT * FROM exploration_nodes ORDER BY id ASC").fetchall()]
            covs = [dict(r) for r in self._conn.execute("SELECT * FROM coverage_ledger ORDER BY id ASC").fetchall()]
            trace_cnt = int(self._conn.execute("SELECT COUNT(*) FROM trace_entries").fetchone()[0])
        return {
            "challenge_code": self.challenge_code,
            "pass_num": self.pass_num,
            "segment_num": self.segment_num,
            "trace_count": trace_cnt,
            "assets": assets,
            "exploration_nodes": nodes,
            "coverage_ledger": covs,
        }
