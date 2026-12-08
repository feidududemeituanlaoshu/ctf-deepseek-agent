"""Offline read-only knowledge lookup tool backed by SQLite FTS5 (BM25) + compact JSON indexes."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from pathlib import Path

from ..logging import logger
from .tool import Tool


class SearchKnowledgeTool(Tool):
    """Lightweight offline BM25 (SQLite FTS5) + fallback keyword search over curated technique & trap cards."""

    NAME = "search_knowledge"
    DESCRIPTION = (
        "Search the local offline CTF knowledge base (technique cards & common pitfall signals) "
        "by keywords (e.g., 'rsa', 'jwt', 'ssti', 'lfi', 'ret2libc', 'png crc'). "
        "Use only when stuck or checking a specific technique."
    )
    PARAMETERS = {
        "query": ("string", "space-separated keywords describing the topic, technology, or symptom"),
        "top_k": ("number", "max number of technique cards to return (default 2, max 3)"),
    }
    REQUIRED_PARAMETERS = {"query"}
    MAX_RESULT_CHARS = 1800

    _lock = threading.Lock()
    _cached_techniques: list[dict] | None = None
    _cached_traps: list[dict] | None = None
    _fts_conn: sqlite3.Connection | None = None
    _fts_ready: bool = False

    def __init__(self, environment):
        super().__init__()
        self.environment = environment
        self._ensure_loaded()

    @classmethod
    def _knowledge_dir(cls) -> Path:
        return Path(__file__).resolve().parents[2] / "knowledge"

    @classmethod
    def _build_fts_index(cls, techniques: list[dict]) -> None:
        """Build an in-memory SQLite FTS5 index for fast BM25 relevance ranking (0 extra deps)."""
        try:
            conn = sqlite3.connect(":memory:", check_same_thread=False)
            conn.execute(
                "CREATE VIRTUAL TABLE tech_fts USING fts5("
                "idx UNINDEXED, name, keywords, domain, tools, signal, steps, "
                "tokenize='unicode61')"
            )
            rows = []
            for idx, card in enumerate(techniques):
                rows.append((
                    idx,
                    str(card.get("name", "")),
                    " ".join(str(k) for k in (card.get("keywords") or [])),
                    str(card.get("domain", "")),
                    " ".join(str(t) for t in (card.get("tools") or [])),
                    f"{card.get('signal', '')} {card.get('signal_en', '')}",
                    " ".join(str(s) for s in (card.get("steps") or [])),
                ))
            conn.executemany(
                "INSERT INTO tech_fts(idx, name, keywords, domain, tools, signal, steps) VALUES (?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            cls._fts_conn = conn
            cls._fts_ready = True
        except Exception:
            cls._fts_conn = None
            cls._fts_ready = False

    @classmethod
    def _ensure_loaded(cls):
        with cls._lock:
            if cls._cached_techniques is not None:
                return
            kdir = cls._knowledge_dir()
            tech_path = kdir / "techniques.json"
            trap_path = kdir / "traps.json"

            cls._cached_techniques = []
            cls._cached_traps = []

            if tech_path.exists():
                data = json.loads(tech_path.read_text(encoding="utf-8"))
                cls._cached_techniques = data.get("techniques", []) if isinstance(data, dict) else []
            if trap_path.exists():
                data = json.loads(trap_path.read_text(encoding="utf-8"))
                cls._cached_traps = data.get("signals", []) if isinstance(data, dict) else []

            if cls._cached_techniques:
                cls._build_fts_index(cls._cached_techniques)

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        return [t for t in re.split(r"[\s,;/|_\-]+", (text or "").lower()) if len(t) >= 2]

    def _fts_search(self, tokens: list[str], limit: int) -> list[tuple[float, dict]]:
        """Query the FTS5 BM25 index with column weights (name > keywords > domain/tools > signal > steps)."""
        if not self._fts_ready or self._fts_conn is None or not tokens:
            return []
        safe_terms = []
        for tok in tokens[:8]:
            cleaned = re.sub(r"[^a-z0-9_\u4e00-\u9fff]", "", tok)
            if len(cleaned) >= 2:
                safe_terms.append(f'"{cleaned}"')
        if not safe_terms:
            return []
        match_expr = " OR ".join(safe_terms)
        try:
            with self._lock:
                cur = self._fts_conn.execute(
                    "SELECT idx, bm25(tech_fts, 6.0, 5.0, 3.0, 3.0, 2.0, 1.0) AS rank "
                    "FROM tech_fts WHERE tech_fts MATCH ? ORDER BY rank ASC LIMIT ?",
                    (match_expr, limit),
                )
                hits = cur.fetchall()
            # SQLite bm25() returns negative scores (more negative = better match)
            return [(-float(rank), self._cached_techniques[int(idx)]) for idx, rank in hits]
        except Exception:
            return []

    def _score_technique(self, card: dict, tokens: list[str], raw_q: str) -> float:
        score = 0.0
        name = str(card.get("name", "")).lower()
        domain = str(card.get("domain", "")).lower()
        keywords = " ".join(str(k).lower() for k in (card.get("keywords") or []))
        tools = " ".join(str(t).lower() for t in (card.get("tools") or []))
        signal = (str(card.get("signal", "")) + " " + str(card.get("signal_en", ""))).lower()
        steps = " ".join(str(s).lower() for s in (card.get("steps") or []))

        if raw_q and (raw_q in name or raw_q in keywords):
            score += 12.0

        for tok in tokens:
            if tok in name:
                score += 6.0
            if tok in keywords:
                score += 5.0
            if tok in domain or tok in tools:
                score += 3.0
            if tok in signal:
                score += 2.0
            if tok in steps:
                score += 1.0
        return score

    @staticmethod
    def _format_card(card: dict) -> str:
        lines = [f"[{card.get('id', '?')}] {card.get('name', '')} ({card.get('domain', '')})"]
        if card.get("signal"):
            lines.append(f"  Signal: {str(card['signal'])[:200]}")
        if card.get("tools"):
            lines.append(f"  Tools: {', '.join(str(t) for t in card['tools'][:8])}")
        if card.get("steps"):
            step_lines = [f"    - {str(s)[:160]}" for s in card["steps"][:5]]
            lines.append("  Steps:\n" + "\n".join(step_lines))
        if card.get("traps"):
            trap_lines = [f"    ! {str(t)[:140]}" for t in card["traps"][:3]]
            lines.append("  Traps:\n" + "\n".join(trap_lines))
        return "\n".join(lines)

    def call(self, query=None, top_k=2):
        if not query or not isinstance(query, str):
            return {"error": "Query string is required."}

        k = min(max(int(top_k or 2), 1), 3)
        raw_q = query.strip().lower()
        tokens = self._tokenize(raw_q)
        if not tokens:
            return {"error": "Query too short; provide specific keywords."}

        # Hybrid: SQLite FTS5 BM25 first, blended with substring fallback (handles CJK & partial terms cleanly)
        fts_hits = self._fts_search(tokens, limit=k * 3)
        by_id: dict[str, tuple[float, dict]] = {}
        for bm25_score, card in fts_hits:
            cid = str(card.get("id", card.get("name", "")))
            by_id[cid] = (bm25_score, card)

        for card in self._cached_techniques or []:
            sc = self._score_technique(card, tokens, raw_q)
            if sc > 0:
                cid = str(card.get("id", card.get("name", "")))
                prev_sc = by_id[cid][0] if cid in by_id else 0.0
                by_id[cid] = (prev_sc + sc * 0.5, card)

        ranked = sorted(by_id.values(), key=lambda x: x[0], reverse=True)
        blocks = [self._format_card(card) for _, card in ranked[:k]]

        # Also check high-level pitfall signals if any keyword matches
        trap_hits = []
        for sig in self._cached_traps or []:
            hay = (str(sig.get("signal", "")) + " " + str(sig.get("when_to_doubt", ""))).lower()
            if any(tok in hay for tok in tokens):
                trap_hits.append(f"[TRAP] {sig.get('signal', '')}: {str(sig.get('when_to_doubt', ''))[:160]}")
        if trap_hits:
            blocks.append("\n".join(trap_hits[:2]))

        if not blocks:
            return {"matches": "No relevant offline knowledge cards found for this query."}

        output = "\n\n".join(blocks)
        if len(output) > self.MAX_RESULT_CHARS:
            output = output[: self.MAX_RESULT_CHARS] + "\n... [truncated]"
        return {"matches": output}

    def print_tool_call(self, tool_call):
        logger.assistant_action(f"**{self.NAME}**: `{tool_call.parsed_arguments['query']}`")

    def print_result(self, tool_result):
        if "error" in tool_result.result:
            logger.print(f"[bold]{self.NAME}[/bold]: [red]{tool_result.result['error']}[/red]", markup=True)
        else:
            logger.observation_message(f"**{self.NAME}**\n```\n{tool_result.result['matches']}\n```")
