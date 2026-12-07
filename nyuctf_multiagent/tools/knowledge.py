"""Offline read-only knowledge lookup tool backed by compact JSON technique & trap indexes."""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..logging import logger
from .tool import Tool


class SearchKnowledgeTool(Tool):
    """Lightweight offline keyword search over curated technique cards and pitfall signals."""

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

    _cached_techniques: list[dict] | None = None
    _cached_traps: list[dict] | None = None

    def __init__(self, environment):
        super().__init__()
        self.environment = environment
        self._ensure_loaded()

    @classmethod
    def _knowledge_dir(cls) -> Path:
        return Path(__file__).resolve().parents[2] / "knowledge"

    @classmethod
    def _ensure_loaded(cls):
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

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        return [t for t in re.split(r"[\s,;/|_\-]+", (text or "").lower()) if len(t) >= 2]

    def _score_technique(self, card: dict, tokens: list[str], raw_q: str) -> int:
        score = 0
        name = str(card.get("name", "")).lower()
        domain = str(card.get("domain", "")).lower()
        keywords = " ".join(str(k).lower() for k in (card.get("keywords") or []))
        tools = " ".join(str(t).lower() for t in (card.get("tools") or []))
        signal = (str(card.get("signal", "")) + " " + str(card.get("signal_en", ""))).lower()
        steps = " ".join(str(s).lower() for s in (card.get("steps") or []))

        if raw_q and (raw_q in name or raw_q in keywords):
            score += 12

        for tok in tokens:
            if tok in name:
                score += 6
            if tok in keywords:
                score += 5
            if tok in domain or tok in tools:
                score += 3
            if tok in signal:
                score += 2
            if tok in steps:
                score += 1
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

        scored = []
        for card in self._cached_techniques or []:
            sc = self._score_technique(card, tokens, raw_q)
            if sc > 0:
                scored.append((sc, card))
        scored.sort(key=lambda x: x[0], reverse=True)

        blocks = [self._format_card(card) for _, card in scored[:k]]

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
