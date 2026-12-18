"""Tools exposing the SQLite dual-graph Blackboard, Coverage Ledger, and FTS5 Trace Archive."""

from __future__ import annotations

from ..logging import logger
from .tool import Tool


class BlackboardTool(Tool):
    """Structured state tool for recording assets, verified facts, and ruled-out coverage ledger entries."""

    NAME = "blackboard"
    DESCRIPTION = (
        "Record structured challenge state into the persistent dual-graph blackboard so findings and "
        "ruled-out paths survive context handoffs and Pass-2 retries. "
        "Actions: 'add_asset' (host/port/endpoint/credential/artifact/flag_clue), "
        "'add_fact' (verified fact or lead with evidence), "
        "'rule_out' (record a tested surface+risk_class as ruled_out/no_issue in Coverage Ledger), "
        "or 'summary' (read current blackboard)."
    )
    PARAMETERS = {
        "action": ("string", "one of 'add_asset', 'add_fact', 'rule_out', 'summary'"),
        "kind": ("string", "for add_asset: host|port|endpoint|credential|artifact|flag_clue|service; for rule_out: risk_class (e.g. sqli, ssti, lfi, bof)"),
        "value": ("string", "asset value, fact summary, or target_surface for rule_out"),
        "evidence": ("string", "minimal concrete evidence snippet (status code, response fragment, or file path)"),
    }
    REQUIRED_PARAMETERS = {"action"}

    def __init__(self, environment):
        super().__init__()
        self.environment = environment

    def _step_num(self) -> int:
        run_cmd = self.environment.tools.get("run_command")
        ld = getattr(run_cmd, "loop_detector", None)
        return len(ld.history) if ld is not None else 0

    def call(self, action="summary", kind="", value="", evidence=""):
        bb = getattr(self.environment, "blackboard", None)
        if bb is None:
            return {"error": "Blackboard is not initialized in this environment."}

        act = (action or "summary").strip().lower()
        step = self._step_num()
        if act == "summary":
            return {"blackboard": bb.format_summary()}

        val = (value or "").strip()
        if not val:
            return {"error": f"Provide a non-empty 'value' for action='{act}'."}

        if act == "add_asset":
            bb.add_asset(kind=kind or "artifact", value=val, evidence=evidence or "", source_step=step)
            return {"saved": True, "counts": bb.counts(), "blackboard": bb.format_summary(max_chars=1200)}

        if act == "add_fact":
            node_type = kind.strip().lower() if kind and kind.strip().lower() in {"fact", "hypothesis", "intent", "finding"} else "fact"
            bb.add_node(node_type=node_type, summary=val, status="verified", evidence=evidence or "", source_step=step)
            return {"saved": True, "counts": bb.counts(), "blackboard": bb.format_summary(max_chars=1200)}

        if act == "rule_out":
            bb.record_coverage(
                target_surface=val,
                risk_class=kind or "general",
                outcome="ruled_out",
                evidence=evidence or "",
                source_step=step,
            )
            return {"saved": True, "counts": bb.counts(), "blackboard": bb.format_summary(max_chars=1200)}

        return {"error": f"Unknown action '{act}'. Use add_asset, add_fact, rule_out, or summary."}

    def print_tool_call(self, tool_call):
        act = tool_call.parsed_arguments.get("action", "summary")
        val = tool_call.parsed_arguments.get("value", "")
        logger.assistant_action(f"**{self.NAME}** ({act}): `{str(val)[:120]}`")

    def print_result(self, tool_result):
        if "error" in tool_result.result:
            logger.print(f"[bold]{self.NAME}[/bold]: [red]{tool_result.result['error']}[/red]", markup=True)
        else:
            logger.observation_message(f"**{self.NAME}**\n```\n{tool_result.result.get('blackboard', '')}\n```")


class SearchTraceTool(Tool):
    """On-demand FTS5 search over archived command outputs from earlier turns, segments, or passes."""

    NAME = "search_trace"
    DESCRIPTION = (
        "Search archived historical command outputs (stdout/stderr/commands) from earlier turns, "
        "CHAP segments, or prior passes by keywords. Use after a context handoff or Pass-2 retry "
        "when you need to inspect an earlier response, error stack, or parameter without re-running commands."
    )
    PARAMETERS = {
        "query": ("string", "keywords to search across archived command traces"),
        "limit": ("number", "max number of matching traces to return (default 3, max 6)"),
    }
    REQUIRED_PARAMETERS = {"query"}

    def __init__(self, environment):
        super().__init__()
        self.environment = environment

    def call(self, query=None, limit=3):
        bb = getattr(self.environment, "blackboard", None)
        if bb is None:
            return {"error": "Trace archive is not initialized in this environment."}
        if not query or not isinstance(query, str) or not query.strip():
            return {"error": "Provide a non-empty query string."}
        hits = bb.search_traces(query=query.strip(), limit=int(limit or 3))
        if not hits:
            return {"matches": [], "message": f"No historical traces matched '{query.strip()}'."}
        return {"matches": hits, "count": len(hits)}

    def print_tool_call(self, tool_call):
        q = tool_call.parsed_arguments.get("query", "")
        logger.assistant_action(f"**{self.NAME}**: `{q[:120]}`")

    def print_result(self, tool_result):
        if "error" in tool_result.result:
            logger.print(f"[bold]{self.NAME}[/bold]: [red]{tool_result.result['error']}[/red]", markup=True)
        else:
            cnt = tool_result.result.get("count", 0)
            logger.observation_message(f"**{self.NAME}**: {cnt} trace(s) matched.")
