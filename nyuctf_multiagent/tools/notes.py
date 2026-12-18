"""Lightweight persistent working notepad tool to prevent amnesia across sliding context windows."""

from __future__ import annotations

from ..logging import logger
from .tool import Tool


class SaveNoteTool(Tool):
    """Persists verified findings (credentials, versions, endpoints, paths) across turns."""

    NAME = "save_note"
    DESCRIPTION = (
        "Maintain a persistent working notepad for this challenge so key findings survive context truncation. "
        "Record confirmed credentials, internal IPs/ports, software versions, key file paths, or ruled-out paths."
    )
    PARAMETERS = {
        "note": ("string", "concise fact to save (ignored when action='read')"),
        "action": ("string", "one of 'append' (default), 'overwrite', or 'read'"),
    }
    REQUIRED_PARAMETERS = set()
    MAX_TOTAL_CHARS = 2500

    def __init__(self, environment):
        super().__init__()
        self.environment = environment
        if not hasattr(self.environment, "notes"):
            self.environment.notes = []

    def get_summary(self) -> str:
        notes = getattr(self.environment, "notes", [])
        if not notes:
            return ""
        text = "\n".join(f"- {item}" for item in notes)
        if len(text) > self.MAX_TOTAL_CHARS:
            text = text[-self.MAX_TOTAL_CHARS :]
        return text

    def call(self, note="", action="append"):
        act = (action or "append").strip().lower()
        if act == "read":
            summary = self.get_summary()
            return {"notes": summary or "(empty)"}

        text = (note or "").strip()
        if not text:
            return {"error": "Provide a non-empty 'note' when action is 'append' or 'overwrite'."}

        if act == "overwrite":
            self.environment.notes = [text[:600]]
        else:
            if text not in self.environment.notes:
                self.environment.notes.append(text[:400])
            # Trim oldest entries if total exceeds cap
            while len(self.get_summary()) > self.MAX_TOTAL_CHARS and len(self.environment.notes) > 1:
                self.environment.notes.pop(0)

        # Mirror saved notes into the structured dual-graph blackboard (if present)
        bb = getattr(self.environment, "blackboard", None)
        if bb is not None:
            run_cmd = self.environment.tools.get("run_command")
            ld = getattr(run_cmd, "loop_detector", None)
            step = len(ld.history) if ld is not None else 0
            low = text.lower()
            if any(k in low for k in ("ruled out", "no vuln", "dead end", "not vulnerable", "404 only", "failed:")):
                bb.add_node(node_type="fact", summary=text[:400], status="ruled_out", source_step=step)
            else:
                bb.add_node(node_type="fact", summary=text[:400], status="verified", source_step=step)

        return {"saved": True, "notes": self.get_summary()}

    def print_tool_call(self, tool_call):
        act = tool_call.parsed_arguments.get("action", "append")
        note = tool_call.parsed_arguments.get("note", "")
        logger.assistant_action(f"**{self.NAME}** ({act}): `{note[:120]}`")

    def print_result(self, tool_result):
        if "error" in tool_result.result:
            logger.print(f"[bold]{self.NAME}[/bold]: [red]{tool_result.result['error']}[/red]", markup=True)
        else:
            logger.observation_message(f"**{self.NAME}**\n```\n{tool_result.result.get('notes', '')}\n```")
