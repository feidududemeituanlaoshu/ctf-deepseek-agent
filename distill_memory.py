"""Distill past benchmark trajectory logs into a sanitized, generalizable seed memory JSON."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

from nyuctf_multiagent.session_memory import SessionMemory, _sanitize, extract_tech_tags


def extract_from_log(log_path: Path) -> dict | None:
    try:
        data = json.loads(log_path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return None
    if not isinstance(data, dict) or "planner" not in data:
        return None

    planner_msgs = data.get("planner") or []
    if not planner_msgs:
        return None

    solved = bool(data.get("success", False))
    exit_reason = str(data.get("exit_reason") or "unknown")
    if exit_reason.startswith("error:"):
        return None

    description = ""
    notes: list[str] = []
    cmds: list[str] = []

    for m in planner_msgs:
        role = str(m.get("role") or "").lower()
        if "user" in role and not description:
            description = str(m.get("content") or "")
        td = m.get("tool_call") or m.get("tool_data") or {}
        if isinstance(td, dict):
            name = td.get("name")
            args = td.get("parsed_args") or td.get("parsed_arguments") or {}
            if not isinstance(args, dict) or not args:
                raw_args = td.get("arguments")
                if isinstance(raw_args, str):
                    try:
                        args = json.loads(raw_args)
                    except Exception:
                        args = {}
            if name == "run_command" and isinstance(args, dict):
                cmd = str(args.get("command") or "").strip()
                if cmd:
                    cmds.append(cmd)
            elif name == "save_note" and isinstance(args, dict):
                note = str(args.get("note") or "").strip()
                if note:
                    notes.append(note)

    if not cmds:
        return None

    return {
        "code": log_path.stem,
        "solved": solved,
        "exit_reason": exit_reason,
        "description": description[:1200],
        "notes": notes,
        "cmds": cmds,
    }


def distill(logs_root: Path, out_path: Path) -> int:
    # Deduplicate by challenge code, preferring solved trajectory if both solved and failed exist
    best_by_code: dict[str, dict] = {}
    for p in sorted(logs_root.rglob("*.json")):
        if p.name == "session_memory.json":
            continue
        item = extract_from_log(p)
        if not item:
            continue
        code = item["code"]
        prev = best_by_code.get(code)
        if prev is None or (item["solved"] and not prev["solved"]) or (
            item["solved"] == prev["solved"] and len(item["cmds"]) > len(prev["cmds"])
        ):
            best_by_code[code] = item

    sm = SessionMemory(max_entries=120, load_seed=False)
    seen_tag_sigs: set[tuple[bool, tuple[str, ...]]] = set()
    win_idx = 0
    pit_idx = 0

    for item in best_by_code.values():
        blob = " ".join([item["description"], " ".join(item["notes"]), " ".join(item["cmds"][-8:])])
        tags = tuple(sorted(extract_tech_tags(blob))[:8])
        if len(tags) < 2:
            continue
        sig = (item["solved"], tags)
        if sig in seen_tag_sigs:
            continue
        seen_tag_sigs.add(sig)

        if item["solved"]:
            win_idx += 1
            anon_id = f"seed_win_{win_idx:02d}"
        else:
            pit_idx += 1
            anon_id = f"seed_pitfall_{pit_idx:02d}"

        sm.record_outcome(
            unique_code=anon_id,
            solved=item["solved"],
            exit_reason=item["exit_reason"],
            description=item["description"],
            notes=item["notes"],
            cmd_history=[SimpleNamespace(norm_cmd=c) for c in item["cmds"]],
        )

    sm.save(out_path)
    print(f"Distilled {win_idx} win patterns + {pit_idx} pitfall lessons from {len(best_by_code)} unique challenges -> {out_path}")
    return win_idx + pit_idx


if __name__ == "__main__":
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("logs_tsecbench")
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("knowledge/seed_memory.json")
    distill(root, out)
