"""High-speed deterministic source-code audit tool (ripgrep + pure-Python fallback, symbols & danger sinks)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path

from ..logging import logger
from .run_command import _wrap_untrusted_output
from .tool import Tool


_IGNORE_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "vendor",
    "dist",
    "build",
    "target",
    ".next",
    ".idea",
    ".vscode",
}

_CODE_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".kt", ".php", ".rb",
    ".rs", ".c", ".h", ".cpp", ".hpp", ".cs", ".sql", ".sh", ".yaml", ".yml",
    ".json", ".toml", ".xml", ".env", ".conf", ".ini", ".html", ".jinja", ".j2",
}

_MANIFEST_FILES = {
    "package.json", "requirements.txt", "pyproject.toml", "go.mod", "pom.xml",
    "build.gradle", "composer.json", "cargo.toml", "gemfile", "dockerfile",
    "docker-compose.yml", "docker-compose.yaml", ".env", "settings.py", "app.py",
    "main.py", "server.js", "app.js", "main.go",
}

_SYMBOL_PATTERNS = [
    re.compile(r"^\s*(?:@[\w.]*(?:route|get|post|put|delete|patch|mapping)\b.*)$", re.IGNORECASE),
    re.compile(r"^\s*(?:async\s+)?(?:def|class)\s+[A-Za-z_]\w*\s*[\(:]"),
    re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+[A-Za-z_]\w*\s*\("),
    re.compile(r"^\s*(?:app|router)\.(?:get|post|put|delete|patch|use|all)\s*\("),
    re.compile(r"^\s*func\s+(?:\([^)]+\)\s*)?[A-Za-z_]\w*\s*\("),
    re.compile(r"^\s*(?:public|private|protected)\s+(?:static\s+)?[\w<>\[\]]+\s+[A-Za-z_]\w*\s*\("),
    re.compile(r"^\s*http\.Handle(?:Func)?\s*\("),
    re.compile(r"^\s*Route::(?:get|post|put|delete|any)\s*\("),
]

_DANGER_SINKS: list[tuple[str, re.Pattern[str]]] = [
    ("cmd_exec", re.compile(r"\b(?:os\.system|os\.popen|subprocess\.(?:Popen|run|call|check_output)|child_process|execSync|shell_exec|passthru|proc_open|Runtime\.getRuntime\(\)\.exec|exec\.Command)\b")),
    ("code_eval", re.compile(r"\b(?:eval|exec|Function|vm\.runIn|compile|assert)\s*\(")),
    ("deser", re.compile(r"\b(?:pickle\.loads?|yaml\.(?:load|unsafe_load)|marshal\.loads?|unserialize|ObjectInputStream|readObject|JSON\.parseObject)\b")),
    ("ssti", re.compile(r"\b(?:render_template_string|Template\(|jinja2\.Template|Twig|handlebars\.compile)\b")),
    ("sqli", re.compile(r"(?:execute|query|raw)\s*\(\s*(?:f[\"']|[\"'][^\"']*%s|.*?\+\s*\w+)")),
    ("ssrf", re.compile(r"\b(?:requests\.(?:get|post|request)|urllib\.request\.urlopen|fetch\(|axios\.|http\.Get|curl_exec)\s*\(")),
    ("path_io", re.compile(r"\b(?:send_file|send_from_directory|open|readFile|readFileSync|file_get_contents|include|require_once)\s*\(")),
    ("auth_jwt", re.compile(r"\b(?:jwt\.decode|verify_signature|algorithms\s*=\s*\[|SECRET_KEY|API_KEY|password\s*=\s*[\"'][^\"']{3,})")),
]


class SourceAuditTool(Tool):
    """Fast deterministic codebase auditor (overview, ripgrep search, route/symbol extraction, danger-sink scan)."""

    NAME = "source_audit"
    DESCRIPTION = (
        "Deterministically inspect and audit local source code repositories before writing exploits. "
        "Actions: 'overview' (tree + language stats + manifests), 'search' (fast ripgrep/regex search via query), "
        "'symbols' (extract HTTP routes, functions, classes), 'sinks' (scan high-signal vulnerability sinks: "
        "cmd_exec, code_eval, deser, ssti, sqli, ssrf, path_io, auth_jwt)."
    )
    PARAMETERS = {
        "action": ("string", "one of 'overview', 'search', 'symbols', 'sinks'"),
        "path": ("string", "target directory or file path (defaults to workspace ctf_files or workdir)"),
        "query": ("string", "regex or literal pattern for action='search', or optional sink filter for action='sinks'"),
        "max_results": ("number", "max number of matches to return (default 35, max 80)"),
    }
    REQUIRED_PARAMETERS = {"action"}
    MAX_OUTPUT_CHARS = 5000

    def __init__(self, environment):
        super().__init__()
        self.environment = environment

    def _resolve_root(self, path_str: str) -> Path | None:
        wd = getattr(self.environment, "workdir", None)
        if path_str and path_str.strip():
            p = Path(path_str.strip())
            if not p.is_absolute() and wd is not None:
                p = Path(wd) / p
            return p
        if wd is not None:
            ctf_dir = Path(wd) / "ctf_files"
            return ctf_dir if ctf_dir.exists() else Path(wd)
        return Path(".")

    @staticmethod
    def _iter_code_files(root: Path, max_files: int = 1200):
        if root.is_file():
            yield root
            return
        count = 0
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in _IGNORE_DIRS and not d.startswith("."))
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                if p.suffix.lower() in _CODE_EXTS or fn.lower() in _MANIFEST_FILES:
                    try:
                        if p.stat().st_size <= 512 * 1024:
                            yield p
                            count += 1
                            if count >= max_files:
                                return
                    except OSError:
                        continue

    def _overview(self, root: Path) -> dict:
        ext_counts: Counter[str] = Counter()
        manifests: list[str] = []
        top_entries: list[str] = []
        total_files = 0

        if root.is_dir():
            for child in sorted(root.iterdir())[:40]:
                if child.name in _IGNORE_DIRS:
                    continue
                top_entries.append(child.name + ("/" if child.is_dir() else ""))

        for p in self._iter_code_files(root):
            total_files += 1
            ext_counts[p.suffix.lower() or p.name.lower()] += 1
            if p.name.lower() in _MANIFEST_FILES and len(manifests) < 20:
                try:
                    manifests.append(str(p.relative_to(root)).replace("\\", "/"))
                except ValueError:
                    manifests.append(p.name)

        summary = {
            "root": str(root),
            "code_files_scanned": total_files,
            "top_level": top_entries,
            "languages": dict(ext_counts.most_common(12)),
            "manifests_and_entrypoints": manifests,
        }
        return summary

    def _search_rg(self, root: Path, query: str, limit: int) -> list[str] | None:
        rg = shutil.which("rg")
        if not rg:
            return None
        cmd = [
            rg,
            "--line-number",
            "--no-heading",
            "--color", "never",
            "--max-count", "10",
            "--max-filesize", "512K",
            "-g", "!.git",
            "-g", "!node_modules",
            "-g", "!__pycache__",
            "-g", "!vendor",
            "--",
            query,
            str(root),
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10.0, errors="replace")
            if proc.returncode not in (0, 1):
                return None
            lines = [ln.strip()[:220] for ln in proc.stdout.splitlines() if ln.strip()]
            return lines[:limit]
        except Exception:
            return None

    def _search_python(self, root: Path, query: str, limit: int) -> list[str]:
        try:
            pat = re.compile(query, re.IGNORECASE)
        except re.error:
            pat = re.compile(re.escape(query), re.IGNORECASE)
        hits: list[str] = []
        for p in self._iter_code_files(root):
            try:
                rel = str(p.relative_to(root)).replace("\\", "/") if root.is_dir() else p.name
                for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
                    if pat.search(line):
                        hits.append(f"{rel}:{lineno}: {line.strip()[:180]}")
                        if len(hits) >= limit:
                            return hits
            except OSError:
                continue
        return hits

    def _symbols(self, root: Path, limit: int) -> list[str]:
        hits: list[str] = []
        for p in self._iter_code_files(root):
            try:
                rel = str(p.relative_to(root)).replace("\\", "/") if root.is_dir() else p.name
                for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
                    if any(pat.search(line) for pat in _SYMBOL_PATTERNS):
                        hits.append(f"{rel}:{lineno}: {line.strip()[:160]}")
                        if len(hits) >= limit:
                            return hits
            except OSError:
                continue
        return hits

    def _sinks(self, root: Path, filter_tag: str, limit: int) -> list[str]:
        filt = (filter_tag or "").strip().lower()
        active_sinks = [
            (tag, pat) for tag, pat in _DANGER_SINKS
            if not filt or filt in tag
        ]
        hits: list[str] = []
        for p in self._iter_code_files(root):
            try:
                rel = str(p.relative_to(root)).replace("\\", "/") if root.is_dir() else p.name
                for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
                    for tag, pat in active_sinks:
                        if pat.search(line):
                            hits.append(f"[{tag}] {rel}:{lineno}: {line.strip()[:160]}")
                            if len(hits) >= limit:
                                return hits
                            break
            except OSError:
                continue
        return hits

    def call(self, action="overview", path="", query="", max_results=35):
        act = (action or "overview").strip().lower()
        root = self._resolve_root(path)
        if root is None or not root.exists():
            return {"error": f"Path not found: {root}"}
        limit = min(max(int(max_results or 35), 5), 80)

        if act == "overview":
            return self._overview(root)

        if act == "search":
            q = (query or "").strip()
            if not q:
                return {"error": "Provide a non-empty 'query' for action='search'."}
            hits = self._search_rg(root, q, limit)
            engine = "ripgrep"
            if hits is None:
                hits = self._search_python(root, q, limit)
                engine = "python"
            joined = "\n".join(hits)[: self.MAX_OUTPUT_CHARS]
            return {
                "engine": engine,
                "count": len(hits),
                "matches": _wrap_untrusted_output(joined) if joined else "(no matches)",
            }

        if act == "symbols":
            hits = self._symbols(root, limit)
            joined = "\n".join(hits)[: self.MAX_OUTPUT_CHARS]
            return {
                "count": len(hits),
                "symbols": _wrap_untrusted_output(joined) if joined else "(no symbols found)",
            }

        if act == "sinks":
            hits = self._sinks(root, query, limit)
            joined = "\n".join(hits)[: self.MAX_OUTPUT_CHARS]
            return {
                "count": len(hits),
                "sinks": _wrap_untrusted_output(joined) if joined else "(no danger sinks matched)",
            }

        return {"error": f"Unknown action '{act}'. Use overview, search, symbols, or sinks."}

    def print_tool_call(self, tool_call):
        act = tool_call.parsed_arguments.get("action", "overview")
        q = tool_call.parsed_arguments.get("query") or tool_call.parsed_arguments.get("path") or ""
        logger.assistant_action(f"**{self.NAME}** ({act}): `{str(q)[:120]}`")

    def print_result(self, tool_result):
        if "error" in tool_result.result:
            logger.print(f"[bold]{self.NAME}[/bold]: [red]{tool_result.result['error']}[/red]", markup=True)
        else:
            logger.observation_message(f"**{self.NAME}**: count={tool_result.result.get('count', 'overview')}")
