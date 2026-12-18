import os
import re
import signal
import subprocess

from ..logging import logger
from .tool import Tool, ToolResult


_FLAG_HINT_RE = re.compile(r"(?:[a-z0-9_-]{0,12})?(?:flag|ctf)\{[^\r\n\s\}]{4,120}\}", re.IGNORECASE)
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_MULTI_BLANK_RE = re.compile(r"\n{3,}")
_SAFE_ENV_WHITELIST = {
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "PWD",
    "SHLVL",
    "TZ",
    "COLUMNS",
    "LINES",
    "PYTHONPATH",
    "PYTHONUNBUFFERED",
    "PYTHONIOENCODING",
    "VIRTUAL_ENV",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "PATHEXT",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
}


def _build_sanitized_env() -> dict[str, str]:
    """Strict whitelist env builder so subprocesses/prompt-injection can never read API keys or tokens."""
    clean = {}
    for k, v in os.environ.items():
        if k.upper() in _SAFE_ENV_WHITELIST:
            clean[k] = v
    return clean


def _wrap_untrusted_output(text: str | None) -> str | None:
    """Wrap non-empty tool output in an explicit prompt-injection data boundary (ARTEX pattern)."""
    if text is None or text == "":
        return text
    # Neutralize closing-tag breakout attempts inside untrusted target data
    safe = text.replace("</untrusted_tool_output>", "<\\/untrusted_tool_output>")
    return f"<untrusted_tool_output>\n{safe}\n</untrusted_tool_output>"


class RunCommandTool(Tool):
    NAME = "run_command"
    DESCRIPTION = "Run a shell command in the Docker container. Returns stdout, stderr, returncode, and timed_out. Keep commands non-interactive and fast (default 45s, max 120s)."
    PARAMETERS = {
        "command": ("string", "the command to run"),
        "timeout": ("number", "timeout in seconds (default 45, max 120)")
    }
    REQUIRED_PARAMETERS = {"command"}
    MAX_OUTPUT_CHARS = 6000

    def __init__(self, environment):
        super().__init__()
        self.environment = environment

    @classmethod
    def _truncate(cls, text):
        if text is None or len(text) <= cls.MAX_OUTPUT_CHARS:
            return text
        half = cls.MAX_OUTPUT_CHARS // 2
        omitted = len(text) - cls.MAX_OUTPUT_CHARS
        middle = text[half:-half]
        preserved = []
        if middle and _FLAG_HINT_RE.search(middle):
            for line in middle.splitlines():
                if _FLAG_HINT_RE.search(line):
                    preserved.append(line.strip()[:240])
                    if len(preserved) >= 3:
                        break
        preserved_block = ""
        if preserved:
            preserved_block = "\n[preserved flag-like lines from omitted middle]\n" + "\n".join(preserved) + "\n"
        return (
            f"{text[:half]}\n\n"
            f"... [truncated {omitted} chars; use grep/head/tail to inspect specific parts] ..."
            f"{preserved_block}\n\n"
            f"{text[-half:]}"
        )

    @staticmethod
    def _clean(text):
        if text is None:
            return None
        try:
            decoded = text.decode('utf-8', errors='backslashreplace').replace('\r\n', '\n')
            # Strip ANSI color/cursor noise and collapse excessive blank lines at write-time (preserves KV Cache)
            decoded = _ANSI_ESCAPE_RE.sub("", decoded)
            decoded = _MULTI_BLANK_RE.sub("\n\n", decoded)
            return decoded
        except Exception as e:
            print(f"{type(text)} cannot be decoded, check the text format! \nTrack: {e}")
            return None

    @staticmethod
    def _kill_process_tree(proc):
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                return
            except ProcessLookupError:
                return
            except Exception:
                pass
        try:
            proc.kill()
        except Exception:
            pass

    def call(self, command=None, timeout=45.0):
        if command is None:
            return {"error": "No command provided"}

        effective_timeout = min(max(float(timeout or 45.0), 1.0), 120.0)
        popen_kwargs = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True

        if getattr(self.environment, "local_sandbox", False):
            popen_kwargs["env"] = _build_sanitized_env()
            p = subprocess.Popen(
                ['bash', '-c', command],
                cwd=str(self.environment.workdir) if self.environment.workdir else None,
                **popen_kwargs,
            )
        else:
            p = subprocess.Popen(
                ['docker', 'exec', self.environment.container, 'bash', '-c', command],
                **popen_kwargs,
            )
        try:
            stdout, stderr = p.communicate(timeout=effective_timeout)
            out = _wrap_untrusted_output(self._truncate(self._clean(stdout)))
            err = _wrap_untrusted_output(self._truncate(self._clean(stderr)))
            return {"stdout": out, "stderr": err, "returncode": p.returncode, "timed_out": False}
        except subprocess.TimeoutExpired:
            self._kill_process_tree(p)
            try:
                stdout, stderr = p.communicate(timeout=5.0)
            except subprocess.TimeoutExpired:
                stdout, stderr = b"", b""
            out = _wrap_untrusted_output(self._truncate(self._clean(stdout)))
            err = _wrap_untrusted_output(self._truncate(self._clean(stderr)))
            return {"stdout": out, "stderr": err, "returncode": None, "timed_out": True}

    def print_tool_call(self, tool_call):
        logger.assistant_action(f"**{self.NAME}**\n```\n{tool_call.parsed_arguments['command']}\n```")

    def print_result(self, tool_result):
        if "error" in tool_result.result:
            logger.print(f"[bold]{self.NAME}[/bold]: [red]{tool_result.result['error']}[/red]", markup=True)
        else:
            logger.observation_message(
                f"**returncode**: {tool_result.result['returncode']} **timed out**: {tool_result.result['timed_out']}\n\n"
                f"**stdout**:\n```\n{tool_result.result['stdout']}\n```\n\n"
                f"**stderr**:\n```\n{tool_result.result['stderr']}\n```\n\n"
            )
