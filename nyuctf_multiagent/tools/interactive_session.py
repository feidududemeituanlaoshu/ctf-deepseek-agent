"""Persistent stateful interactive session tool (gdb, ssh, nc, python, ftp, sql, pwn menus)."""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field

from ..logging import logger
from .run_command import RunCommandTool, _build_sanitized_env, _wrap_untrusted_output
from .tool import Tool


@dataclass
class _InteractiveSession:
    session_id: str
    command: str
    proc: subprocess.Popen
    created_at: float
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _buffer: list[str] = field(default_factory=list)
    _read_cursor: int = 0
    _max_buf: int = 32000

    def append(self, text: str) -> None:
        if not text:
            return
        with self._lock:
            self._buffer.append(text)
            joined = "".join(self._buffer)
            if len(joined) > self._max_buf:
                excess = len(joined) - self._max_buf
                joined = joined[excess:]
                self._buffer = [joined]
                self._read_cursor = max(0, self._read_cursor - excess)

    def read_new(self, max_chars: int = 4000) -> str:
        with self._lock:
            joined = "".join(self._buffer)
            new_text = joined[self._read_cursor :]
            self._read_cursor = len(joined)
        if len(new_text) > max_chars:
            new_text = new_text[-max_chars:]
        return new_text

    def is_alive(self) -> bool:
        return self.proc.poll() is None


class InteractiveSessionTool(Tool):
    """Stateful interactive process manager for gdb, nc, ssh, python REPL, ftp, and menu-driven pwn targets."""

    NAME = "interactive_session"
    DESCRIPTION = (
        "Maintain persistent interactive terminal sessions (e.g., gdb, nc, ssh, python3 -i, mysql, redis-cli, "
        "menu-driven pwn/crypto services) across turns. "
        "Actions: 'open' (requires command), 'send' (session_id + input + optional wait_secs), "
        "'read' (session_id), 'close' (session_id), 'list'."
    )
    PARAMETERS = {
        "action": ("string", "one of 'open', 'send', 'read', 'close', 'list'"),
        "command": ("string", "interactive command to start (for action='open')"),
        "session_id": ("string", "target session ID (for send/read/close)"),
        "input": ("string", "text to send to stdin (for action='send'; newline appended automatically unless raw=true)"),
        "wait_secs": ("number", "seconds to wait for output after open/send (default 1.0, max 10.0)"),
    }
    REQUIRED_PARAMETERS = {"action"}
    MAX_SESSIONS = 3

    def __init__(self, environment):
        super().__init__()
        self.environment = environment
        self._lock = threading.Lock()
        self._sessions: dict[str, _InteractiveSession] = {}
        self._counter = 0

    @staticmethod
    def _kill_proc(proc: subprocess.Popen) -> None:
        # Close stdin first so interactive REPLs (python, gdb, nc) exit cleanly on EOF
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except Exception:
                pass
        if proc.poll() is None:
            try:
                proc.wait(timeout=0.3)
            except Exception:
                pass
        if proc.poll() is None:
            if os.name == "posix":
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            else:
                try:
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=3.0,
                        check=False,
                    )
                except Exception:
                    pass
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.wait(timeout=2.0)
            except Exception:
                pass
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    def _spawn_reader(self, sess: _InteractiveSession) -> None:
        def _loop():
            try:
                while True:
                    chunk = sess.proc.stdout.read(2048)
                    if not chunk:
                        break
                    sess.append(RunCommandTool._clean(chunk) or "")
            except Exception:
                pass

        threading.Thread(target=_loop, daemon=True).start()

    def _open_session(self, command: str, wait_secs: float) -> dict:
        cmd = (command or "").strip()
        if not cmd:
            return {"error": "Provide a non-empty 'command' for action='open'."}

        with self._lock:
            alive = sum(1 for s in self._sessions.values() if s.is_alive())
            if alive >= self.MAX_SESSIONS:
                return {"error": f"Max active interactive sessions ({self.MAX_SESSIONS}) reached; close one first."}
            self._counter += 1
            sid = f"sess_{self._counter}"

        popen_kwargs = dict(
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True

        if getattr(self.environment, "local_sandbox", False):
            popen_kwargs["env"] = _build_sanitized_env()
            if os.name == "posix":
                proc = subprocess.Popen(
                    ["bash", "-c", cmd],
                    cwd=str(self.environment.workdir) if self.environment.workdir else None,
                    **popen_kwargs,
                )
            else:
                proc = subprocess.Popen(
                    cmd,
                    shell=True,
                    cwd=str(self.environment.workdir) if self.environment.workdir else None,
                    **popen_kwargs,
                )
        else:
            proc = subprocess.Popen(
                ["docker", "exec", "-i", self.environment.container, "bash", "-c", cmd],
                **popen_kwargs,
            )

        sess = _InteractiveSession(session_id=sid, command=cmd, proc=proc, created_at=time.time())
        with self._lock:
            self._sessions[sid] = sess
        self._spawn_reader(sess)

        delay = min(max(float(wait_secs if wait_secs is not None else 0.8), 0.1), 10.0)
        time.sleep(delay)
        out = sess.read_new()
        return {
            "session_id": sid,
            "alive": sess.is_alive(),
            "returncode": sess.proc.poll(),
            "output": _wrap_untrusted_output(out) if out else "",
        }

    def call(self, action="list", command="", session_id="", input="", wait_secs=1.0):
        act = (action or "list").strip().lower()
        if act == "open":
            return self._open_session(command, wait_secs)

        if act == "list":
            with self._lock:
                items = [
                    {
                        "session_id": s.session_id,
                        "command": s.command[:120],
                        "alive": s.is_alive(),
                        "returncode": s.proc.poll(),
                    }
                    for s in self._sessions.values()
                ]
            return {"sessions": items, "count": len(items)}

        sid = (session_id or "").strip()
        with self._lock:
            sess = self._sessions.get(sid)
        if sess is None:
            return {"error": f"Unknown session_id '{sid}'. Use action='list' to inspect sessions."}

        if act == "send":
            if not sess.is_alive():
                return {"error": f"Session '{sid}' has already exited (rc={sess.proc.poll()})."}
            payload = str(input if input is not None else "")
            if not payload.endswith("\n"):
                payload += "\n"
            try:
                sess.proc.stdin.write(payload.encode("utf-8", errors="ignore"))
                sess.proc.stdin.flush()
            except Exception as e:
                return {"error": f"Failed to write to session '{sid}': {e}"}
            delay = min(max(float(wait_secs if wait_secs is not None else 1.0), 0.1), 10.0)
            time.sleep(delay)
            out = sess.read_new()
            bb = getattr(self.environment, "blackboard", None)
            if bb is not None and out:
                bb.record_trace(0, "interactive_session", f"[{sid}] {payload.strip()}", sess.proc.poll(), out, "")
            return {
                "session_id": sid,
                "alive": sess.is_alive(),
                "returncode": sess.proc.poll(),
                "output": _wrap_untrusted_output(out) if out else "",
            }

        if act == "read":
            out = sess.read_new()
            return {
                "session_id": sid,
                "alive": sess.is_alive(),
                "returncode": sess.proc.poll(),
                "output": _wrap_untrusted_output(out) if out else "",
            }

        if act == "close":
            self._kill_proc(sess.proc)
            return {"session_id": sid, "closed": True, "returncode": sess.proc.poll()}

        return {"error": f"Unknown action '{act}'. Use open, send, read, close, or list."}

    def teardown(self, exc_type, exc_value, traceback):
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for sess in sessions:
            self._kill_proc(sess.proc)

    def print_tool_call(self, tool_call):
        act = tool_call.parsed_arguments.get("action", "list")
        detail = (
            tool_call.parsed_arguments.get("command")
            or tool_call.parsed_arguments.get("input")
            or tool_call.parsed_arguments.get("session_id")
            or ""
        )
        logger.assistant_action(f"**{self.NAME}** ({act}): `{str(detail)[:120]}`")

    def print_result(self, tool_result):
        if "error" in tool_result.result:
            logger.print(f"[bold]{self.NAME}[/bold]: [red]{tool_result.result['error']}[/red]", markup=True)
        else:
            logger.observation_message(f"**{self.NAME}**: {tool_result.result}")
