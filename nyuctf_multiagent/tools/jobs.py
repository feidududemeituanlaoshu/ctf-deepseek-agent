"""Asynchronous background job manager (job start/status/output/kill/list) with process-group cleanup."""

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
class _BackgroundJob:
    job_id: str
    command: str
    proc: subprocess.Popen
    started_at: float
    max_runtime: float
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _stdout_chunks: list[str] = field(default_factory=list)
    _stderr_chunks: list[str] = field(default_factory=list)
    _stdout_len: int = 0
    _stderr_len: int = 0
    _max_buf: int = 40000
    finished_at: float | None = None
    timed_out: bool = False

    def append_out(self, text: str) -> None:
        if not text:
            return
        with self._lock:
            self._stdout_chunks.append(text)
            self._stdout_len += len(text)
            while self._stdout_len > self._max_buf and len(self._stdout_chunks) > 1:
                removed = self._stdout_chunks.pop(0)
                self._stdout_len -= len(removed)

    def append_err(self, text: str) -> None:
        if not text:
            return
        with self._lock:
            self._stderr_chunks.append(text)
            self._stderr_len += len(text)
            while self._stderr_len > self._max_buf and len(self._stderr_chunks) > 1:
                removed = self._stderr_chunks.pop(0)
                self._stderr_len -= len(removed)

    def read_buffers(self, tail_chars: int = 4000) -> tuple[str, str]:
        with self._lock:
            out = "".join(self._stdout_chunks)
            err = "".join(self._stderr_chunks)
        if tail_chars > 0:
            out = out[-tail_chars:]
            err = err[-tail_chars:]
        return out, err

    def status_dict(self) -> dict:
        rc = self.proc.poll()
        if rc is not None and self.finished_at is None:
            self.finished_at = time.time()
        elapsed = (self.finished_at or time.time()) - self.started_at
        return {
            "job_id": self.job_id,
            "command": self.command[:160],
            "running": rc is None,
            "returncode": rc,
            "timed_out": self.timed_out,
            "elapsed_secs": round(elapsed, 1),
            "stdout_bytes": self._stdout_len,
            "stderr_bytes": self._stderr_len,
        }


class JobTool(Tool):
    """Run and manage asynchronous background jobs (nmap, sqlmap, ffuf, listeners) without blocking turns."""

    NAME = "job"
    DESCRIPTION = (
        "Manage asynchronous background shell jobs (e.g., nmap, sqlmap, ffuf, local HTTP/TCP listeners, hash cracking) "
        "so you can continue investigating while slow tasks run. "
        "Actions: 'start' (requires command), 'status' (job_id), 'output' (job_id, optional tail_chars), "
        "'kill' (job_id), 'list'."
    )
    PARAMETERS = {
        "action": ("string", "one of 'start', 'status', 'output', 'kill', 'list'"),
        "command": ("string", "shell command to run asynchronously (for action='start')"),
        "job_id": ("string", "target job ID (for status/output/kill)"),
        "max_runtime": ("number", "auto-kill timeout in seconds for action='start' (default 300, max 900)"),
        "tail_chars": ("number", "max trailing characters to return for action='output' (default 4000, max 6000)"),
    }
    REQUIRED_PARAMETERS = {"action"}
    MAX_CONCURRENT_JOBS = 4

    def __init__(self, environment):
        super().__init__()
        self.environment = environment
        self._lock = threading.Lock()
        self._jobs: dict[str, _BackgroundJob] = {}
        self._counter = 0

    @staticmethod
    def _kill_proc(proc: subprocess.Popen) -> None:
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
                    try:
                        proc.kill()
                    except Exception:
                        pass
            try:
                proc.wait(timeout=2.0)
            except Exception:
                pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    def _spawn_readers(self, job: _BackgroundJob) -> None:
        def _reader(stream, sink):
            try:
                while True:
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    cleaned = RunCommandTool._clean(chunk) or ""
                    sink(cleaned)
            except Exception:
                pass

        def _watchdog():
            deadline = job.started_at + job.max_runtime
            while job.proc.poll() is None:
                if time.time() >= deadline:
                    job.timed_out = True
                    self._kill_proc(job.proc)
                    break
                time.sleep(0.5)
            if job.finished_at is None:
                job.finished_at = time.time()

        for target, args in (
            (_reader, (job.proc.stdout, job.append_out)),
            (_reader, (job.proc.stderr, job.append_err)),
            (_watchdog, ()),
        ):
            t = threading.Thread(target=target, args=args, daemon=True)
            t.start()

    def _start_job(self, command: str, max_runtime: float) -> dict:
        cmd = (command or "").strip()
        if not cmd:
            return {"error": "Provide a non-empty 'command' for action='start'."}

        with self._lock:
            active = sum(1 for j in self._jobs.values() if j.proc.poll() is None)
            if active >= self.MAX_CONCURRENT_JOBS:
                return {"error": f"Max concurrent background jobs ({self.MAX_CONCURRENT_JOBS}) reached; kill or wait for one first."}
            self._counter += 1
            job_id = f"job_{self._counter}"

        eff_max = min(max(float(max_runtime or 300.0), 10.0), 900.0)
        popen_kwargs = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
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
                ["docker", "exec", self.environment.container, "bash", "-c", cmd],
                **popen_kwargs,
            )

        job = _BackgroundJob(job_id=job_id, command=cmd, proc=proc, started_at=time.time(), max_runtime=eff_max)
        with self._lock:
            self._jobs[job_id] = job
        self._spawn_readers(job)
        return {"started": True, **job.status_dict()}

    def call(self, action="list", command="", job_id="", max_runtime=300.0, tail_chars=4000):
        act = (action or "list").strip().lower()
        if act == "start":
            return self._start_job(command, max_runtime)
        if act == "list":
            with self._lock:
                items = [j.status_dict() for j in self._jobs.values()]
            return {"jobs": items, "count": len(items)}

        jid = (job_id or "").strip()
        with self._lock:
            job = self._jobs.get(jid)
        if job is None:
            return {"error": f"Unknown job_id '{jid}'. Use action='list' to see active jobs."}

        if act == "status":
            return job.status_dict()

        if act == "output":
            limit = min(max(int(tail_chars or 4000), 200), 6000)
            out, err = job.read_buffers(tail_chars=limit)
            res = job.status_dict()
            res["stdout"] = _wrap_untrusted_output(out) if out else ""
            res["stderr"] = _wrap_untrusted_output(err) if err else ""
            bb = getattr(self.environment, "blackboard", None)
            if bb is not None and (out or err):
                bb.record_trace(0, "job_output", f"[{jid}] {job.command}", res["returncode"], out, err)
            return res

        if act == "kill":
            self._kill_proc(job.proc)
            job.finished_at = time.time()
            return {"killed": True, **job.status_dict()}

        return {"error": f"Unknown action '{act}'. Use start, status, output, kill, or list."}

    def teardown(self, exc_type, exc_value, traceback):
        with self._lock:
            jobs = list(self._jobs.values())
            self._jobs.clear()
        for job in jobs:
            self._kill_proc(job.proc)

    def print_tool_call(self, tool_call):
        act = tool_call.parsed_arguments.get("action", "list")
        detail = tool_call.parsed_arguments.get("command") or tool_call.parsed_arguments.get("job_id") or ""
        logger.assistant_action(f"**{self.NAME}** ({act}): `{str(detail)[:120]}`")

    def print_result(self, tool_result):
        if "error" in tool_result.result:
            logger.print(f"[bold]{self.NAME}[/bold]: [red]{tool_result.result['error']}[/red]", markup=True)
        else:
            logger.observation_message(f"**{self.NAME}**: {tool_result.result}")
