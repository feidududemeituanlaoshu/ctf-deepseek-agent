import os
import shutil
import subprocess
import tempfile
from pathlib import Path, PurePosixPath
from nyuctf.challenge import CTFChallenge

from .tools import ToolCall, ToolResult, ALLTOOLS
from .blackboard import ChallengeBlackboard
from .logging import logger


class CTFEnvironment:
    """Manages either a Docker sandbox container or a direct local sandbox directory (hosted mode)."""

    def __init__(
        self,
        challenge: CTFChallenge,
        container_image: str,
        network: str,
        toolset: str = "default",
        local_sandbox: bool = False,
        blackboard: ChallengeBlackboard | None = None,
    ):
        self.challenge = challenge
        self.container_image = container_image
        self.network = network
        self.local_sandbox = local_sandbox or (os.getenv("NAIWA_LOCAL_SANDBOX", "").strip() == "1")
        self.container = None
        self.workdir: Path | None = None
        self.notes: list[str] = []
        self._owns_blackboard = blackboard is None
        self.blackboard: ChallengeBlackboard = (
            blackboard if blackboard is not None else ChallengeBlackboard(getattr(challenge, "name", ""))
        )
        self.chap_handoff_request: dict | None = None

        self.tools = {}
        for tool in ALLTOOLS:
            tool_instance = tool(self)
            self.tools[tool.NAME] = tool_instance

        self.solved = False
        self.giveup = False

    def request_chap_handoff(self, reason: str, next_intent: str = "") -> None:
        """Schedule a KV-Cache-friendly clean-slate CHAP handoff before the next Planner turn."""
        self.chap_handoff_request = {"reason": reason, "next_intent": next_intent}

    def consume_chap_handoff(self) -> dict | None:
        req = self.chap_handoff_request
        self.chap_handoff_request = None
        return req

    def get_toolset(self, toolset):
        """Return a set of initialized tools"""
        return {name: self.tools[name] for name in toolset}

    def setup(self):
        self.start_docker()
        for tool in self.tools.values():
            tool.setup()
        for file in self.challenge.files:
            hostpath = self.challenge.challenge_dir / file
            self.copy_into_container(hostpath, f"ctf_files/{file}")

    def teardown(self, exc_type, exc_value, traceback):
        for tool in self.tools.values():
            tool.teardown(exc_type, exc_value, traceback)
        self.stop_docker()
        if self._owns_blackboard and self.blackboard is not None:
            self.blackboard.close()

    def start_docker(self):
        if self.local_sandbox:
            safe_id = "".join(c if c.isalnum() or c in "-_" else "_" for c in str(self.challenge.name))[:40]
            self.workdir = Path(tempfile.mkdtemp(prefix=f"naiwa_{safe_id}_"))
            (self.workdir / "ctf_files").mkdir(parents=True, exist_ok=True)
            self.container = f"local:{self.workdir}"
            logger.debug_message(f"...started local sandbox at {self.workdir}")
            return

        logger.print(f"Starting environment container {self.container_image}...", force=True)
        cmd = [
            "docker", "run", "-d", "--rm",
            "--network", self.network, "--platform", "linux/amd64",
            self.container_image,
        ]
        try:
            output = subprocess.run(cmd, check=True, capture_output=True, text=True)
        except subprocess.CalledProcessError as e:
            detail = (e.stderr or e.stdout or "").strip()
            raise RuntimeError(f"docker run failed (exit {e.returncode}): {detail}") from e
        self.container = output.stdout.strip()
        logger.debug_message(f"...started {self.container}")

    def copy_into_container(self, hostpath, filename):
        if self.local_sandbox:
            norm_str = str(filename).replace("\\", "/")
            if self.workdir:
                wd_resolved = self.workdir.resolve()
                wd_str = str(self.workdir).replace("\\", "/").rstrip("/")
                if norm_str == wd_str or norm_str.startswith(wd_str + "/"):
                    candidate = Path(norm_str)
                elif norm_str.startswith("/tmp/"):
                    candidate = Path(norm_str)
                else:
                    candidate = self.workdir / norm_str.lstrip("/")
                # Enforce sandbox write boundary: only allow inside workdir or /tmp
                try:
                    resolved = candidate.resolve()
                    tmp_resolved = Path(tempfile.gettempdir()).resolve()
                    in_workdir = (resolved == wd_resolved or wd_resolved in resolved.parents)
                    in_tmp = (resolved == tmp_resolved or tmp_resolved in resolved.parents)
                    if not (in_workdir or in_tmp):
                        dest = self.workdir / Path(norm_str).name
                    else:
                        dest = candidate
                except Exception:
                    dest = self.workdir / Path(norm_str).name
            else:
                dest = Path(norm_str)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(str(hostpath), str(dest))
            return dest

        posix_name = PurePosixPath(str(filename).replace("\\", "/"))
        if posix_name.is_absolute():
            containerpath = posix_name
        else:
            containerpath = self.container_home / posix_name
            cmd = ["docker", "exec", self.container, "mkdir", "-p", containerpath.parent.as_posix()]
            subprocess.run(cmd, capture_output=True)
        logger.debug_message(f"Copying file {hostpath} into container {self.container} at {containerpath.as_posix()}")
        cmd = ["docker", "cp", "-aq", str(hostpath), f"{self.container}:{containerpath.as_posix()}"]
        subprocess.run(cmd, capture_output=True)
        return containerpath

    def stop_docker(self):
        if self.local_sandbox:
            if self.workdir and self.workdir.exists():
                shutil.rmtree(self.workdir, ignore_errors=True)
            return
        if self.container:
            logger.print(f"Stopping environment container {self.container_image} {self.container}...", force=True)
            subprocess.run(["docker", "stop", self.container], check=False, capture_output=True)

    def run_tool(self, tool_call):
        tool = self.tools[tool_call.name]
        res = tool.call(**tool_call.parsed_arguments)
        return ToolResult(name=tool_call.name, id=tool_call.id, result=res)

    @property
    def container_home(self):
        if self.local_sandbox and self.workdir:
            return self.workdir
        return PurePosixPath("/home/ctfplayer")
