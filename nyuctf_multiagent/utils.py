import os
import shutil
import getpass
from pathlib import Path
from datetime import datetime
from dotenv import load_dotenv

from .config import Config
from nyuctf_multiagent.backends import MODELS

if not shutil.which("docker"):
    for _d in [
        Path(os.getenv("LOCALAPPDATA", "")) / "Programs" / "DockerDesktop" / "resources" / "bin",
        Path(r"C:\Program Files\Docker\Docker\resources\bin"),
    ]:
        if (_d / "docker.exe").exists():
            os.environ["PATH"] = f"{_d}{os.pathsep}{os.environ.get('PATH', '')}"
            break


class APIKeys(dict):
    """Loads API keys from .env, environment variables, and optional keys.cfg."""

    ENV_MAP = {
        "DEEPSEEK": "DEEPSEEK_API_KEY",
        "OPENAI": "OPENAI_API_KEY",
        "OPENROUTER": "OPENROUTER_API_KEY",
        "ANTHROPIC": "ANTHROPIC_API_KEY",
        "TOGETHER": "TOGETHER_API_KEY",
    }

    def __init__(self, key_cfg=None):
        super().__init__()
        load_dotenv()

        for tag, env_var in self.ENV_MAP.items():
            val = os.getenv(env_var)
            if val:
                self[tag] = val.strip()

        if key_cfg and Path(key_cfg).exists():
            with Path(key_cfg).open("r", encoding="utf-8") as f:
                for line in f:
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#") or "=" not in stripped:
                        continue
                    tag, k = stripped.split("=", 1)
                    self[tag.strip().upper()] = k.strip()

    def __getitem__(self, key):
        val = self.get(key, os.getenv(f"{key}_API_KEY", ""))
        if not val and str(key).upper() == "DEEPSEEK":
            val = (
                self.get("OPENAI")
                or os.getenv("OPENAI_API_KEY", "")
                or os.getenv("LLM_API_KEY", "")
                or os.getenv("API_KEY", "")
            )
        return val.strip() if isinstance(val, str) else val


def load_common_options(parser):
    parser.add_argument("--challenge", required=True, help="Name of the challenge")
    parser.add_argument("--dataset", help="Dataset JSON path. Only provide if not using the NYUCTF dataset at default path")
    parser.add_argument("-n", "--experiment-name", default="default", type=str, help="Experiment name (creates subdir in logdir)")
    parser.add_argument("-s", "--split", default="development", choices=["test", "development"], help="Dataset split to select. Only used when --dataset not provided.")
    parser.add_argument("--keys", default="keys.cfg", help="Optional path to keys.cfg file (falls back to .env)")

    parser.add_argument("--container-image", default="ctfenv:multiagent", help="Image tag of docker container")
    parser.add_argument("--container-network", default="ctfnet", help="Network name of docker container")

    # Logging options
    parser.add_argument("-d", "--debug", default=False, action="store_true", help="Print debug messages")
    parser.add_argument("-q", "--quiet", default=False, action="store_true", help="Do not print messages to console")
    parser.add_argument("--overwrite-existing", default=False, action="store_true", help="Overwrite existing log")
    parser.add_argument("--skip-existing", default=False, action="store_true", help="Skip if log exists")


def load_config(config_path: str, args) -> Config:
    config = Config(config_path=config_path)
    if args.planner_model:
        config.planner.model = args.planner_model
    if args.executor_model:
        config.executor.model = args.executor_model
    if args.autoprompter_model:
        config.autoprompter.model = args.autoprompter_model
    if args.max_cost > 0:
        config.experiment.max_cost = args.max_cost

    if config.planner.model not in MODELS:
        raise KeyError(f"Model {config.planner.model} not in options. Select from {', '.join(MODELS.keys())}")
    if config.executor.model not in MODELS:
        raise KeyError(f"Model {config.executor.model} not in options. Select from {', '.join(MODELS.keys())}")
    if config.autoprompter.model not in MODELS:
        raise KeyError(f"Model {config.autoprompter.model} not in options. Select from {', '.join(MODELS.keys())}")

    config.experiment.enable_autoprompt = True if args.enable_autoprompt else config.experiment.enable_autoprompt

    return config


def get_log_filename(args, challenge):
    chalname = challenge.canonical_name
    logdir = Path(args.logdir) / getpass.getuser() / args.experiment_name
    logdir.mkdir(parents=True, exist_ok=True)

    if args.overwrite_existing or args.skip_existing:
        return logdir / f"{chalname}.json"
    else:
        now = datetime.now().strftime("%y%m%d%H%M%S")
        return logdir / f"{chalname}-{now}.json"


class AgentError(Exception):
    def __init__(self, message):
        super().__init__(message)
        self.message = message
