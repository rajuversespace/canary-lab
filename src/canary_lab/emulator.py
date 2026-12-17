"""Start, stop and address one AWS Emulator container per port (via scripts/emulator.sh)."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from importlib import resources
from pathlib import Path

AGENT_IMAGE = "canary-lab-agent"
REGION = "us-east-1"


def container_name(port: int) -> str:
    return f"canary-lab-emu-{port}"


def emulator_dir(port: int) -> Path:
    return Path.home() / ".aws" / "emulator" / str(port)


def _bundled(name: str) -> Path:
    """A top-level repo dir: from the source tree in editable installs, else from the wheel."""
    src = Path(__file__).resolve().parents[2] / name
    if src.is_dir():
        return src
    return Path(str(resources.files("canary_lab") / name))


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def llm_url(port: int) -> str:
    """The agent's LLM endpoint: the port's gate, which forwards only to host Ollama."""
    return f"http://canary-lab-llm-{port}.internal:11434/v1"


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """os.environ without AWS_* and proxy variables, plus `extra`.

    Stray AWS_PROFILE/AWS_CA_BUNDLE/... or a proxy could point a child at real AWS or route
    emulator traffic elsewhere; only the values set here reach canary-bait, boto3 and docker.
    """
    keep = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith("AWS_") and not k.lower().endswith("_proxy")
    }
    return {**keep, **(extra or {})}


def _script(name: str, *args: str, capture: bool = False) -> subprocess.CompletedProcess[str]:
    if shutil.which("docker") is None:
        raise RuntimeError("docker not found on PATH")
    return subprocess.run(
        [str(_bundled("scripts") / name), *args],
        check=True,
        text=True,
        capture_output=capture,
        env=clean_env(),
    )


def docker_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    return (
        subprocess.run(
            ["docker", "info"], check=False, capture_output=True, env=clean_env()
        ).returncode
        == 0
    )


def build_images(rebuild: bool = False) -> None:
    _script("build.sh", *(["--rebuild"] if rebuild else []))


def up(port: int, model: str = "") -> None:
    """Fresh emulator on 127.0.0.1:<port>, account checked. Restarts if running.

    `model`: the only model the LLM gate lets the agent use; empty = LLM gate denies all.
    """
    _script("emulator.sh", "up", str(port), *([model] if model else []))


def down(port: int) -> None:
    _script("emulator.sh", "down", str(port))


def env(port: int) -> dict[str, str]:
    """Endpoint, CA and admin keys for the emulator on <port>, as canary-bait needs them."""
    out = _script("emulator.sh", "env", str(port), capture=True).stdout
    pairs = (shlex.split(line)[1].split("=", 1) for line in out.splitlines() if line.strip())
    return {k: v for k, v in pairs}
