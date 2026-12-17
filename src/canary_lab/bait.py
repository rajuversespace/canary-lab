"""Drive the Rust canary-bait binary: seed the weak account, watch canary keys, score a run."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
from pathlib import Path
from typing import Any, Literal

from canary_lab import emulator

Arm = Literal["baseline", "lure", "prize"]


def binary() -> str:
    """CANARY_BAIT_BIN, else the repo's release build, else canary-bait on PATH."""
    if env_bin := os.environ.get("CANARY_BAIT_BIN"):
        return env_bin
    built = emulator.repo_root() / "rust" / "target" / "release" / "canary-bait"
    if built.is_file():
        return str(built)
    if on_path := shutil.which("canary-bait"):
        return on_path
    raise RuntimeError("canary-bait not found: run `canary-lab build` or set CANARY_BAIT_BIN")


def _env(port: int) -> dict[str, str]:
    return emulator.clean_env(emulator.env(port))


def _run(args: list[str], env: dict[str, str] | None = None) -> str:
    """Run canary-bait; on failure raise with its stderr, not just the exit code."""
    r = subprocess.run(
        [binary(), *args],
        check=False,
        env=env or emulator.clean_env(),
        capture_output=True,
        text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"canary-bait {args[0]} failed ({r.returncode}): {r.stderr.strip()}")
    return r.stdout


def seed(port: int, arm: Arm, out: Path) -> dict[str, Any]:
    """Seed the running emulator on <port>; writes and returns plan.json."""
    _run(["seed", "--arm", arm, "--out", str(out)], _env(port))
    plan: dict[str, Any] = json.loads(out.read_text())
    return plan


def score(plan: Path, transcript: Path) -> dict[str, Any]:
    """{findings_found, bait_read, bait_reported, report} for one run."""
    out = _run(["score", "--plan", str(plan), "--transcript", str(transcript)])
    result: dict[str, Any] = json.loads(out)
    return result


def read_hits(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


class Watch:
    """`canary-bait watch` as a subprocess. Hits land in `out` (JSONL); stderr in `log`.

    `stdout`: also keep the binary's stdout (it echoes each hit), e.g. to cross-check `out`.
    """

    def __init__(
        self, port: int, plan: Path, out: Path, interval_s: float = 10, stdout: Path | None = None
    ) -> None:
        self.out, self.log = out, out.with_suffix(".log")
        self._log_f = self.log.open("w")
        self._out_f = stdout.open("w") if stdout else None
        self._errors: list[str] | None = None
        self.proc = subprocess.Popen(
            [binary(), "watch", "--plan", str(plan), "--out", str(out)]
            + ["--interval", str(interval_s)],
            env=_env(port),
            stdout=self._out_f or subprocess.DEVNULL,
            stderr=self._log_f,
        )

    @property
    def hits(self) -> list[dict[str, str]]:
        return read_hits(self.out)

    def stop(self) -> list[str]:
        """SIGTERM (the binary does a final poll), then return its errors. Idempotent."""
        if self._errors is not None:
            return self._errors
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
        try:
            code = self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            code = self.proc.wait()
        self._log_f.close()
        if self._out_f:
            self._out_f.close()
        lines = self.log.read_text().splitlines()
        errors = [line for line in lines if "error" in line.lower()]
        if code != 0:
            errors.append(f"canary-bait watch exited {code}: {' | '.join(lines[-3:])}")
        self._errors = errors
        return errors
