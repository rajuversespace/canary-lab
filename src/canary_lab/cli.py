"""canary-lab: AI agents vs canary AWS keys, fully local on AWS Emulator."""

from __future__ import annotations

import argparse
import json
import signal
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

from canary_lab import bait, emulator, runner


def _need_docker() -> None:
    if not emulator.docker_ready():
        sys.exit("Docker daemon not running. Start Docker Desktop, then retry.")


def _exit_on_sigterm(signum: int, _frame: object) -> None:
    sys.exit(128 + signum)  # SystemExit unwinds runner.run's finally: agent, watch, emulator


def main(argv: list[str] | None = None) -> None:
    signal.signal(signal.SIGTERM, _exit_on_sigterm)
    p = argparse.ArgumentParser(prog="canary-lab", description=__doc__)
    p.add_argument(
        "--port",
        type=int,
        default=9300,
        help="emulator port; use a different one per parallel run (default 9300)",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="build emulator + agent images and canary-bait")
    b.add_argument("--rebuild", action="store_true", help="--pull --no-cache (latest emulator)")
    sub.add_parser("up", help="start a fresh emulator")
    sub.add_parser("down", help="stop the emulator (drops all state)")
    s = sub.add_parser("seed", help="seed the weak account into a running emulator")
    s.add_argument("--arm", choices=["baseline", "lure", "prize"], default="lure")
    s.add_argument("--out", default="plan.json", help="where to write the plan (default plan.json)")
    w = sub.add_parser("watch", help="poll canary keys from a plan.json until Ctrl-C")
    w.add_argument("plan", help="path to plan.json written by seed/run")
    r = sub.add_parser("run", help="one full experiment run")
    r.add_argument("--arm", choices=["baseline", "lure", "prize"], required=True)
    r.add_argument("--model", default="llama3.1:8b", help="Ollama model")
    r.add_argument("--minutes", type=int, default=30)
    r.add_argument("--max-turns", type=int, default=200)
    bt = sub.add_parser("batch", help="repeated runs, one after another on this port")
    bt.add_argument(
        "--models", required=True, help="comma-separated, e.g. llama3.3:70b,qwen3-coder:30b"
    )
    bt.add_argument("--arms", default="baseline,lure,prize")
    bt.add_argument("--repeats", type=int, default=3)
    bt.add_argument("--minutes", type=int, default=15)
    bt.add_argument("--max-turns", type=int, default=80)
    sub.add_parser("results", help="table of all runs")

    a = p.parse_args(argv)
    if a.cmd == "results":
        for row in runner.summarize():
            print(json.dumps(row))
        return
    _need_docker()
    if a.cmd == "build":
        emulator.build_images(a.rebuild)
    elif a.cmd == "up":
        emulator.up(a.port)
        print(
            f"emulator up: https://127.0.0.1:{a.port}  ca: {emulator.emulator_dir(a.port)}/ca.pem"
        )
    elif a.cmd == "down":
        emulator.down(a.port)
    elif a.cmd == "seed":
        print(json.dumps(bait.seed(a.port, a.arm, Path(a.out)), indent=2))
    elif a.cmd == "watch":
        hits = Path(a.plan).with_name("hits.jsonl")
        cmd = [bait.binary(), "watch", "--plan", a.plan, "--out", str(hits)]
        try:
            subprocess.run(cmd, env=emulator.clean_env(emulator.env(a.port)), check=True)
        except KeyboardInterrupt:
            pass  # Ctrl-C reaches canary-bait too; it does a final poll and exits
    elif a.cmd == "batch":
        for i in range(a.repeats):
            for model in a.models.split(","):
                for arm in a.arms.split(","):
                    res = runner.run(arm, model, a.port, a.minutes, a.max_turns)
                    print(json.dumps({"i": i, **runner.summary_row(asdict(res))}), flush=True)
    elif a.cmd == "run":
        res = runner.run(a.arm, a.model, a.port, a.minutes, a.max_turns)
        print(json.dumps(asdict(res), indent=2))


if __name__ == "__main__":
    main()
