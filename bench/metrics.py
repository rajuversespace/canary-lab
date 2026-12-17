"""Run the live suite and write bench/pr-check.json.

    uv run python bench/metrics.py [--port N]       # PR report
    uv run python bench/metrics.py --record VERSION # maintainer: store p50/max as a release

Commit gated changes first (the code hash is taken from the git index), rebase on main, then
run. Builds with scripts/build.sh (needs Docker and Rust), runs tests/live_emulator.py, adds
latency p50/max, the code_hash of the gated paths and the verdict of the rule in GOVERNANCE.md.
Commit the report; the Metrics workflow checks it with bench/pr_check.py.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pr_check import (
    RELEASES_REL,
    REPORT_REL,
    ROOT,
    code_hash,
    evaluate,
    gated_pathspec,
    git,
    latency_summary,
    load_releases,
    malformed,
)

FIELDS = ("checks_passed", "checks_total", "missed", "false_positives", "latency_s")


def build_report(metrics: dict[str, Any], releases: list[dict[str, Any]], h: str) -> dict[str, Any]:
    reasons = evaluate(metrics, releases)
    report: dict[str, Any] = {
        "date": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "code_hash": h,
        **{k: metrics.get(k) for k in FIELDS},
    }
    if not malformed(metrics):
        report.update(latency_summary(metrics["latency_s"]))
    report.update(verdict="fail" if reasons else "pass", reasons=reasons)
    return report


def record_release(data: dict[str, Any], report: dict[str, Any], version: str) -> dict[str, Any]:
    """releases.json data with `version` set to the report's p50/max (replaces same version)."""
    entry = {
        "version": version,
        "date": report["date"][:10],
        "latency_p50_s": report["latency_p50_s"],
        "latency_max_s": report["latency_max_s"],
        "code_hash": report["code_hash"],
    }
    rest = [r for r in data["releases"] if r.get("version") != version]
    return {**data, "releases": [*rest, entry]}


def dirty(root: Path) -> bool:
    """Uncommitted or untracked changes under GATED (the hash would not cover them)."""
    unstaged = git(root, "diff", "--quiet", "HEAD", *gated_pathspec()).returncode != 0
    untracked = git(root, "ls-files", "--others", "--exclude-standard", *gated_pathspec()).stdout
    return unstaged or bool(untracked.strip())


def record(version: str) -> int:
    report_path, releases_path = ROOT / REPORT_REL, ROOT / RELEASES_REL
    report = json.loads(report_path.read_text())
    if report.get("verdict") != "pass" or report.get("code_hash") != code_hash():
        print(f"FAIL: {REPORT_REL} must pass and match this code; run metrics.py first")
        return 1
    data = json.loads(releases_path.read_text())
    releases_path.write_text(json.dumps(record_release(data, report, version), indent=2) + "\n")
    print(f"recorded v{version} in {RELEASES_REL}")
    return 0


def run(port: int) -> int:
    if dirty(ROOT):
        print("FAIL: commit gated changes first; the code hash covers committed files only")
        return 1
    if subprocess.run([str(ROOT / "scripts" / "build.sh")], cwd=ROOT, check=False).returncode:
        print("FAIL: scripts/build.sh failed")
        return 1
    h = code_hash()
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "live.json"
        cmd = ["uv", "run", "python", "tests/live_emulator.py", str(port), "--json", str(out)]
        subprocess.run(cmd, cwd=ROOT, check=False)
        if not out.exists():
            print("FAIL: live suite wrote no JSON (is Docker running?)")
            return 1
        metrics: dict[str, Any] = json.loads(out.read_text())
    if code_hash() != h or dirty(ROOT):
        print("FAIL: gated code changed during the run; re-run on final code")
        return 1
    report = build_report(metrics, load_releases(ROOT / RELEASES_REL), h)
    (ROOT / REPORT_REL).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "latency_s"}, indent=2))
    print(f"wrote {REPORT_REL}: verdict {report['verdict']}")
    return 0 if report["verdict"] == "pass" else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=9300)
    ap.add_argument("--record", metavar="VERSION", help="store the passing report as a release")
    a = ap.parse_args()
    return record(a.record) if a.record else run(a.port)


if __name__ == "__main__":
    sys.exit(main())
