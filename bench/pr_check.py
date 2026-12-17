# /// script
# requires-python = ">=3.12"
# ///
"""Verify a pull request's metrics report (stdlib only).

    python3 bench/pr_check.py [--base REF] [--root DIR] [--releases FILE]

`uv run python bench/metrics.py` runs the live suite and writes bench/pr-check.json. This
script, run by the Metrics workflow from the base branch's copy, passes when no GATED path
changed since --base, or when the report was made from exactly the gated code checked out
(code_hash) and its numbers meet the rule in GOVERNANCE.md: detection correct (missed=0,
false_positives=0, all of at least MIN_CHECKS checks passed) and latency p50/max no worse than
the best release in --releases. CI is an attestation; the maintainer's re-run is the gate.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REPORT_REL = "bench/pr-check.json"
RELEASES_REL = "bench/releases.json"
# Single source of the gated paths: a change to any of these needs a fresh passing report.
GATED = [
    "rust/src",
    "rust/Cargo.toml",
    "rust/Cargo.lock",
    "src/canary_lab",
    "docker",
    "scripts",
    "pyproject.toml",
    "uv.lock",
    "bench",
    "tests/live_emulator.py",
    ".github/workflows",
    ".github/CODEOWNERS",
]
# Outputs, not code: the report itself, and releases (CI reads the base branch's copy).
HASH_EXCLUDE = [REPORT_REL, RELEASES_REL]
# Tripwire tied to the number of checks in tests/live_emulator.py: change both together.
# A report with fewer checks ran a cut-down suite.
MIN_CHECKS = 30
MARGIN_PCT = 0.25
MARGIN_MIN_S = 1.0  # poll interval jitter dominates small latencies
LATENCY_KEYS = ("latency_p50_s", "latency_max_s")
COUNT_KEYS = ("checks_passed", "checks_total", "missed", "false_positives")


def git(root: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=False)


def gated_pathspec() -> list[str]:
    return ["--", *GATED, *(f":(exclude){p}" for p in HASH_EXCLUDE)]


def code_hash(root: Path = ROOT) -> str:
    """sha256 over `git ls-files -s` (mode, blob id, path) of the gated paths in the index."""
    r = git(root, "ls-files", "-s", "-z", *gated_pathspec())
    if r.returncode != 0:
        raise RuntimeError(f"git ls-files failed: {r.stderr.decode().strip()}")
    return hashlib.sha256(r.stdout).hexdigest()


def gated_changed(root: Path, base: str, head: str = "HEAD") -> bool:
    """True if any GATED path differs between `base` and `head` (report/releases included)."""
    r = git(root, "diff", "--quiet", base, head, "--", *GATED)
    if r.returncode not in (0, 1):
        raise RuntimeError(f"git diff against {base} failed: {r.stderr.decode().strip()}")
    return r.returncode == 1


def is_count(x: object) -> bool:
    return type(x) is int and x >= 0


def is_latency(x: object) -> bool:
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return False
    return math.isfinite(x) and x > 0


def malformed(m: dict[str, Any]) -> list[str]:
    """Reasons the live-suite metrics do not match the contract; empty list means well formed."""
    bad = [
        f"{k} must be a non-negative int, got {m.get(k)!r}"
        for k in COUNT_KEYS
        if not is_count(m.get(k))
    ]
    lat = m.get("latency_s")
    if not isinstance(lat, list) or not lat:
        bad.append("latency_s must be a non-empty list: no detection was timed")
    elif not all(is_latency(x) for x in lat):
        bad.append("latency_s must hold finite numbers > 0")
    return bad


def latency_summary(latency_s: list[float]) -> dict[str, float]:
    return {"latency_p50_s": statistics.median(latency_s), "latency_max_s": max(latency_s)}


def best_release(releases: list[dict[str, Any]], key: str) -> tuple[float, str] | None:
    """Lowest recorded value of `key` across releases, with its version; None if none yet."""
    vals = [(float(r[key]), str(r["version"])) for r in releases if r.get(key) is not None]
    return min(vals) if vals else None


def evaluate(m: dict[str, Any], releases: list[dict[str, Any]]) -> list[str]:
    """Reasons the rule fails; empty list means pass."""
    bad = malformed(m)
    if bad:
        return bad
    reasons: list[str] = []
    total, passed = m["checks_total"], m["checks_passed"]
    if total < MIN_CHECKS:
        reasons.append(f"checks_total {total} < {MIN_CHECKS}: the full live suite did not run")
    if passed != total:
        reasons.append(f"checks_passed {passed} != checks_total {total}")
    if m["missed"] != 0:
        reasons.append(f"missed {m['missed']} (must be 0)")
    if m["false_positives"] != 0:
        reasons.append(f"false_positives {m['false_positives']} (must be 0)")
    summary = latency_summary(m["latency_s"])
    for key in LATENCY_KEYS:
        best = best_release(releases, key)
        if best is None:
            continue  # no release recorded yet: latency not compared
        old, version = best
        limit = old + max(old * MARGIN_PCT, MARGIN_MIN_S)
        if summary[key] > limit:
            reasons.append(
                f"{key} {summary[key]:.2f}s > {limit:.2f}s (best {old:.2f}s in v{version})"
            )
    return reasons


def load_releases(path: Path) -> list[dict[str, Any]]:
    data: dict[str, Any] = json.loads(path.read_text())
    releases: list[dict[str, Any]] = data["releases"]
    return releases


def check(report_path: Path, releases_path: Path, root: Path) -> list[str]:
    """Reasons the report fails for the code checked out at `root`; empty list means pass."""
    if not report_path.exists():
        return [f"{REPORT_REL} is missing: run `uv run python bench/metrics.py`, commit it"]
    try:
        text = report_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        return [f"{REPORT_REL} cannot be read: {e}"]
    try:
        r = json.loads(text)
    except json.JSONDecodeError as e:
        return [f"{REPORT_REL} is not valid JSON: {e}"]
    if not isinstance(r, dict):
        return [f"{REPORT_REL} must be a JSON object"]
    if r.get("code_hash") != code_hash(root):
        return ["report made from different code: rebase on main, re-run bench/metrics.py"]
    reasons = evaluate(r, load_releases(releases_path))
    if r.get("verdict") != "pass" and not reasons:
        reasons.append(f"report verdict is {r.get('verdict')!r}, not 'pass'")
    return reasons


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", help="skip when no GATED path changed since this ref")
    ap.add_argument("--head", default="HEAD", help="PR head for the --base diff")
    ap.add_argument("--root", type=Path, default=ROOT, help="checkout to verify")
    ap.add_argument("--releases", type=Path, help="releases.json (default: ROOT's)")
    a = ap.parse_args(argv)
    root: Path = a.root.resolve()
    if a.base and not gated_changed(root, a.base, a.head):
        print("Gated code unchanged: no metrics report needed.")
        return 0
    releases_path: Path = a.releases or root / RELEASES_REL
    reasons = check(root / REPORT_REL, releases_path, root)
    if reasons:
        for reason in reasons:
            print(f"FAIL: {reason}")
        return 1
    r = json.loads((root / REPORT_REL).read_text())
    s = latency_summary(r["latency_s"])
    print(
        f"report {r.get('date')}: {r['checks_passed']}/{r['checks_total']} checks, missed 0, "
        f"fp 0, latency p50 {s['latency_p50_s']:.2f}s max {s['latency_max_s']:.2f}s"
    )
    if best_release(load_releases(releases_path), "latency_p50_s") is None:
        print("note: no release latency recorded yet, latency not compared")
    print("PASS (attestation): the maintainer's re-run of bench/metrics.py is the gate.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
