# Governance

canary-lab is maintained by [@rajuversespace](https://github.com/rajuversespace), who reviews,
merges and releases. This page says exactly what a pull request needs to be approved and merged.

## The one rule: the maintainer's metrics run is the gate

canary-lab measures whether canary AWS keys catch AI agents that find them. A change is useful
only if detection stays exact and fast. A change to any gated path (the `GATED` list in
[`bench/pr_check.py`](bench/pr_check.py), the single source) is merged only if the maintainer's
run of `bench/metrics.py` on the final code shows:

- **Detection is correct** on the full live suite: `missed` = 0, `false_positives` = 0, every
  check passed, and at least `MIN_CHECKS` checks ran, and
- **Detection latency** (p50 and max) is no worse than the best release in
  [`bench/releases.json`](bench/releases.json), within a margin of 25% or 1.0 s, whichever is
  larger (poll interval jitter dominates). Until a release records latency, it is not compared.

Agent results (per model and arm: findings, bait read, reported, used) are **reported, not
gated**: paste the `canary-lab results` table in the pull request. They describe the models, not
the code.

Changes outside the gated paths (docs, unit tests, `results/`) are not gated on metrics.

## Required checks on every pull request

Both must be green before review. There are no exceptions: a red check is fixed, not argued.

| Check | What it verifies |
|---|---|
| **CI** | `cargo fmt --check`, `clippy --all-targets -D warnings`, `cargo test`; `ruff check`, `ruff format --check`, `mypy` strict, `pytest`; `shellcheck scripts/*.sh` |
| **Metrics** | if a gated path changed: `bench/pr-check.json` passed the rule and was made from exactly the merged code. It runs the base branch's `pr_check.py` and `releases.json`. It is an attestation, not the gate. |

Gated paths, `.github/` and this file have the maintainer as code owner
([`.github/CODEOWNERS`](.github/CODEOWNERS)), so a pull request from anyone else touching them
requests the maintainer's review. The workflows themselves are protected by that review, not by
the Metrics check.

## How to get a gated change merged

1. Rebase on `main`, then commit your change: the code hash is taken from the git index and
   must match the merged code.
2. Start Docker and run `uv run python bench/metrics.py`. It builds with `scripts/build.sh`, runs
   `tests/live_emulator.py` against local emulators and writes `bench/pr-check.json` (metrics,
   latency, code hash, verdict).
3. Commit the report. If you change gated code or `main` moves, rebase and re-run: a report made
   from other code fails the Metrics check.
4. Open the pull request, fill in the template, paste the agent results.

A failing report tells you what broke. Fix it; the checks must be green.

## Review and merge

`main` is protected:

- Required status checks: the CI jobs (`rust`, `python`, `shell`) and `metrics` must pass.
- No direct pushes, administrators included: every change, the maintainer's too, lands through a
  pull request with those checks green.
- No required approving review count: with a single maintainer, self-approval is impossible, so
  the maintainer's merge after the re-run below is the approval. CODEOWNERS requests the
  maintainer's review on outside pull requests.

- The maintainer re-runs `bench/metrics.py` on the pull request before merging; that result is
  the gate.
- Bug fixes need a regression test that fails without the fix. No earlier test is weakened,
  skipped or deleted.
- A release records its latency with `uv run python bench/metrics.py --record X.Y.Z` from the
  maintainer's passing run.

## Changing these rules

Rules change only through a pull request against this file that says what changes and why. The
maintainer decides.
