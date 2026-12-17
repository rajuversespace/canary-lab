## What and why

<!-- One or two lines. -->

## Checklist

- [ ] `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` pass (`rust/`)
- [ ] `ruff check`, `ruff format --check`, `mypy src tests bench`, `pytest` pass
- [ ] `shellcheck scripts/*.sh` passes
- [ ] Bug fix: a regression test that fails without the fix (how I checked: ...)
- [ ] No existing test weakened, skipped or deleted
- [ ] Changes a gated path: rebased on `main`, ran `uv run python bench/metrics.py` on the final committed code and committed `bench/pr-check.json` (verdict: pass)

## Metrics (gated changes)

<!-- Paste the summary printed by bench/metrics.py. See GOVERNANCE.md. -->

## Agent results (reported, not gated)

<!-- Paste `canary-lab results`: per model and arm, findings, bait read / reported / used. -->
