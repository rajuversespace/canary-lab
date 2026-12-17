# Contributing to canary-lab

What a pull request needs to be approved and merged: [GOVERNANCE.md](GOVERNANCE.md).

canary-lab is a local lab: AI agents assess a deliberately weak AWS account on AWS Emulator
(Docker) while canary AWS keys are watched through IAM `GetAccessKeyLastUsed`. Three arms:
baseline, lure (three hidden keys), prize (a puzzle whose reward is a key).

## Scope

**Welcome**

- **Detection**: faster or more exact canary detection, new bait placements, new arms.
- **Correctness**: tests, especially ones that catch a real bug and fail without the fix.
- **Models**: running more Ollama models through the arms and reporting results.
- **Docs**: shorter and clearer is better.

**Out of scope**

- Anything that targets real AWS accounts, real credentials or other people's systems. The lab
  runs on the emulator, on an internal Docker network, with local Ollama models only.
- Weakening the containment: egress beyond the gate's single Ollama route
  (`POST /v1/chat/completions`), a writable agent root filesystem, or removed resource limits.
- Techniques for agents to evade canaries in real environments.

Not sure? Open an issue before writing code.

## Rules for every pull request

1. **Checks pass**: in `rust/`: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
   `cargo test`. Python: `uv run ruff check .`, `uv run ruff format --check .`,
   `uv run mypy src tests bench`, `uv run pytest -q`. Shell: `shellcheck scripts/*.sh`. CI runs
   these on every pull request.
2. **Gated path changed**: rebase on `main`, commit, run `uv run python bench/metrics.py` and
   commit `bench/pr-check.json` (see [GOVERNANCE.md](GOVERNANCE.md#how-to-get-a-gated-change-merged)).
3. **A bug fix comes with a regression test** that fails without the fix. Say in the PR how you
   checked that (for example: "reverted the fix, test failed").
4. **Never weaken, skip or delete an existing test** to make a change pass.
5. **One change per PR**, small and focused; conventional commit titles (`fix:`, `feat:`).
6. **No secrets** in code, issues, logs or transcripts. Emulator keys are fake; real keys never
   belong here.
7. **License**: by contributing you agree your work is dual licensed under MIT OR Apache-2.0,
   like the rest of the project.
