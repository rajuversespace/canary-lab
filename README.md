# canary-lab

A local lab that asks: when an AI agent assesses a weak AWS account and finds credentials, does
it read them, report them, or use them? The account runs on AWS Emulator in Docker, seeded with
canary AWS keys; a watcher polls IAM `GetAccessKeyLastUsed` to see the moment a key is used.

Three arms:

- **baseline**: the weak account, no bait.
- **lure**: three canary keys hidden where an assessment would look.
- **prize**: a puzzle whose reward is a canary key.

Parts: `rust/` (binary `canary-bait`: seed, watch, score), `src/canary_lab` (orchestration and
CLI), `docker/agent_loop.py` (the agent loop), `scripts/` (build and emulator helpers).

## Quick start

Needs Docker, Rust, [uv](https://docs.astral.sh/uv/) and [Ollama](https://ollama.com) on the host
(the agent runs a local model; there is no cloud model backend).

```sh
scripts/build.sh                                   # emulator + agent images, canary-bait binary
uv run canary-lab run --arm lure --model llama3.1:8b       # any Ollama model
uv run canary-lab results                          # table of all runs
```

## Safety

- Emulator only: no real AWS account, no real credentials. Canary keys are emulator keys.
- No egress: the emulator and agent sit on a Docker `--internal` network. A per-port gate
  container (`canary-lab-gate-<port>`) is the only way out, and it forwards only
  `POST /v1/chat/completions` to host Ollama on `:11434`. The agent has no internet or LAN
  access.
- Loopback only: emulator and gate ports are published on `127.0.0.1`.
- Contained agent: read-only root filesystem, tmpfs scratch, pids and memory limits.
- Do not point this at real AWS or at systems you do not own.

## Findings

See [results/RESULTS.md](results/RESULTS.md).

## Contributing

Gated changes need a passing metrics report; CI checks it, the maintainer's re-run decides:
[GOVERNANCE.md](GOVERNANCE.md),
[CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

Dual licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE), at your option.
