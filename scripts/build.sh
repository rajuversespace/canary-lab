#!/usr/bin/env bash
# Build the emulator + agent images and the canary-bait release binary. --rebuild: pull, no cache.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
extra=()
if [[ "${1:-}" == "--rebuild" ]]; then
  extra=(--pull --no-cache)
fi

docker build ${extra[@]+"${extra[@]}"} -t canary-lab-emulator \
  -f "${root}/docker/emulator.Dockerfile" "${root}/docker"
docker build ${extra[@]+"${extra[@]}"} -t canary-lab-agent \
  -f "${root}/docker/agent.Dockerfile" "${root}/docker"
cargo build --release --manifest-path "${root}/rust/Cargo.toml"
