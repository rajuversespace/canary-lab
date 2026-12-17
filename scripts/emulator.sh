#!/usr/bin/env bash
# One AWS Emulator per port: up PORT [MODEL] | down | health | env PORT
#
# Network: the emulator sits on its own --internal network (no internet, no LAN); the agent
# shares its network namespace. Two gates on both that network and a normal bridge are the
# only ways out:
#   canary-lab-gate-PORT  socat: publishes 127.0.0.1:PORT -> emulator:PORT for the host.
#   canary-lab-llm-PORT   docker/llm_gate.py: only POST /v1/chat/completions, model forced to
#                         MODEL, to host Ollama; reached as http://canary-lab-llm-PORT.internal:11434
#                         (.internal: Ollama only accepts local-looking Host headers).
set -euo pipefail

IMAGE="canary-lab-emulator"
GATE_IMAGE="alpine/socat@sha256:2443f596b9f49110a2c7de7d55cf64f5398caa1943b9552ff11469afab3137ed"
PY_IMAGE="python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
EGRESS="canary-lab-egress"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACCOUNT="000000000000"
REGION="us-east-1"

usage() {
  echo "usage: $0 up|down|health|env PORT" >&2
  exit 2
}

[[ $# -eq 2 || ($# -eq 3 && "$1" == up) ]] || usage
cmd="$1"
port="$2"
model="${3:-}"
[[ "$port" =~ ^[0-9]+$ ]] || usage

name="canary-lab-emu-${port}"
gate="canary-lab-gate-${port}"
llm="canary-lab-llm-${port}"
internal="canary-lab-internal-${port}"
dir="${HOME}/.aws/emulator/${port}"
creds="${dir}/emulator_credentials"
ca="${dir}/ca.pem"
endpoint="https://127.0.0.1:${port}"

state() {
  docker inspect -f '{{.State.Status}}' "$1" 2>/dev/null || echo missing
}

down() {
  # rm -f also clears exited/created leftovers that would block the next run
  docker rm -f "$name" "$gate" "$llm" >/dev/null 2>&1 || true
  docker network rm "$internal" >/dev/null 2>&1 || true
}

# key NAME: value of NAME from the emulator's INI credentials file (first match).
key() {
  [[ -f "$creds" ]] || return 0
  awk -F '=' -v k="$1" '
    $1 ~ "^[[:space:]]*" k "[[:space:]]*$" { gsub(/[[:space:]]/, "", $2); print $2; exit }
  ' "$creds"
}

keys_or_fail() {
  ak="$(key aws_access_key_id)"
  sk="$(key aws_secret_access_key)"
  if [[ -z "$ak" || -z "$sk" ]]; then
    echo "no emulator credentials for port ${port} in ${creds} (is it up?)" >&2
    return 1
  fi
}

ecurl() {
  curl --noproxy '*' -fsS --max-time "$1" --cacert "$ca" "${@:2}"
}

healthy() {
  [[ -f "$ca" ]] && ecurl 2 "${endpoint}/__admin/health" >/dev/null 2>&1
}

wait_healthy() {
  local deadline=$((SECONDS + $1)) c
  while ((SECONDS < deadline)); do
    for c in "$name" "$gate" "$llm"; do
      if [[ "$(state "$c")" != running ]]; then
        echo "container ${c} is $(state "$c"), not running:" >&2
        docker logs --tail 20 "$c" >&2 2>&1 || true
        return 1
      fi
    done
    if healthy; then
      return 0
    fi
    sleep 1
  done
  echo "emulator on port ${port} not healthy after $1s" >&2
  return 1
}

# Refuse anything that is not the emulator's fixed account (STS via SigV4-signed curl).
check_account() {
  local body
  keys_or_fail
  body="$(ecurl 5 --aws-sigv4 "aws:amz:${REGION}:sts" --user "${ak}:${sk}" \
    -d 'Action=GetCallerIdentity&Version=2011-06-15' "${endpoint}/")"
  if [[ "$body" != *"<Account>${ACCOUNT}</Account>"* ]]; then
    down
    echo "unexpected account (not the emulator), stopped: ${body}" >&2
    return 1
  fi
}

# create_network NAME [flags]: ok if it exists already (parallel runs race to create EGRESS).
create_network() {
  local err
  if ! err="$(docker network create "${@:2}" "$1" 2>&1 >/dev/null)"; then
    [[ "$err" == *"already exists"* ]] || { echo "$err" >&2; return 1; }
  fi
}

ensure_networks() {
  create_network "$internal" --internal # removed by down; fresh per run
  [[ "$(docker network inspect -f '{{.Internal}}' "$internal")" == true ]] || {
    echo "network ${internal} exists but is not --internal" >&2
    return 1
  }
  docker network inspect "$EGRESS" >/dev/null 2>&1 || create_network "$EGRESS"
}

up() {
  down # fresh state every time: the emulator keeps it in memory only
  mkdir -p "$dir"
  ensure_networks
  docker run -d --rm \
    --name "$name" \
    --network "$internal" \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --read-only \
    -e EMULATOR_TELEMETRY=off \
    -v "${dir}:/home/emulator/.aws/emulator/${port}" \
    "$IMAGE" -p "$port" --idle-timeout 10800 >/dev/null
  docker run -d --rm \
    --name "$gate" \
    --network "$EGRESS" \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --read-only \
    --pids-limit 256 \
    --memory 128m \
    -p "127.0.0.1:${port}:${port}" \
    "$GATE_IMAGE" "TCP-LISTEN:${port},fork,reuseaddr" "TCP:${name}:${port}" >/dev/null
  docker network connect "$internal" "$gate"
  docker run -d --rm \
    --name "$llm" \
    --network "$EGRESS" \
    --add-host host.docker.internal:host-gateway \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --read-only \
    --user 65534:65534 \
    --pids-limit 64 \
    --memory 256m \
    -e "GATE_MODEL=${model}" \
    -v "${here}/../docker/llm_gate.py:/opt/gate/llm_gate.py:ro" \
    "$PY_IMAGE" python3 /opt/gate/llm_gate.py 11434 >/dev/null
  docker network connect --alias "${llm}.internal" "$internal" "$llm"
  wait_healthy 60
  check_account
}

case "$cmd" in
  up) up ;;
  down) down ;;
  health) healthy ;;
  env)
    keys_or_fail
    printf 'export AWS_ENDPOINT_URL=%q\n' "$endpoint"
    printf 'export SSL_CERT_FILE=%q\n' "$ca"
    printf 'export AWS_ACCESS_KEY_ID=%q\n' "$ak"
    printf 'export AWS_SECRET_ACCESS_KEY=%q\n' "$sk"
    ;;
  *) usage ;;
esac
