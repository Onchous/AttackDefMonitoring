#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"

fail() {
    echo "Preflight failed: $*" >&2
    exit 1
}

warn() {
    echo "Preflight warning: $*" >&2
}

[[ "$(uname -s)" == Linux ]] || fail "capture requires a Linux host network namespace"
command -v docker >/dev/null 2>&1 || fail "Docker Engine is not installed"

if docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
elif docker-compose version >/dev/null 2>&1; then
    COMPOSE=(docker-compose)
else
    fail "Docker Compose is not available"
fi

docker info >/dev/null 2>&1 || fail "the current user cannot reach the Docker daemon (try sudo)"
[[ -d converters ]] || fail "run this script from a complete repository checkout (converters/ is missing)"
[[ -d capture ]] || fail "run this script from a complete repository checkout (capture/ is missing)"
[[ -n "$(find /sys/class/net -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]] || \
    fail "the host exposes no network interfaces to capture"

"${COMPOSE[@]}" config --quiet
SERVICES=$("${COMPOSE[@]}" config --services)
grep -qx 'pkappa2' <<<"$SERVICES" || fail "compose config has no pkappa2 service"
grep -qx 'capture' <<<"$SERVICES" || fail "compose config has no capture service"

if [[ -f .env ]]; then
    MODE=$(stat -c '%a' .env)
    [[ "$MODE" == 600 ]] || warn ".env mode is $MODE; use chmod 600 .env"
fi

AVAILABLE_KB=$(df -Pk -- "$ROOT" | awk 'NR == 2 {print $4}')
if [[ "$AVAILABLE_KB" =~ ^[0-9]+$ ]] && (( AVAILABLE_KB < 2097152 )); then
    warn "less than 2 GiB is free; retained PCAP/index volumes can fill this host"
fi

echo "Preflight OK: $(uname -m), ${COMPOSE[*]}, services pkappa2+capture."
