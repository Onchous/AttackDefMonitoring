#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"
if docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
elif docker-compose version >/dev/null 2>&1; then
    COMPOSE=(docker-compose)
else
    echo 'Docker Compose is required (docker compose or docker-compose).' >&2
    exit 1
fi

"$ROOT/scripts/preflight.sh"

FARM_CLIENT_DIR=./farm_exports
if [[ -d ../DestructiveFarm/client ]]; then
    FARM_CLIENT_DIR=../DestructiveFarm/client
else
    mkdir -p -- "$FARM_CLIENT_DIR"
fi

if [[ ! -f .env ]]; then
    umask 077
    USER_PASSWORD=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
    PCAP_PASSWORD=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
    # Refuse to overwrite a configuration created by another setup process.
    (
        set -o noclobber
        sed -e "s/^PKAPPA2_USER_PASSWORD=.*/PKAPPA2_USER_PASSWORD=$USER_PASSWORD/" \
            -e "s/^PKAPPA2_PCAP_PASSWORD=.*/PKAPPA2_PCAP_PASSWORD=$PCAP_PASSWORD/" \
            -e "s#^DESTRUCTIVE_FARM_CLIENT_DIR=.*#DESTRUCTIVE_FARM_CLIENT_DIR=$FARM_CLIENT_DIR#" \
            .env.example > .env
    )
    echo 'Created .env with separate random passwords; keep this file private.'
elif ! grep -q '^DESTRUCTIVE_FARM_CLIENT_DIR=' .env; then
    printf '\nDESTRUCTIVE_FARM_CLIENT_DIR=%s\n' "$FARM_CLIENT_DIR" >> .env
elif [[ "$FARM_CLIENT_DIR" == ../DestructiveFarm/client ]] && \
    grep -q '^DESTRUCTIVE_FARM_CLIENT_DIR=\./farm_exports$' .env; then
    sed -i 's#^DESTRUCTIVE_FARM_CLIENT_DIR=\./farm_exports$#DESTRUCTIVE_FARM_CLIENT_DIR=../DestructiveFarm/client#' .env
fi

# setup.sh is normally invoked with sudo, but the unprivileged SSH/Codex user
# must be able to run scripts/ai-monitor.py without sudo. Keep the dotenv file
# private and return it to the invoking user. Root automation without
# SUDO_UID/SUDO_GID keeps root ownership.
chmod 600 .env
if [[ -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
    [[ "$SUDO_UID" =~ ^[0-9]+$ && "$SUDO_GID" =~ ^[0-9]+$ ]] || {
        echo 'Invalid SUDO_UID/SUDO_GID' >&2
        exit 1
    }
    chown "$SUDO_UID:$SUDO_GID" .env
fi

CONFIGURED_FARM_DIR=$(sed -n 's/^DESTRUCTIVE_FARM_CLIENT_DIR=//p' .env | tail -n 1)
CONFIGURED_FARM_DIR=${CONFIGURED_FARM_DIR%$'\r'}
CONFIGURED_FARM_DIR=${CONFIGURED_FARM_DIR#\"}
CONFIGURED_FARM_DIR=${CONFIGURED_FARM_DIR%\"}
[[ -n "$CONFIGURED_FARM_DIR" ]] || { echo 'DESTRUCTIVE_FARM_CLIENT_DIR is empty' >&2; exit 1; }
mkdir -p -- "$CONFIGURED_FARM_DIR"
chmod g+rws -- "$CONFIGURED_FARM_DIR"
FARM_EXPORT_GID=$(stat -c '%g' -- "$CONFIGURED_FARM_DIR")
if grep -q '^PKAPPA2_FARM_EXPORT_GID=' .env; then
    sed -i "s/^PKAPPA2_FARM_EXPORT_GID=.*/PKAPPA2_FARM_EXPORT_GID=$FARM_EXPORT_GID/" .env
else
    printf 'PKAPPA2_FARM_EXPORT_GID=%s\n' "$FARM_EXPORT_GID" >> .env
fi

"${COMPOSE[@]}" config --quiet
"${COMPOSE[@]}" up -d --build
"$ROOT/scripts/check-login.sh"
HTTP_PORT=$(sed -n 's/^PKAPPA2_HTTP_PORT=//p' .env | tail -n 1)
HTTP_PORT=${HTTP_PORT%$'\r'}
HTTP_PORT=${HTTP_PORT:-6752}
USER_NAME=$(sed -n 's/^PKAPPA2_USER_NAME=//p' .env | tail -n 1)
USER_NAME=${USER_NAME%$'\r'}
USER_NAME=${USER_NAME:-admin}
echo "Monitoring started at http://HOST_IP:$HTTP_PORT; username: $USER_NAME; password is in .env."
