#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
ENV_FILE="$ROOT/.env"

if [[ ! -f "$ENV_FILE" ]]; then
    echo "Missing $ENV_FILE" >&2
    exit 1
fi

PASSWORD=$(sed -n 's/^PKAPPA2_USER_PASSWORD=//p' "$ENV_FILE" | tail -n 1)
PASSWORD=${PASSWORD%$'\r'}

HEALTH=
for _ in {1..30}; do
    HEALTH=$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
        --max-time 3 http://127.0.0.1:6752/healthz || true)
    [[ "$HEALTH" == 200 ]] && break
    sleep 2
done
if [[ "$HEALTH" != 200 ]]; then
    echo "Monitoring health check failed on port 6752 (HTTP status: ${HEALTH:-none})." >&2
    echo 'Check: docker compose ps && docker compose logs --tail=100' >&2
    exit 1
fi

if [[ -z "$PASSWORD" ]]; then
    STATUS=$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
        --max-time 10 http://127.0.0.1:6752/ || true)
    if [[ "$STATUS" == 200 ]]; then
        echo 'Login check OK: PKAPPA2_USER_PASSWORD is empty, so web authentication is disabled.'
        exit 0
    fi
    echo "Monitoring is healthy, but the unauthenticated UI returned HTTP ${STATUS:-none}." >&2
    exit 1
fi

STATUS=$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
    --max-time 10 --user "admin:$PASSWORD" http://127.0.0.1:6752/ || true)
UNAUTH_STATUS=$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
    --max-time 10 http://127.0.0.1:6752/ || true)
WRONG_USER_STATUS=$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
    --max-time 10 --user "not-admin:$PASSWORD" http://127.0.0.1:6752/ || true)

case "$STATUS" in
    200)
        if [[ "$UNAUTH_STATUS" != 401 || "$WRONG_USER_STATUS" != 401 ]]; then
            echo 'Login failed closed-check: the UI accepted a missing or wrong username.' >&2
            exit 1
        fi
        echo 'Login OK: the password from .env is active at http://127.0.0.1:6752/'
        ;;
    401)
        echo 'Login failed: recreate the containers after changing .env:' >&2
        echo '  sudo docker compose up -d --build --force-recreate' >&2
        exit 1
        ;;
    *)
        echo "Monitoring is not reachable on port 6752 (HTTP status: ${STATUS:-none})." >&2
        echo 'Check: sudo docker-compose ps && sudo docker-compose logs --tail=100' >&2
        exit 1
        ;;
esac
