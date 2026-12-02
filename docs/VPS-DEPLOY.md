# VPS / secondary-host deployment

The monitoring stack is portable across Linux hosts with Docker Engine and
Docker Compose. The capture container uses the host network namespace, so a
macOS/Windows Docker Desktop VM is not an equivalent production target.

## Fresh host

```sh
git clone https://github.com/Onchous/AttackDefMonitoring.git
cd AttackDefMonitoring
sudo bash scripts/preflight.sh
sudo bash scripts/setup.sh
```

`preflight.sh` is read-only. It checks Linux, Docker daemon access, Compose,
required repository directories, host interfaces, Compose services, `.env`
permissions and a minimal free-space warning. `setup.sh` then creates a private
`.env` with random web/upload passwords, builds both images, starts them and
performs a real authenticated login check.

Read only these non-secret values when deciding where to connect:

```sh
grep -E '^(PKAPPA2_BIND_ADDRESS|PKAPPA2_HTTP_PORT|PKAPPA2_USER_NAME)=' .env
sudo docker compose ps
```

The password remains in `.env`; do not pass it on a command line or paste it
into chat. Restrict the published port with a firewall and use a game VPN, an
HTTPS reverse proxy, or an SSH tunnel. Plain HTTP Basic Auth is not suitable for
the public Internet.

## Host-specific configuration

- Change `PKAPPA2_HTTP_PORT` if the default host port is occupied.
- Bind to `127.0.0.1` when access is exclusively through an SSH tunnel.
- In the UI choose the interface that actually observes service traffic
  (`eth0`, `ens*`, `tun*`, or `any`). `lo` only sees local traffic.
- Do not add the monitoring upload port to a capture source.
- Keep `DESTRUCTIVE_FARM_CLIENT_DIR=./farm_exports` when the farm runs on a
  different host. Download or copy reviewed exploits explicitly.

Named Docker volumes retain indexes, PCAPs, capture state and the upload queue.
`docker compose down` preserves them; `docker compose down -v` deletes them.

## Upgrade and verification

```sh
git switch main
git pull --ff-only
sudo bash scripts/preflight.sh
sudo docker compose up -d --build
scripts/check-login.sh
```

The repository CI performs the same clean-host deployment and additionally
adds a capture source, produces traffic, uploads a PCAP and searches the indexed
stream. This catches dependencies on an existing local volume or container.

For a quick functional check on the VPS, add a temporary service for a harmless
local port through the UI, generate one request, confirm it appears in search,
then stop that capture source. Never expose a test service to the public
Internet solely to validate monitoring.
