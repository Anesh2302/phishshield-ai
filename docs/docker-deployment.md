# Docker deployment

PhishShield AI ships as a small set of containers orchestrated by Docker Compose.
This is the **primary** way to run the platform — development and production use
the same services and the same images, differing only by overrides.

> Fly.io is no longer required. `fly.toml` is retained only as an optional,
> secondary target. Everything here runs on any Docker-capable Linux host you
> own or are authorized to operate.

## Services

| Service | Purpose | Published ports | Networks |
| --- | --- | --- | --- |
| `proxy` (prod only) | Caddy reverse proxy + automatic HTTPS | `80`, `443` | `app-net` |
| `frontend` | Next.js console | none (dev: `127.0.0.1:3000`) | `app-net` |
| `backend` | FastAPI API (runs migrations on start) | none (dev: `127.0.0.1:8000`) | `app-net`, `db-net` |
| `worker` | Background job worker (default queue) | none | `app-net`, `db-net` |
| `scanner` | **Isolated** deep file-analysis worker | none | `db-net` only |
| `db` | PostgreSQL 16 | none (dev: `127.0.0.1:5432`) | `db-net` |

Key properties:

- Only the reverse proxy (production) or explicitly mapped loopback ports
  (development) are reachable from outside.
- `db-net` is an `internal: true` network — the database and the scanner have no
  route to the internet.
- State lives in named volumes: `pgdata` (database) and `storage`
  (`/data/uploads`, `/data/quarantine`, `/data/evidence`).

## The isolated scanner

Deep file analysis runs in a dedicated `scanner` container that:

- is attached **only** to the internal `db-net` (no internet access),
- mounts the quarantine volume **read-only** (`storage:/data:ro`),
- drops all Linux capabilities (`cap_drop: ALL`), is `read_only`, and cannot gain
  privileges (`no-new-privileges`),
- **never executes** uploaded content — analysis is static (signatures, structure,
  entropy, archive inspection).

When `SCAN_OFFLOAD=1` (the default in Docker), an upload is analysed inline for
the immediate API response and *also* queued for the authoritative deep pass on
the `scan` queue, which only the scanner consumes (`WORKER_QUEUES=scan`). The
deep pass is idempotent and creates an auditable `static-deep` report.

## Development

Development overrides are applied automatically by Compose.

```bash
cp .env.example .env          # set SECRET_KEY and POSTGRES_PASSWORD at minimum
docker compose up --build     # build + start the whole stack with hot reload
docker compose ps             # check health
docker compose logs -f backend
docker compose down           # stop (keeps volumes)
docker compose down -v        # stop and DELETE data volumes (destructive)
```

Development publishes loopback-only ports for convenience:

- API: <http://localhost:8000> (health: <http://localhost:8000/api/v1/health>)
- Console: <http://localhost:3000>
- Postgres: `localhost:5432`

The backend hot-reloads from `./backend`; the frontend runs `next dev` from
`./frontend`. To run against an external/managed Postgres, set
`EXTERNAL_DATABASE_URL` in `.env`.

### Running services directly (no Docker)

```bash
cd backend
python -m venv .venv && .venv/Scripts/activate      # Windows
# source .venv/bin/activate                          # Linux/macOS
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload                        # API
python -m app.jobs.worker                            # worker (separate shell)
```

## Production

### 1. Publish images to GHCR

The workflow `.github/workflows/docker-publish.yml` builds and pushes:

- `ghcr.io/<owner>/phishshield-backend`
- `ghcr.io/<owner>/phishshield-frontend`

It runs on pushes to `main`, version tags, and manual dispatch. Before the first
run, set the repository **variable** `NEXT_PUBLIC_API_BASE_URL`
(Settings → Secrets and variables → Actions → Variables) to your public API URL,
e.g. `https://phishshield.example.com/api/v1`. It is baked into the frontend
bundle at build time. Do not put secrets in a variable.

By default new GHCR packages are **private**. Because the production override
uses `pull_policy: always`, either:

- make each package public (package → *Package settings* → *Change visibility*), or
- authenticate the server before pulling:

  ```bash
  echo "$GHCR_PAT" | docker login ghcr.io -u <github-user> --password-stdin
  ```

  (a classic PAT with `read:packages` is sufficient).

### 2. Prepare the server

- A Docker-capable Linux host with inbound `80`/`443` open.
- A DNS `A`/`AAAA` record for `DOMAIN` pointing at the server (needed for Caddy's
  automatic HTTPS).
- The compose files and `deploy/Caddyfile` on the server (e.g. clone the repo).

### 3. Configure `.env`

```bash
cp .env.example .env
python -c "import secrets;print('SECRET_KEY='+secrets.token_urlsafe(48))"
python -c "from cryptography.fernet import Fernet;print('TOKEN_ENCRYPTION_KEY='+Fernet.generate_key().decode())"
```

Required for production:

| Variable | Value |
| --- | --- |
| `ENVIRONMENT` | `production` |
| `DOMAIN` | your public DNS name |
| `SECRET_KEY` | unique random ≥32 chars |
| `TOKEN_ENCRYPTION_KEY` | Fernet key |
| `POSTGRES_PASSWORD` | strong, unique |
| `CORS_ORIGINS` | `https://<DOMAIN>` |
| `COOKIE_SECURE` | `1` |
| `NEXT_PUBLIC_API_BASE_URL` | `https://<DOMAIN>/api/v1` |
| `MOCK_PROVIDERS` | `0` |
| `IMAGE_TAG` | e.g. `latest`, `main`, or a git sha |

The backend refuses to start in production with an insecure configuration
(`backend/scripts/check_production_env.py`).

### 4. Deploy

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml pull
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --no-build
docker compose -f docker-compose.yml -f docker-compose.prod.yml ps
```

Caddy obtains and renews TLS certificates automatically and proxies
`/api/*` → `backend:8000` and everything else → `frontend:3000`.

To build on the server instead of pulling from GHCR, drop `--no-build` and
`pull`; the `build:` sections remain in the base file.

### 5. Migrations

The backend runs `alembic upgrade head` on start. To run migrations as a
separate release step:

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml \
  run --rm backend alembic upgrade head
```

### 6. Update / roll back

```bash
# update
IMAGE_TAG=main docker compose -f docker-compose.yml -f docker-compose.prod.yml pull
IMAGE_TAG=main docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d

# roll back to a previous tag
IMAGE_TAG=<previous-sha> docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d
```

## Health & monitoring

- `GET /api/v1/health` — liveness + capability snapshot.
- `GET /api/v1/readiness` — DB connectivity (use for readiness probes).
- `GET /api/v1/status/modules`, `/status/integrations` — truthful per-feature state.

## Backups

See [backup-restore.md](backup-restore.md).

## Security notes

See [docker-hardening.md](docker-hardening.md).

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Caddy cannot get a certificate | DNS `A` record resolves to the server; `80`/`443` reachable |
| `backend` exits immediately | `docker compose logs backend`; the env-guard prints the insecure setting |
| Frontend calls the wrong API | `NEXT_PUBLIC_API_BASE_URL` is baked at build time — rebuild/re-pull the image |
| Scanner not processing jobs | `docker compose logs scanner`; confirm `WORKER_QUEUES=scan` and DB health |
| `db` unhealthy | `docker compose logs db`; verify `POSTGRES_PASSWORD` |

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml logs -f backend worker scanner
```

## Resource requirements

Minimum practical footprint for the full stack: ~2 vCPU, ~2 GB RAM, a few GB
disk. The scanner and worker each cap at 1 vCPU / 512–768 MB; Postgres at
1 vCPU / 512 MB.
