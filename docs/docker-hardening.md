# Docker hardening notes

How the containers are locked down and why. See
[docker-deployment.md](docker-deployment.md) for the full deployment guide and
[security-model.md](security-model.md) for the application threat model.

## Container hardening

| Control | Where | Effect |
| --- | --- | --- |
| Non-root user | `backend/Dockerfile` (`USER appuser`, uid 10001), frontend `nextjs` | No root in the running container |
| Drop all capabilities | `cap_drop: [ALL]` on backend, worker, scanner, frontend | Removes `CAP_NET_RAW`, `CAP_SYS_ADMIN`, etc. |
| No privilege escalation | `security_opt: [no-new-privileges:true]` | setuid binaries cannot gain privileges |
| Read-only root filesystem | `read_only: true` (base stack) | Prevents tampering with the image; writable scratch is an explicit `tmpfs: /tmp` |
| PIDs limit | `scanner` (256) and resource caps on all services | Blunts fork bombs |
| CPU/memory limits | every service (`deploy.resources.limits`) | Blast-radius control |
| Healthchecks | db, backend, frontend | Failed services are restarted/replaced |
| Explicit entrypoint guard | `backend/entrypoint.sh` | Refuses insecure prod config |

## Network isolation

- `app-net`: bridge network for `frontend`, `backend`, `worker`, `proxy`.
- `db-net`: `internal: true` — **no route to the internet**. `db`, `backend`,
  `worker`, and `scanner` attach here.
- The **scanner attaches only to `db-net`**, so file analysis cannot make outbound
  requests even if a crafted file tried to trigger it.
- Only the `proxy` (production) publishes ports. Development publishes
  `127.0.0.1`-bound ports for local use only.

## Filesystem isolation

- Uploaded files are stored under the `storage` volume, never on the host and
  never inside the image.
- The scanner mounts `storage` **read-only** (`:ro`) — it can read quarantined
  files but cannot write to them.
- Uploaded content is **never executed**. Analysis is static: signatures,
  structure, entropy, double-extension checks, and archive member inspection.
- Archive extraction is bounded (`MAX_ARCHIVE_FILES`, `MAX_ARCHIVE_EXPANSION_RATIO`,
  `MAX_EXTRACT_BYTES`) to resist decompression bombs.

## Secrets

- All secrets come from an untracked `.env` (or `EXTERNAL_DATABASE_URL` for a
  managed database). Nothing secret is baked into images.
- `.env` and `*.joblib` model artifacts are gitignored.
- `check_production_env.py` fails fast when `ENVIRONMENT=production` and:
  `SECRET_KEY` is missing/short/default, `MOCK_PROVIDERS` is enabled, or the
  database uses a default/insecure password. It also warns on empty
  `TOKEN_ENCRYPTION_KEY` and non-secure cookies.
- Logging is redacting by design; tokens/keys are never logged.

## Image hygiene

- Multi-stage builds ship only runtime dependencies (no compilers, no test
  tooling) into the runtime image.
- The ML model is trained in the build stage and copied as a single artifact;
  the training dataset and source are not shipped.
- `.dockerignore` excludes secrets, VCS data, tests, datasets, and local
  artifacts from the build context.

## Operational

- Run migrations as an explicit release step for zero-downtime upgrades.
- Rotate `TOKEN_ENCRYPTION_KEY` with care: rotation invalidates stored OAuth
  tokens (users re-connect).
- Rate limiting is in-memory/process-local; for multiple API replicas enforce
  limits at the proxy or move the limiter to a shared store.
- Back up and regularly **test-restore** both `pgdata` and `storage`
  (see [backup-restore.md](backup-restore.md)).
