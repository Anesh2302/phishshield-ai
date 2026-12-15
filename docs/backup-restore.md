# Backup & restore

PhishShield AI keeps all state in two Docker named volumes:

| Volume | Contents |
| --- | --- |
| `pgdata` | PostgreSQL 16 data (tenants, users, scans, jobs, alerts, …) |
| `storage` | Uploaded/quarantined files and evidence (`/data/uploads`, `/data/quarantine`, `/data/evidence`) |

Back up **both** — the database alone is not a complete backup because file
contents live on the `storage` volume.

The commands below assume the production stack; add
`-f docker-compose.yml -f docker-compose.prod.yml` to each `docker compose`
invocation, or define a shell alias:

```bash
alias dps='docker compose -f docker-compose.yml -f docker-compose.prod.yml'
```

## Database backup

```bash
mkdir -p backups
dps exec -T db pg_dump -U phishshield -Fc phishshield > "backups/db_$(date +%F_%H%M).dump"
```

`-Fc` produces a compressed custom-format dump suitable for `pg_restore`.
For a plain SQL dump, drop `-Fc`.

## Storage backup

```bash
docker run --rm \
  -v phishshield-ai_storage:/data:ro \
  -v "$PWD/backups":/backup \
  alpine tar czf "/backup/storage_$(date +%F_%H%M).tar.gz" -C /data .
```

Confirm the exact volume name with `docker volume ls` (Compose prefixes it with
the project name, `phishshield-ai_`).

## Restore

> Restoring overwrites current data. Stop the app first and take a fresh backup
> of the current state if you may need it.

```bash
dps down            # stop app + worker + scanner (keeps volumes)
```

### Database

```bash
# start only the database
dps up -d db

# restore (custom format). --clean drops existing objects first.
dps exec -T db pg_restore -U phishshield -d phishshield --clean --if-exists \
  < backups/db_YYYY-MM-DD_HHMM.dump

# or, for a plain SQL dump:
# dps exec -T db psql -U phishshield -d phishshield < backups/db_YYYY-MM-DD.sql
```

### Storage

```bash
docker run --rm \
  -v phishshield-ai_storage:/data \
  -v "$PWD/backups":/backup \
  alpine sh -c "rm -rf /data/* && tar xzf /backup/storage_YYYY-MM-DD_HHMM.tar.gz -C /data"
```

### Restart

```bash
dps up -d
dps ps
```

The backend runs `alembic upgrade head` on start, so a backup taken from an older
schema is migrated forward automatically.

## Verify a restore

1. `dps ps` — all services healthy.
2. `curl -fsS https://<DOMAIN>/api/v1/readiness`.
3. Log in and confirm recent scans/alerts are present.
4. Confirm a known quarantined file downloads via the API (admin role).

## Scheduling

Run the two backup commands from cron/systemd on the host, and copy artifacts
off-host (object storage, another machine). Test a restore periodically — an
untested backup is not a backup.
