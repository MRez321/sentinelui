# ThreatDNS Production Reference

**Purpose:** Production deployment repository for ThreatDNS — a custom Pi-hole v6 DNS sinkhole service. Contains all deployment automation, configuration management, update/rollback machinery, and infrastructure-as-code for running ThreatDNS on production Linux servers. Container images are built in `threatdns-dev` and pushed to the LYMA Nexus registry; this repo does not build images.

**Repo:** `/opt/dev/threatdns/` | **Production deploy path:** `/opt/threatdns` (on LYMA-Node-01, 10.20.20.11)

---

## 1. Repository Layout

```
threatdns/
├── compose.yml                 # YES — ships to servers — Docker Compose stack
├── release.env                 # YES — ships — release-owned pins (replaced on update)
├── .env.example                # YES — ships — template for per-install .env
├── .env                        # NO  (gitignored) — per-install, created by install.sh
├── nginx/                      # YES — ships — nginx.conf, templates/, njs/updater.js
│   ├── nginx.conf
│   ├── templates/threatdns.conf.template
│   ├── threat-sentinel-ui.conf
│   └── njs/updater.js
├── systemd/                    # YES — ships — timer/path/system units
├── scripts/                    # YES — ships — all operational commands
│   ├── install.sh | deploy.sh | backup.sh | rollback.sh | update.sh
│   ├── compose.sh | api-check.sh | uninstall.sh
│   └── lib/ — common.sh | backup_lib.sh | rollback_lib.sh | update_lib.sh
├── ci/                         # NO — CI-only (build-release, publish-release, deploy-test, run-tests-remote, release.conf)
├── docs/                       # NO — docs only
├── dev/                        # NO — tests (run_tests.sh, api_test.mjs, doctor.sh)
├── .gitlab-ci.yml
├── README.md | AGENTS.md | TESTING.md | UI-CONTRACT.md
├── .gitignore                  # YES — ignores .env, data-*, backups/, run/, .agents/, graphify-out/
├── .gitattributes              # YES — export-ignore for non-shipped files, LF only
```

**File permissions:** All `scripts/*.sh` and `ci/*.sh` must be executable in git (`git update-index --chmod=+x`). Windows drops the bit; the build refuses a release without it.

**Line endings:** LF only (`.gitattributes` enforced).

---

## 2. Services & Networks

| Service | Image | Container name | Ports (host) | Networks | Healthcheck |
|---------|-------|----------------|--------------|----------|-------------|
| `threatdns` | `${NEXUS_IMAGE}:${LYMA_VERSION}` | `ThreatDNS` | `HOST_DNS_PORT:53` TCP+UDP, `HOST_WEB_PORT:80` | `threatdns-net` | `dig @127.0.0.1 pi.hole`, interval 10s, start 60s |
| `ip-sentinel` | `${NEXUS_SENTINEL}:${LYMA_VERSION}` | `IP-Sentinel` | `HOST_SENTINEL_PORT:SENTINEL_PORT` | `threatdns-net` | `wget -qO- http://127.0.0.1:<SENTINEL_PORT>/healthz`, interval 30s, start 10s |
| `threatdns-nginx` | `${NEXUS_NGINX}:${NGINX_VERSION}` | `NginX-ThreatDNS` | `NGINX_PORT:80` | `threatdns-net` | none |

Default dev ports: `HOST_DNS_PORT=53`, `HOST_WEB_PORT=1367`, `NGINX_PORT=8090`, `HOST_SENTINEL_PORT=8087`, `SENTINEL_PORT=8087`.

**Service communication:**
- Browser → nginx (port 8090) → threatdns:80 (HTTP)
- threatdns (FTL/Lua) → ip-sentinel:8087 via Docker network `threatdns-net`, through `sentinel-proxy.lp`
- nginx njs → reads `run/` (ro), writes trigger files to `run/request/`
- threatdns mounts `run/` ro and `run/request/` rw

---

## 3. Configuration: `release.env` vs `.env`

### Dual-file strategy

| File | Owner | Updated by | Purpose |
|------|-------|------------|---------|
| `release.env` | Release | CI / `update.sh` | Image names, tags, release repo URL. Replaced entirely on every update. |
| `.env` | Per-install | `install.sh` once; `update.sh` adds new keys only | Ports, passwords, domain, timezone, channel. Never overwritten. |

### `.env` (per-install)

Format rules (validated): `KEY=VALUE`, `#` comments only, no inline comments, no spaces around `=`, values containing `$` or spaces must be `'single quotes'`, LF only. Registry credentials not stored here — `install.sh` does one-time `docker login` into root's `~/.docker/config.json`.

Keys (non-secret names only):

| Key | Default | Meaning |
|-----|---------|---------|
| `HOST_DNS_PORT` | `53` | Published DNS port |
| `HOST_WEB_PORT` | `1367` | Pi-hole web UI port (bound 127.0.0.1) |
| `NGINX_PORT` | `8090` | Public nginx port |
| `NGINX_DOMAIN` | `_` | nginx server_name |
| `SENTINEL_PORT` | `8089` | IP-Sentinel container port |
| `HOST_SENTINEL_PORT` | `8089` | IP-Sentinel host port |
| `SENTINEL_AUTH_TOKEN` | `` | IP-Sentinel management bearer token (empty = disabled/open local) |
| `THREATDNS_PASSWORD` | `ChangeMe` | Pi-hole admin password (refused unless `--allow-default-password`) |
| `TZ` | `Asia/Tehran` | Timezone |
| `DNS_LISTENING_MODE` | `ALL` | Pi-hole listening mode |
| `UPDATE_CHANNEL` | `stable` | Release channel: stable / candidate |
| `COMPOSE_PROFILES` | `threat-sentinel` | Opt-in Threat-Sentinel services |

Threat-Sentinel opt-in keys (set only when `COMPOSE_PROFILES=threat-sentinel`):
`TS_UI_PORT=8000`, `TS_DB_OWNER_PASSWORD`, `TS_MIGRATOR_DB_PASSWORD`, `TS_ENGINE_DB_PASSWORD`, `TS_API_DB_PASSWORD`, `TS_THREATDNS_APP_PASSWORD`, `TS_LOCAL_ADMIN_PASSWORD`, `TS_SOURCE_ID`, `TS_SOURCE_EPOCH`, `TS_INTERNAL_CIDRS` — all generated per-install, never overwritten.

### `release.env` (release-owned)

```bash
NEXUS_IMAGE=reg.lymagroups.ir/threatdns/threatdns
NEXUS_SENTINEL=reg.lymagroups.ir/threatdns/ip-sentinel
NEXUS_NGINX=reg.lymagroups.ir/threatdns/nginx
LYMA_VERSION=v0.2.4
NGINX_VERSION=1.27-alpine
RELEASE_REPO_URL=https://repo.lymagroups.ir/repository/lyma-raw-hosted/threatdns/
```

Never edit by hand on a client server — replaced on every update.

### Tunable env vars

| Variable | Default | Meaning |
|----------|---------|---------|
| `TD_HEALTH_TIMEOUT` | `180s` | Max wait for containers healthy |
| `TD_KEEP_SCHEDULED` | `7` | Scheduled backups retained |
| `TD_KEEP_PRE` | `3` | Pre-change backups retained |
| `TD_KEEP_MANUAL` | `5` | Manual backups retained |
| `TD_KEEP_ROLLED_BACK` | `2` | Rolled-back snapshots retained |
| `TD_API_UID` | `101` | UID for nginx worker (request dir ownership) |

---

## 4. Server Folder Layout (`/opt/threatdns`)

```
/opt/threatdns/
├── compose.yml | release.env | .env | .env.example
├── nginx/          # replaced wholesale on update
├── scripts/        # replaced wholesale on update
├── systemd/        # replaced wholesale on update
├── data-threatdns/ # Pi-hole persistent (never touched by updates)
├── data-sentinel/  # IP-Sentinel state (chowned 65534:65534)
├── data-threat-sentinel/ # Threat-Sentinel PG data (chowned 999:999, opt-in)
├── backups/        # timestamped snapshots
│   ├── <ts>-<label>/
│   │   ├── files/ | data/ | data-sentinel/ | data-threat-sentinel/
│   │   ├── backup.meta | .complete
│   └── rolled-back/<ts>/{data,files}/  # newest 2 kept
├── run/            # state (root-owned, readable by UI container)
│   ├── status.json | update-check.json | installed.json | threatdns.log
│   ├── request/    # ONLY place UI may write trigger files
│   ├── last-good/  # last VERIFIED deployment files (root-only)
│   ├── rollback-target | update-in-progress | threatdns.lock
```

---

## 5. Operational Scripts

All resolve root dynamically via `TD_ROOT` from `BASH_SOURCE`; work at any path.

### Exit codes

| Code | Constant | Meaning |
|------|----------|---------|
| 0 | `EX_OK` | Success |
| 1 | `EX_FAIL` | Failed, nothing changed |
| 2 | `EX_USAGE` | Wrong usage |
| 3 | `EX_PRECONDITION` | Precondition failed |
| 4 | `EX_LOCKED` | Another operation running |
| 5 | `EX_ROLLED_BACK` | Update failed, previous version restored |
| 6 | `EX_CRITICAL` | Critical, human intervention required |

### `install.sh` — first installation

`install.sh --env-file prepared.env --nexus-user USER [--no-start] [--allow-default-password]`

Flow:
1. Prereq check: `docker`, `docker compose` v2, `curl`, `tar`, `gzip`
2. Env: `--env-file` copied to `.env` (mode 600); else `.env` missing → copy from `.env.example`, exit 3 (edit, re-run). Validates format; refuses `THREATDNS_PASSWORD=ChangeMe` without `--allow-default-password`
3. Folders: `data-threatdns/`, `backups/`, `run/`, `run/request/`
4. Docker login: one-time `docker login $NEXUS_REGISTRY` (interactive or `--nexus-password-stdin`), stored in root's `~/.docker/config.json`
5. Systemd units installed to `/etc/systemd/system/` with escaped path instance names (`threatdns-backup@opt-threatdns.timer`)
6. Initial deploy via `deploy.sh` (unless `--no-start`)

### `deploy.sh` — apply what's on disk

`deploy.sh [--yes] [--backup NAME]`

5 steps:
| Step | Action | Failure behavior |
|------|--------|------------------|
| 1 | Validate config, compose, free ports | Exit 1/3, nothing changed |
| 2 | Pull images (retries 3×, 10s delay); `nginx -t` | Exit 1/3, nothing changed |
| 3 | Backup (`pre-deploy` or `--backup`) | Exit 1, nothing changed |
| 4 | Apply: `docker compose up -d --wait --pull never` | Auto-rollback → exit 5 |
| 5 | Verify: DNS `dig pi.hole` + published ports | Auto-rollback → exit 5 |

Options: `--yes` skip confirmation; `--backup NAME` use existing backup as rollback target.

### `backup.sh [label]` — create backup

| Label | Source | Retention |
|-------|--------|-----------|
| `scheduled` | nightly systemd timer | `TD_KEEP_SCHEDULED` (7) |
| `pre-deploy` / `pre-update` | deploy/update | `TD_KEEP_PRE` (3) |
| `manual-*` | human invocation | `TD_KEEP_MANUAL` (5) |
| (unknown) | any | never auto-deleted |

Structure: built atomically in `.partial-<random>`, renamed when complete. Files source: ALWAYS `run/last-good/` (verified state). Data: SQLite online backup API inside container (falls back to `cp`, marks `CONSISTENCY=best-effort`). Includes `pihole-teleporter.json`. Retention never deletes rollback target or folders without `.complete`.

### `rollback.sh [--list|--latest|--no-data|NAME]`

Restores release files + data from backup; stops leftover compose from killed deploy; restarts old version; verifies; preserves replaced state in `backups/rolled-back/<timestamp>/` (newest 2 kept).

### `update.sh` — check/apply releases

`--check` (read-only, no lock) — fetches channel manifest, compares versions, writes `run/update-check.json`. Exit: 0=current, 10=available, 11=blocked, 1=failed.

`--apply` (7 stages, locked):
| Stage | Action | System touched? |
|-------|--------|-----------------|
| 1 | Fetch manifest, resolve target version | No |
| 2 | Download bundle, verify SHA-256 | No |
| 3 | Safe extract (no `..`/abs/symlinks/hardlinks/devices/pipes), validate required files, `bash -n` scripts | No |
| 4 | Merge `.env.example` defaults into `.env` (existing values unchanged), `nginx -t`, pull images | No |
| 5 | Backup (`pre-update`) | No |
| 6 | Atomic file swap, run new `deploy.sh --yes --backup` | YES (restart) |
| 7 | Install systemd units, refresh check | No |

`.env` merging: new keys added with defaults; existing values never changed; added keys logged.

Version skip: client installs latest channel version (may skip). `MIN_FROM_VERSION` (in `ci/release.conf`) blocks clients below it → exit 11 `update_blocked`.

Channels: `stable` (production, manual), `candidate` (test server, CI auto-deploys). Release folders immutable; channel manifests are overwritable pointers.

### `compose.sh` — safe docker compose wrapper

`compose.sh ps|logs -f threatdns|up -d|down|...` → `docker compose --env-file .env --env-file release.env "$@"`. Bare `docker compose` misses `release.env` variables → blank image names.

### `api-check.sh [--apply]`

Exercises update API through nginx: login required, method guards, header guards, status/check/log endpoints. `--apply` presses "Update now" if update exists.

### `uninstall.sh [--purge]`

Stops/removes containers + network, removes systemd units. `--purge` also removes `data-threatdns/`, `backups/`, `run/`, `data-sentinel/`.

---

## 6. Nginx + njs Update API

`threatdns-nginx` runs nginx with njs module:
- `nginx.conf` + `templates/threatdns.conf.template` (envsubst for `NGINX_DOMAIN`)
- `njs/updater.js` — update API at `/threatdns-api/update/*`
- Reads `run/` ro; writes trigger files to `run/request/` (only place UI may write)
- Reverse-proxies HTTP to `threatdns` container port 80
- `validate_nginx_config()` runs `nginx -t` in throw-away container during deploy/update (release refused before any change if invalid)

---

## 7. Systemd Automation

Units installed to `/etc/systemd/system/` with escaped path instance names (e.g., `threatdns-backup@opt-threatdns.timer`). Timer/path units: `threatdns-backup`, `threatdns-update-check`, `threatdns-ui-requests`. Installed units replaced wholesale on update.

---

## 8. Quick Verification Commands

```bash
scripts/update.sh --status          # show JSON status files
tail -f run/threatdns.log           # operation log
scripts/compose.sh ps               # container status
scripts/compose.sh logs threatdns   # Pi-hole logs
scripts/compose.sh logs ip-sentinel # sentinel logs
scripts/compose.sh logs threatdns-nginx # nginx logs
systemctl list-timers 'threatdns-*' # systemd timers
```

---

## 9. Troubleshooting Reference

| Symptom | Likely cause | Fix |
|---------|-------------|-----|
| `run/update-in-progress` exists | killed deploy/update | `rollback.sh`, or remove marker + `deploy.sh` |
| Exit 5 | update failed, rolled back | read log, fix cause, release next patch |
| Exit 6 / `critical` | rollback also failed | `compose down`, `rollback.sh --latest`, manual restore |
| Release server rejected credentials | wrong docker login account / Nexus URL | `docker logout; docker login`; check `RELEASE_REPO_URL` |
| 404 channels/stable/manifest.env | nothing promoted to stable | run promote-stable CI job |
| Required tool missing: curl | curl not installed | `apt-get install -y curl` |
| nginx config fails `nginx -t` | invalid template in release | fix template, release patch |
| Published port doesn't accept TCP | container crashed / firewall / port conflict | `compose ps`, `compose logs`, `ss -tlnp` |
| THREATDNS_PASSWORD=ChangeMe | default password refused | edit `.env`, redeploy |
| No verified deployment recorded | first deploy not verified | normal; next successful deploy creates `last-good` |
| Bare `docker compose` warns unset vars | missing `release.env` | always use `scripts/compose.sh` |

Backup/restore: "Consistency: best-effort" = SQLite online backup API failed, fell back to file copy (may be inconsistent). Retention not working: label unrecognized or `.complete` missing.
