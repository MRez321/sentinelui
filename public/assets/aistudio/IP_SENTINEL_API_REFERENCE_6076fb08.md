# IP Sentinel API Reference — ThreatDNS Enrichment Sidecar

**Location:** root of this repo  
**Source:** `threatdns-dev/src/ip-sentinel/` (Go service) + `threatdns-dev/src/web/lymaGroups/pages/sentinel-proxy.lp` (Lua proxy)  
**Status:** production Go binary (`reg.lymagroups.ir/threatdns/ip-sentinel`, `LYMA_VERSION=v0.2.4`), port 8087  
**Audience:** coding agents integrating ip-sentinel lookup, management API, lists, policy, scoring, classifications, history, backups

---

## 1. Overview — what ip-sentinel is

ip-sentinel is a Go-based enrichment sidecar for ThreatDNS (custom Pi-hole). It provides:

- **Read-only enrichment API** — ASN/BGP, geolocation, VPN/Proxy/Tor detection, threat-intel reputation for client IPs (`/lookup/{ip}`, `/batch`, `/health`, `/healthz`, `/readyz`, `/metrics`)
- **Managed intelligence control plane** — authenticated management API under `/management/*` for lists, policy/rules, scoring, manual classifications, audit history, imports/exports, backups

ThreatDNS calls ip-sentinel internally at `http://ip-sentinel:8087` over the shared `threatdns-net` Docker bridge network. The browser reaches it only through `sentinel-proxy.lp` (same-origin server-side proxy inside the threatdns container).

All data layers are baked into the Docker image — no runtime external network calls. Memory at startup ~830 MB (IP2Proxy PX4 BIN is mmap'd, ~700 MB virtual but not fully resident).

---

## 2. Component map

```
ip-sentinel/
├── cmd/sentinel/main.go              # Entry: opens all DBs, starts HTTP server, graceful shutdown
├── internal/api/
│   ├── api.go                        # HTTP server: /health, /readyz, /lookup/{ip}, /lookup/domain/{domain}, /batch, CORS, embedded web UI
│   ├── mgmt.go                       # Management API: /management/* (lists, policy, scoring, classifications, history, backups, import/export)
│   ├── middleware.go                 # error envelope, request ID, CORS, auth (bearer token opt-in), rate limiting, JSON decode cap
│   ├── cache.go                      # LRU cache for lookups
│   └── logging.go                    # structured request logging
├── internal/manager/
│   ├── manager.go                    # state orchestration, snapshots, status, list discovery
│   ├── lists.go                      # managed list CRUD, dynamic-list validation, indicator search, pagination
│   ├── ops.go                        # import/export, backup/restore, prune, history, manual classifications
│   ├── policy.go                     # draft/save/activate/rollback, rule CRUD, scoring set
│   ├── lookup.go                     # live lookup + ThreatDNS integration shape (score 1-100, label)
│   └── inspect.go                    # full inspection pipeline (evidence → rules → effective)
├── internal/store/
│   ├── store.go                      # atomic JSON store (temp+fsync+rename), schema, paths
│   ├── list.go                       # managed list documents (create/save/update/enable/delete/replace/add/remove indicators)
│   ├── policy.go                     # active/draft/prev-active policy docs, activation (archive prev-active), archive list
│   ├── history.go                    # append-only audit events.jsonl (fsync-before-return)
│   ├── import.go                     # upload parsing (text/CSV/JSON/zip), deduplication, row-error capping
│   ├── archive.go                    # ZIP export/backup, manifest verification, path-traversal rejection, restore
│   └── manual.go                     # manual classification overrides (manual.json), set/delete
├── internal/policy/
│   ├── policy.go                     # Condition/Group/Action/Rule/ScoringConfig/Policy types, validation
│   ├── engine.go                     # deterministic rule evaluation (ascending Priority then ID, terminal stops), manual precedence
│   └── score.go                      # ComputeScore: evidence grouping, category collapse, risk01/confidence01, severity bands
├── internal/match/
│   └── index.go                      # in-memory indicator index (exact/CIDR/subdomain/URL/hash), atomic snapshot swap
├── internal/indicator/
│   └── indicator.go                  # type system (IPv4/IPv6/CIDR/Domain/URL/Hash*), normalization, validation, Capabilities()
├── internal/asn/asn.go               # MaxMind GeoLite2-ASN → ASN + org + country_iso
├── internal/geo/geo.go               # IP2Location DB3 (primary) + MaxMind City (fallback) → country/city/ISP/lat-lon
├── internal/proxy/proxy.go           # IP2Proxy PX4 BIN → is_proxy/proxy_type/country/region/city
├── internal/reputation/reputation.go # plain-text blocklists (ipset/netset/ipsum/threatfox) → matches + risk_score
├── internal/web/ui.html              # embedded single-page IP/domain enrichment search UI
├── internal/match/index_test.go
├── internal/manager/*_test.go
├── internal/policy/*_test.go
├── internal/store/*_test.go
├── internal/indicator/indicator_test.go
├── data/                             # build context: mmdb/, ip2proxy/, threatintel/ (read-only at runtime)
├── Dockerfile
├── .air.toml
├── .dockerignore
├── .gitignore
├── go.mod                            # maxminddb-golang v2.7.0 + ip2proxy-go
├── docs/architecture.md              # this service architecture
├── docs/api-endpoints.md             # endpoint catalog
├── docs/reputation-feature.md        # 14 FireHOL lists + ipsum + threatfox
├── docs/proxy-feature.md             # IP2Proxy PX4 schema + type codes
├── docs/management.md                # full management lifecycle (rule schema, scoring, terminal semantics, activation/rollback)
├── vendors/                          # vendored threat-intel data sources
│   └── threatintel/
└── VENDORS.md
```

---

## 3. Environment variables

| Variable | Default | Meaning |
|----------|---------|---------|
| `LISTEN_ADDR` | `:8087` | HTTP listen address |
| `SENTINEL_PORT` | `8087` | service port (used by compose + proxy resolution) |
| `ASN_DB_PATH` | (baked) | MaxMind GeoLite2-ASN.mmdb path |
| `DB3_DB_PATH` | (baked) | IP2Location DB3 BIN path (primary geo) |
| `CITY_DB_PATH` | (baked) | MaxMind GeoLite2-City.mmdb path (fallback geo) |
| `PROXY_DB_PATH` | (baked) | IP2PROXY-LITE-PX4.BIN path |
| `THREAT_INTEL_DIR` | (baked) | directory of plain-text blocklists |
| `SENTINEL_DATA_DIR` | `/var/lib/ip-sentinel` | writable management state root; unset disables management API |
| `SENTINEL_AUTH_TOKEN` | (unset) | bearer token for management API; empty = open on local bridge |
| `SENTINEL_API_SESSION` | (unset) | `user:password` for Threat-Sentinel server-side session (forwarded by threatdns proxy) |

Bind mount in compose: `./data-sentinel:/var/lib/ip-sentinel`, owned by `65534:65534` (nobody/nogroup).

---

## 4. Read-only enrichment API

Base URL inside Docker: `http://ip-sentinel:8087`  
Host (dev, testing only): `http://localhost:${HOST_SENTINEL_PORT}` (default 8087)

### 4.1 GET /health

Liveness + data-layer status.

```json
{
  "status": "ok",
  "databases": {"asn":true,"geo":true,"proxy":true,"reputation":true},
  "uptime": "2h15m32s"
}
```

### 4.2 GET /healthz

Plain liveness: `{"status":"ok"}` when process is up. Used by the Docker healthcheck (`wget -qO- http://127.0.0.1:8087/healthz`).

### 4.3 GET /readyz

Readiness. Management API reported as disabled, not unhealthy.

### 4.4 GET /metrics

Prometheus-format counters: `threatdns_lookup_total{category="clean|proxy|tor|malware|..."}`.

### 4.5 GET /lookup/{ip}

Full enrichment for a single IPv4/IPv6.

Query: `?fields=asn,geo,proxy,reputation` (default `all`).

Response:
```json
{
  "ip": "8.8.8.8",
  "asn": {"asn":15169,"organization":"Google LLC","country_iso":"US"},
  "geo": {"country_iso":"US","country_name":"United States","region":"California","city":"Mountain View","isp":"Google LLC","latitude":37.4056,"longitude":-122.0775,"timezone":"America/Los_Angeles"},
  "proxy": {"is_proxy":false,"proxy_type":"","country_code":"","country_name":"","region":"","city":""},
  "reputation": {"matches":[{"list":"tor_exits","category":"tor"}],"risk_score":0.95,"categories":["tor"]}
}
```

Errors:
- `400 {"error":"invalid ip"}` — malformed IP
- `404 {"error":"no data for ip"}` — private or not in any database

### 4.6 GET /lookup/domain/{domain}

Domain threat lookup (managed-list + reputation evidence).

### 4.7 POST /batch

Bulk enrichment, max 500 IPs per request.

Request: `["8.8.8.8","1.1.1.1"]`  
Response: `{"results":[...],"errors":[{"ip":"...","error":"..."}]}`

Invalid IPs go to `errors`; valid ones to `results`.

---

## 5. Management API (`/management/*`)

Opt-in: enabled only when `SENTINEL_DATA_DIR` is set. Public endpoints (`/management/status`, `/management/capabilities`) bypass auth so the UI can detect enabled vs unreachable.

Auth: `Authorization: Bearer $SENTINEL_AUTH_TOKEN` (or `X-Sentinel-Token`). Token not supported in query string. Empty token = unauthenticated local-bridge access.

### 5.1 Status & capabilities

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/management/status` | GET | operational summary |
| `/management/status/detail` | GET | full manager Status |
| `/management/capabilities` | GET | static capability data |

### 5.2 Managed lists

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/management/lists` | GET | list summaries (managed + bundled read-only) |
| `/management/lists` | POST | create list (`CreateListRequest`: name, type, category, tags, enabled, rules) |
| `/management/lists/{id}` | GET | get list document |
| `/management/lists/{id}` | PATCH | partial metadata patch (`ListMetaPatch`) |
| `/management/lists/{id}/enable` | POST | toggle enabled |
| `/management/lists/{id}` | DELETE | delete (bundled feeds cannot be deleted) |
| `/management/lists/{id}/indicators` | GET | list indicators |
| `/management/lists/{id}/indicators` | POST | add indicators |
| `/management/lists/{id}/indicators` | PUT | replace indicators |
| `/management/lists/{id}/indicators` | DELETE | remove indicators |
| `/management/lists/{id}/evaluate` | POST | recompute dynamic-list membership |

List ID shape: `^[a-z0-9][a-z0-9_-]{0,63}$` (rejects path escape).

Dynamic-list rule constraint: a dynamic list's rules may reference score/category/static-list membership only — never another dynamic list (prevents cycles; score is computed from static-list membership).

### 5.3 Indicators (type system)

Accepted types: `IPv4`, `IPv6`, `CIDRIPv4`, `CIDRIPv6`, `Domain`, `URL`, `HashSHA256`, `HashSHA1`, `HashMD5`.

- **Acceptance** = data model can store it
- **Validation** = syntactically valid
- **Matching** = matcher knows how to match it (check `Capabilities()`, never assume from acceptance)

Matching is implemented only for `Matchable` types: exact IPs, CIDR containment, exact/subdomain domains, exact URLs, exact hashes.

Canonical key: `<Type>:<Value>` (exact-match types only). Digest = SHA-256 of canonical indicator.

### 5.4 Policy / rules / scoring

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/management/policy` | GET | active policy snapshot |
| `/management/policy/draft` | GET | saved draft (copy of active if none) |
| `/management/policy/draft` | POST | save draft (validate, not active) |
| `/management/policy/activate` | POST | activate draft |
| `/management/policy/rollback` | POST | rollback to prev-active |
| `/management/policy/archive` | GET | immutable activation snapshots, newest first |
| `/management/policy/validate` | POST | validate candidate policy without persisting |
| `/management/policy/scoring` | POST | set scoring config on draft |
| `/management/rules` | POST | create rule in draft |
| `/management/rules/{id}` | PUT | update rule in draft |
| `/management/rules/{id}` | DELETE | remove rule from draft |

Rule evaluation order: ascending `Priority`, then ascending rule ID. Terminal rule stops later rules on that path. Evidence is collected before rules run and never removed.

Scoring model (`ComputeScore`):
- Evidence grouped by category; duplicate feeds in same category collapsed (max weight, max reliability)
- `effective = categoryWeight * sourceReliability`
- `risk01 = 1 - Π(1 - effective*DiminishingFactor)` summed descending effective order; risk = risk01 rounded 0–100
- `confidence01 = 1 - Π(1 - reliability*ConfidenceFactor)` over distinct categories
- Severity from configured risk bands; no evidence → risk 0, confidence 0, severity "none"

Activation safety:
1. validate next policy
2. preserve current active as `prev-active`
3. archive timestamped snapshot of current active
4. atomically replace `active.json`

Failure before step 4 leaves previous active untouched.

### 5.5 Classifications (manual overrides)

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/management/classifications` | GET | list manual classifications |
| `/management/classifications` | POST | set manual classification for an indicator |
| `/management/classifications/{id}` | DELETE | remove manual classification |

Manual state stored separately in `classifications/manual.json`; activating a new policy never erases manual decisions; refreshing automatic data never rewrites manual file. Precedence: manual classification wins; manual decision overrides automatic decision flags; automatic evidence never erased.

### 5.6 Inspection

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/management/inspect` | POST | full inspection pipeline for one indicator (evidence → rules → effective) |
| `/management/inspect/query` | GET | query-shaped inspection |

Result includes `Score` (risk 0–100, confidence, severity), `Evidence`, `Automatic`, `Manual`, `Effective`. Read-only; supports `optPolicy` dry-run.

### 5.7 Import / export

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/management/import/preview` | POST | parse upload, calculate effect (no state change) |
| `/management/import/commit` | POST | validate + apply atomically |
| `/management/export` | GET | export all managed state as ZIP |
| `/management/export/{id}` | GET | export single managed list as ZIP |

Import formats: text (one value per line), CSV, JSON, zip. Rows deduplicated (first occurrence kept). Summary rows capped to prevent flood. Malformed import never partially activates.

### 5.8 Backups

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/management/backups` | GET | list recovery backups, newest first |
| `/management/backups` | POST | create full recovery backup |
| `/management/backups/{name}` | POST | restore backup (validates archive, preserves current state in recovery dir, atomic swap) |
| `/management/backups/prune` | POST | delete oldest beyond keep (operator-called only, never automatic) |

Backup ZIP includes manifest; entries validated against manifest; path traversal/drive letters/backslashes rejected; restore is atomic with rollback to previous state on mid-way failure.

### 5.9 History (audit)

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/management/history` | GET | durable audit events, newest first, paginated |
| `/management/history/{id}` | GET | one audit event by stable id |

Event types: `config.activate`, `config.rollback`, `policy.validate`. Append-only `history/events.jsonl` with fsync-before-return; torn tails skipped on read, never abort.

---

## 6. Data store layout (under `SENTINEL_DATA_DIR`)

```
{root}/
  schema.json            # schema version + creation time
  lists/<list-id>.json   # authoritative managed list documents
  policy/active.json     # active policy snapshot (rules + scoring)
  policy/draft.json      # policy draft being edited
  policy/prev-active.json # last known-good active policy (rollback target)
  policy/archive/<ts>.json # immutable activation history
  history/events.jsonl   # append-only audit log
  classifications/manual.json  # administrator manual overrides
  backups/<name>.zip     # full recovery backups
  tmp/                   # staging for uploads and atomic writes
```

All writes atomic: temp file → fsync → rename → chmod 0640. In-memory index derived from disk, fully rebuildable. Bundled threat-intel data (`THREAT_INTEL_DIR`) is read-only source material, never written by the store.

---

## 7. Conventions & invariants

1. **No runtime external calls** — all Geo/IP/IP2Proxy/threat-intel databases are baked into the image and served from memory/mmap.
2. **IP2Proxy BIN is mmap'd** (~700 MB virtual, resident depends on working set); startup ~2–3 s.
3. **Memory at startup ~830 MB** total (ASN ~20 MB, Geo ~80 MB, Proxy ~700 MB virtual, Reputation ~30 MB).
4. **Management API opt-in** — `SENTINEL_DATA_DIR` unset → lookups work, management disabled (no 503; reported as disabled).
5. **Empty `SENTINEL_AUTH_TOKEN`** = management open on local bridge only (dev/private posture). Set a strong token if port 8087 is exposed or host is shared.
6. **Bearer token never in query string** — `Authorization` or `X-Sentinel-Token` header only.
7. **CSRF** — `X-CSRF-TOKEN` must equal `mg.request_info.csrf_token` for state-changing proxy calls (enforced by `sentinel-proxy.lp`).
8. **Body size cap** — 64 MiB for direct body, 12 KB base64-encoded for tunnelled writes (FTL's 16 KiB request head).
9. **Tunnel body NUL** — `mg.base64_decode` appends one trailing NUL; proxy strips it before forwarding (Go `json.Decode` rejects it).
10. **`/management/` prefix is exactly 12 chars** — prefix detection derived from constant length (off-by-one fix).
11. **Management responses always HTTP 200 + JSON** — CivetWeb replaces 403/404 bodies with HTML error pages; upstream status travels in the JSON envelope.
12. **List IDs validated** against `^[a-z0-9][a-z0-9_-]{0,63}$` before any filesystem use.
13. **Dynamic→dynamic rule references rejected** — prevents evaluation cycles.
14. **Manual classification precedence** — manual overrides automatic; automatic evidence never erased by manual changes.

---

## 8. How ThreatDNS reaches ip-sentinel

```
Browser → /admin/lymaGroups/pages/sentinel-proxy?path=/lookup/1.2.3.4
   → sentinel-proxy.lp (inside threatdns container, CivetWeb/Lua)
   → validates path allowlist, CSRF for writes
   → curl http://ip-sentinel:8087/lookup/1.2.3.4
       (injects Authorization: Bearer $SENTINEL_AUTH_TOKEN if set)
   → ip-sentinel Go API
   → JSON back through proxy → browser
```

Management calls (`/management/lists`, `/management/policy/activate`, etc.) use the same proxy with `?_m=METHOD&_b=<base64>` tunneling for POST/PUT/PATCH/DELETE.

---

## 9. Related documents

- `THREATDNS_API_REFERENCE.md` — ThreatDNS custom Pi-hole + proxies
- `docs/architecture.md` — ip-sentinel architecture (network, memory, components)
- `docs/api-endpoints.md` — ip-sentinel endpoint catalog
- `docs/reputation-feature.md` — 14 FireHOL blocklists + ipsum + threatfox, risk weights
- `docs/proxy-feature.md` — IP2Proxy PX4 schema + proxy type codes
- `docs/management.md` — full management lifecycle
- `compose.override.yaml` — dev overlay (ip-sentinel service definition)
- `.env.example` — env template (`SENTINEL_PORT`, `SENTINEL_AUTH_TOKEN`, `SENTINEL_DATA_DIR`)