# IP-Sentinel Service Reference

**Purpose:** Go-based DNS enrichment sidecar service. Provides ASN/BGP routing, geolocation, proxy/VPN/Tor detection, and threat-intelligence reputation data for client IPs via HTTP API. Consumed by ThreatDNS (Pi-hole) through a server-side Lua proxy.

**Source:** `/opt/dev/threatdns-dev/src/ip-sentinel/`
**Image:** `reg.lymagroups.ir/threatdns/ip-sentinel` (`NEXUS_SENTINEL` env), tag `LYMA_VERSION`

---

## 1. Service Overview

| Property | Value |
|----------|-------|
| Container name | `IP-Sentinel` (prod), `IP-Sentinel-Dev` (dev compose override) |
| Service name in compose | `ip-sentinel` |
| Listen address / port | `LISTEN_ADDR` default `:8087`; `SENTINEL_PORT` (both default `8087`) |
| Internal URL from threatdns | `http://ip-sentinel:<SENTINEL_PORT>` |
| Host port mapping | `HOST_SENTINEL_PORT:SENTINEL_PORT` |
| Network | `threatdns-net` (prod), `threatdns-net-dev` (dev) |
| User | `nobody` (uid 65534) |
| Healthcheck | `wget -qO- http://127.0.0.1:<SENTINEL_PORT>/healthz` |
| Restart policy | `unless-stopped` |
| Persistent state | `/var/lib/ip-sentinel` → bind mount `./data-sentinel` (host), chowned `65534:65534` |
| Read-only data | `/data/*` baked into image at build time |
| Exported symbol | Binary: `/usr/local/bin/ip-sentinel` |

### Build-time data bundles (read-only, never written at runtime)

| Path in image | Source | Size | Purpose |
|---------------|--------|------|---------|
| `/data/mmdb/GeoLite2-ASN.mmdb` | `vendors/mmdb/` | — | ASN / BGP origin lookup |
| `/data/mmdb/GeoLite2-City.mmdb` | `vendors/mmdb/` | 49 MB | City / ISP / lat-lon geolocation |
| `/data/ip2location/DB3.BIN` | `vendors/ip2location/` | — | IP2Location DB3 (primary geo source) |
| `/data/ip2proxy/IP2PROXY-LITE-PX4.BIN` | `vendors/ip2proxy/` | 595 MB | Proxy/VPN/Tor detection |
| `/data/threatintel/*` | `vendors/threatintel/` | ~6 MB | 14 FireHOL blocklists + IPsum + ThreatFox |

---

## 2. Entry Point — `cmd/sentinel/main.go`

Opens all data layers in order, starts HTTP server, handles graceful shutdown on SIGINT/SIGTERM (15s timeout).

**Initialization order (fatal on failure):**
1. `asn.Open(ASN_DB_PATH)` — MaxMind ASN DB
2. `geo.Open(DB3_DB_PATH, CITY_DB_PATH)` — IP2Location DB3 + MaxMind City fallback
3. `proxy.Open(PROXY_DB_PATH)` — IP2Proxy PX4 BIN
4. `reputation.Open(THREAT_INTEL_DIR)` — blocklist directory
5. Management API setup: `SENTINEL_DATA_DIR` and optional `SENTINEL_AUTH_TOKEN`

**Environment variables:**

| Variable | Default | Required | Meaning |
|----------|---------|----------|---------|
| `LISTEN_ADDR` | `:8087` | No | HTTP listen address |
| `SENTINEL_PORT` | `8087` | No | Container listen port (also used by proxy) |
| `ASN_DB_PATH` | `/data/mmdb/GeoLite2-ASN.mmdb` | No | ASN MMDB path |
| `DB3_DB_PATH` | `/data/ip2location/DB3.BIN` | No | IP2Location DB3 path |
| `CITY_DB_PATH` | `/data/mmdb/GeoLite2-City.mmdb` | No | MaxMind City fallback |
| `PROXY_DB_PATH` | `/data/ip2proxy/IP2PROXY-LITE-PX4.BIN` | No | IP2Proxy BIN path |
| `THREAT_INTEL_DIR` | `/data/threatintel` | No | Blocklist directory |
| `SENTINEL_DATA_DIR` | `/var/lib/ip-sentinel` | No | Managed state dir; unset = management API disabled |
| `SENTINEL_AUTH_TOKEN` | `` (empty) | No | Bearer token for management API; empty = unauthenticated on local bridge only |
| `TZ` | `Asia/Tehran` | No | Timezone |

**Startup banner:** `[SENTINEL BOOT] management=<state> auth=<state>` — logs whether management is enabled and whether a token is configured (token value never printed).

---

## 3. HTTP API

All endpoints serve JSON unless noted. Base URL: `http://ip-sentinel:8087`.

### 3.1 Public Enrichment Endpoints

#### GET /health

Liveness + data-layer readiness.

**Response (200):**
```json
{
  "status": "ok",
  "databases": {
    "asn": true,
    "geo": true,
    "proxy": true,
    "reputation": true
  },
  "uptime": "2h15m32s"
}
```

Returns 200 only if all four data layers loaded successfully. Used by compose healthcheck.

#### GET /healthz

Plain liveness: `{"status": "ok"}`. Process is up. Used by compose healthcheck (`/healthz`).

#### GET /readyz

Readiness: process is up and can do useful work. Management API reported as disabled (not unhealthy) when `SENTINEL_DATA_DIR` unset.

#### GET /lookup/{ip}

Full enrichment for a single IPv4 or IPv6 address.

**Query params:**
| Param | Default | Description |
|-------|---------|-------------|
| `fields` | `all` | Comma-separated subset: `asn,geo,proxy,reputation` |

**Response (200):**
```json
{
  "ip": "8.8.8.8",
  "asn": { "asn": 15169, "organization": "Google LLC", "country_iso": "US" },
  "geo": {
    "country_iso": "US", "country_name": "United States",
    "region": "California", "city": "Mountain View",
    "isp": "Google LLC", "latitude": 37.4056, "longitude": -122.0775,
    "timezone": "America/Los_Angeles"
  },
  "proxy": { "is_proxy": false, "proxy_type": "", ... },
  "reputation": { "matches": [], "risk_score": 0.0, "categories": [] }
}
```

**Errors:**
| Status | Body | Cause |
|--------|------|-------|
| 400 | `{"error":"invalid ip"}` | Malformed IP |
| 404 | `{"error":"no data for ip"}` | Private IP or not in any database |

#### POST /batch

Bulk enrichment. Max 500 IPs per request.

**Request:** `["8.8.8.8", "1.1.1.1", ...]`

**Response (200):**
```json
{
  "results": [ { ... full lookup object ... } ],
  "errors": [ { "ip": "invalid", "error": "invalid ip address" } ]
}
```

#### GET /metrics

Prometheus-format metrics:
```
# HELP threatdns_lookup_total Total lookups by result category
# TYPE threatdns_lookup_total counter
threatdns_lookup_total{category="clean"} 12345
threatdns_lookup_total{category="proxy"} 456
```

### 3.2 Management API — `/management/*`

Authenticated control plane for lists, policy, scoring, history, backups. **Opt-in:** enabled only when `SENTINEL_DATA_DIR` is set. Token auth via `SENTINEL_AUTH_TOKEN` (empty = open on local bridge only).

**Public endpoints (no auth):** `/management/status`, `/management/capabilities`.

All management responses return HTTP 200 (even on error) because CivetWeb replaces 403/404 bodies with HTML error pages. The real outcome is read from the JSON envelope (`payload.error.code`), not the HTTP status.

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/management/status` | GET | Operational summary |
| `/management/status/detail` | GET | Full manager status |
| `/management/capabilities` | GET | Static capability data |
| `/management/lists` | GET | List summaries |
| `/management/lists` | POST | Create list |
| `/management/lists/{id}` | GET/PATCH/DELETE | Get / update / delete list |
| `/management/lists/{id}/indicators` | GET | List indicators |
| `/management/lists/{id}/indicators` | POST/PATCH/DELETE | Add / replace / remove indicators |
| `/management/lists/{id}/evaluate` | POST | Recompute dynamic-list membership |
| `/management/lists/{id}/enabled` | PATCH | Toggle participation |
| `/management/indicators/search` | GET | Search indicator membership |
| `/management/import/preview` | POST | Parse upload without committing |
| `/management/import/commit` | POST | Commit parsed import |
| `/management/export/all` | GET | ZIP export of all managed state |
| `/management/export/list/{id}` | GET | ZIP export of one list |
| `/management/backups` | GET/POST | List / create backups |
| `/management/backups/{name}` | POST/DELETE | Restore / prune backups |
| `/management/policy` | GET | Policy overview |
| `/management/policy/active` | GET | Active policy snapshot |
| `/management/policy/draft` | GET | Draft policy |
| `/management/policy/draft` | POST | Save draft |
| `/management/policy/validate` | POST | Validate candidate policy |
| `/management/policy/activate` | POST | Activate draft |
| `/management/policy/rollback` | POST | Rollback to prev-active |
| `/management/policy/archive` | GET | Activation history |
| `/management/policy/scoring` | POST | Set scoring config |
| `/management/policy/rules` | GET/POST/PATCH/DELETE | CRUD rules on draft |
| `/management/classifications` | GET | Manual classifications |
| `/management/classifications` | POST/DELETE | Set / delete manual classification |
| `/management/inspect` | POST | Full inspection of one indicator |
| `/management/inspect/query` | GET | Inspection query |
| `/management/history` | GET | Audit events |
| `/management/history/{id}` | GET | One audit event |

---

## 4. Internal Packages

### `internal/asn` — `asn.go`

ASN/BGP lookup from MaxMind GeoLite2-ASN.mmdb via `oschwald/maxminddb-golang/v2`.

| Field | Type |
|-------|------|
| `ASN` | uint32 |
| `Organization` | string |
| `CountryISO` | string |

Private/loopback/link-local/unspecified IPs return `ASN: 0, Organization: "Local Network", CountryISO: "LOCAL"`. Not-found returns empty result (no error).

### `internal/geo` — `geo.go`

Geolocation: IP2Location DB3 (primary) + MaxMind GeoLite2-City (fallback for missing fields).

| Field | Type |
|-------|------|
| CountryISO / CountryName / Region / City | string |
| ISP / Domain / Zipcode / UsageType | string |
| Latitude / Longitude / Elevation | float |
| TimeZone | string |
| Source | `"ip2location" \| "maxmind" \| "local"` |

### `internal/proxy` — `proxy.go`

VPN/proxy/Tor detection from IP2PROXY-LITE-PX4.BIN via `ip2location/ip2proxy-go` (mmap'd, ~700 MB virtual).

| Field | Type |
|-------|------|
| `IsProxy` | bool |
| `ProxyType` | string (PUB/TOR/VPN/WEB/MAIL/DCH/SES/CMS/RBO/RES) |
| `CountryCode` / `CountryName` / `Region` / `City` | string |
| `ISP` / `Threat` / `UsageType` / `LastSeen` | string |

`is_proxy` true when value is "1" or "2". `IsTor()` / `IsVPN()` helpers check proxy_type.

### `internal/reputation` — `reputation.go`

Threat-intel blocklist matching from plain-text files (stdlib only). Loads `*.ipset`, `*.netset`, `ipsum.txt`, `threatfox_ips.txt` from `THREAT_INTEL_DIR`.

**Risk weights by category:**
| Category | Weight |
|----------|--------|
| tor / c2 | 0.95 |
| malware | 0.90 |
| proxy / socks | 0.85 |
| brute_force | 0.70 |
| abuse | 0.60 |
| spam | 0.50 |
| drop (Spamhaus) | 1.0 |
| ipsum | 0.30 + 0.1 per count tier |
| threatfox | 0.95 |

Risk formula: `risk = 1 - Π(1 - weight * decay)`, decay=0.9 per additional match.

**Vendored lists:** tor_exits, socks_proxy, et_tor, dm_tor, c2_tracker, bruteforceblocker, abuseipdb_30d, cybercure, cleantalk_30d, stopforumspam, spamhaus_drop, dshield_30d, myip, vxvault, ipsum.txt, threatfox_ips.txt.

### `internal/indicator` — `indicator.go`

Type system: IPv4, IPv6, CIDRIPv4, CIDRIPv6, Domain, URL, HashSHA256, HashSHA1, HashMD5. Parse/normalize/validate. `CanonicalKey()` = `type:value`. `Digest()` = SHA-256 for dedup.

### `internal/match` — `index.go`

In-memory immutable index over managed indicators only (bundled feeds stay in `reputation`). Matchable types: exact IPs, CIDR containment, exact/subdomain domains, exact URLs, exact hashes. Atomic snapshot swap.

### `internal/policy` — `policy.go`, `engine.go`, `score.go`

Deterministic rule engine. Rules evaluated by ascending Priority, then ascending ID. Terminal rule stops later rules on that path. Evidence collected before rules, never removed.

**Scoring model:** evidence grouped by category (max weight/reliability collapsed), `effective = categoryWeight * sourceReliability`, `risk01 = 1 - Π(1 - effective*0.9)`, confidence over distinct categories, severity from configured bands.

**Severity ranks:** none=0, info=1, low=2, medium=3, high=4, critical=5. Manual classification wins over automatic.

### `internal/store` — file-based persistent state

Atomic writes: temp file → fsync → fsync → rename → chmod 0640. Full state rebuildable from disk.

**Layout under `SENTINEL_DATA_DIR`:**
```
schema.json
lists/<id>.json
policy/active.json | draft.json | prev-active.json | archive/<ts>.json
history/events.jsonl
backups/<name>.zip
tmp/
```

### `internal/manager` — orchestration

Serializes mutations with `writeMu`; read-only snapshots guarded by `stateMu`. Owns lists, index, policy activation, imports/exports, backups, audit history, manual classifications, inspection.

### `internal/web` — embedded UI

`ui.html` embedded via Go `embed`, served at `/`. Single-page IP/domain enrichment search form. Zero external assets.

---

## 5. How the Browser Reaches It (Proxy Pattern)

Pi-hole admin users never call ip-sentinel directly from the browser (cross-origin, different port). All calls go through:

**`/admin/lymaGroups/pages/sentinel-proxy?path=<upstream-path>`**

This Lua page runs inside the `threatdns` container (FTL/CivetWeb), shells out to `curl`, forwards to `http://ip-sentinel:<SENTINEL_PORT>`, injects `Authorization: Bearer $SENTINEL_AUTH_TOKEN` when set.

**Security properties:**
- Path allowlist: `/health`, `/healthz`, `/readyz`, `/batch`, `/lookup/*`, `/management/*`
- Non-GET requires `X-CSRF-TOKEN` matching `mg.request_info.csrf_token`
- Request bodies streamed to temp file (64 MiB cap), never held in shell string
- Every shell-interpolated value validated against strict charset
- `/management/*` always answers HTTP 200 so CivetWeb doesn't replace JSON bodies with error pages; real outcome read from JSON envelope
- NUL byte stripped from base64-decoded tunneled bodies (CivetWeb base64_decode appends a terminator Go's json.Decode rejects)
- `SENTINEL_PROXY_DEBUG` env names a file for full request tracing; `mg.cry()` reserved for failures

**Write tunneling:** CivetWeb only executes Lua pages for GET/HEAD. POST/PUT/PATCH/DELETE are tunneled as `GET ?_m=METHOD&_b=<base64 body>`. The proxy decodes, strips the trailing NUL, writes to temp file, sends with `curl --data-binary @file`.

---

## 6. Connections

| From → To | Path | Protocol | Auth |
|-----------|------|----------|------|
| Browser → threatdns | `/admin/lymaGroups/pages/sentinel-proxy?path=...` | HTTP (same origin) | ThreatDNS session + CSRF token |
| threatdns (proxy) → ip-sentinel | `http://ip-sentinel:<SENTINEL_PORT>/...` | HTTP (Docker network) | `Authorization: Bearer SENTINEL_AUTH_TOKEN` (optional) |
| ip-sentinel → disk | `/data/*`, `/var/lib/ip-sentinel/*` | local filesystem | none |
| Browser → ip-sentinel (direct, manual only) | `http://<host>:HOST_SENTINEL_PORT/...` | HTTP (published port) | none |

**Edge cases:**
- `SENTINEL_AUTH_TOKEN` empty: management API runs unauthenticated on local bridge only; proxy does not send Authorization header
- `SENTINEL_DATA_DIR` unset: management API disabled; lookups (`/lookup`, `/batch`, `/health*`) keep working
- Upstream non-2xx on `/management/*`: still HTTP 200 with JSON error envelope (`upstream_empty`, `upstream_non_json`)
- Upstream unreachable: proxy returns 502 `upstream_unavailable`
- Non-JSON upstream body: converted to standard error envelope with `http_status` and `body_preview`
- `/export/*` responses: served as `application/zip` passthrough

---

## 7. How-To for Coding Agents

### Add a new enrichment endpoint
1. Add handler in `internal/api/api.go` (or `mgmt.go` for management)
2. Register route in `Server.Handler()` / `managementMux()`
3. Add path to proxy allowlist in `sentinel-proxy.lp` if browser-accessible
4. Add JS caller in `sentinel.js` / `sentinel-detail.js` using `SENTINEL_API_BASE`

### Add a new management endpoint
1. Add handler func in `internal/api/mgmt.go`
2. Register in `managementMux()`
3. Add store method in `internal/store/` if it persists data
4. Add manager method in `internal/manager/` if it orchestrates

### Change a data source path
1. Update env var default in `cmd/sentinel/main.go`
2. Update `Dockerfile` COPY/RUN for build-time data
3. Update compose env mapping if needed

### Debug a "backend unreachable" report
1. `docker compose logs ip-sentinel` — look for `[SENTINEL BOOT]` line (management state, auth state)
2. `docker compose logs threatdns` — look for `[LYMA PROXY]` lines in webserver.log
3. Set `SENTINEL_PROXY_DEBUG=/tmp/proxy.log` and tail it
4. Probe from inside threatdns: `scripts/sentinel-flow-check.sh`

### Never do
- Never log `SENTINEL_AUTH_TOKEN` or `SENTINEL_API_SESSION` values (redacted in proxy logs)
- Never assume management API is enabled; check `SENTINEL_DATA_DIR`
- Never put credentials in query strings; `bearerToken()` rejects them
- Never modify `/data/*` at runtime (read-only image layer)