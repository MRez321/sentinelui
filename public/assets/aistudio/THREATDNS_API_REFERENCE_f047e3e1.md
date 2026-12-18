# ThreatDNS API Reference — Custom Pi-hole (FTL v6)

**Location:** root of this repo  
**Source of truth:** `threatdns-dev/src/web/` + `threatdns-dev/compose.override.yaml` + `threatdns-dev/.env.example` + `threatdns/scripts/sentinel-flow-check.sh`  
**Status:** deployed custom Pi-hole build (NEXUS_IMAGE `reg.lymagroups.ir/threatdns/threatdns`, `LYMA_VERSION=v0.2.4`)  
**Audience:** coding agents integrating ThreatDNS UI, Threat-Sentinel tunnel, or ip-sentinel proxy

---

## 1. Overview — what ThreatDNS is

ThreatDNS is a customized Pi-hole DNS resolver (image `reg.lymagroups.ir/threatdns/threatdns:v0.2.4`) that answers DNS queries and blocks ads/tracking. The Lyma customization adds:

- **lymaGroups/** — custom Lua Server Pages (`.lp`) + JS + CSS under `src/web/lymaGroups/` for the Threat-Sentinel UI and IP-Sentinel integration.
- **Two server-side proxies** (`sentinel-api-proxy.lp` → Threat-Sentinel API; `sentinel-proxy.lp` → ip-sentinel management API) so the browser never calls backend services directly.
- **Security boundary:** ThreatDNS never calls ThreatDNS (read-only), Threat-Sentinel API never calls ThreatDNS, and ThreatDNS never receives ThreatDNS credentials.

ThreatDNS and ip-sentinel share the `threatdns-net` bridge network. ThreatDNS resolves `ip-sentinel` via Docker DNS at port 8087 (configurable `SENTINEL_PORT`).

---

## 2. Network topology

```
+-------------------+     threatdns-net      +------------------+
|   threatdns       | <====================> |   ip-sentinel    |
|  (Pi-hole FTL)    |      Docker DNS        |   (Go sidecar)   |
|  :53 DNS          |                        |  :8087 HTTP      |
|  :80/:443 web UI  |                        |  /lookup/{ip}    |
+-------------------+                        |  /batch          |
      ^      ^                               |  /management/*   |
      |      |      threatdns-net-dev       +------------------+
      |      |              ^
  host:53  host:80/443      |   compose.override.yaml
      |      |              |
   user    browser          |
                            |
                     +------------------+
                     | threat-sentinel  |
                     |   stack (dev)    |
                     |  threatdns-net   |
                     |  :8000 API       |
                     +------------------+
```

Services on `threatdns-net-dev` (dev overlay, `compose.override.yaml`):
- `threatdns` — hot-reload web admin from `./src/web:/var/www/html/admin:ro`
- `ip-sentinel` — production image `${NEXUS_SENTINEL}:${LYMA_VERSION}`, port `${HOST_SENTINEL_PORT:-8087}:${SENTINEL_PORT}`, data bind `./data-sentinel:/var/lib/ip-sentinel`
- `threat-sentinel-postgres`, `threat-sentinel-dev-init`, `threat-sentinel-engine`, `threat-sentinel-api`, `threat-sentinel-vite` — see Threat-Sentinel API reference

Host port mapping (dev):
- ThreatDNS web UI: port 80/443 → host (see `.env` `PORT_*` / `HOST_*`)
- ip-sentinel: `HOST_SENTINEL_PORT` (default 8087) → `SENTINEL_PORT` (default 8087)
- Threat-Sentinel API: `TS_DEV_API_PORT` (default 18000) → 8000

---

## 3. Authentication model

### ThreatDNS login (Pi-hole FTL)
- Entry point: `header_authenticated.lp` included by every custom `.lp` page
- Sets `FTLCONF_webserver_api_password` env (`PIHOLE_DEV_PASSWORD`, default `dev-app-password` in dev override)
- Sessions are cookie-based; CSRF token available via `meta[name="csrf-token"]` and `mg.request_info.csrf_token` in Lua
- Every custom LP page requires authentication via `header_authenticated.lp`

### Threat-Sentinel session (server-side only, via `sentinel-api-proxy.lp`)
- Configured by `SENTINEL_API_SESSION` env = `user:password`
- Proxy POSTs `/api/v1/auth/login`, caches `ts_session` cookie + `csrf_token` in-process
- Browser never sees `ts_session`; `Set-Cookie` from upstream is stripped
- Writes require `X-CSRF-TOKEN` matching `mg.request_info.csrf_token`

### ip-sentinel management auth (opt-in)
- `SENTINEL_AUTH_TOKEN` env shared between threatdns container and ip-sentinel container
- Empty = management open on local bridge only (dev/private posture)
- When set, `sentinel-proxy.lp` injects `Authorization: Bearer $SENTINEL_AUTH_TOKEN` into curl calls to ip-sentinel
- Token validated against strict charset `[%w%._~%+-]+` before reaching the shell

---

## 4. ThreatDNS endpoints (custom LP pages)

All custom pages live under `/admin/lymaGroups/...` and are served by the Pi-hole webserver (CivetWeb/FTL). Browser reaches them same-origin; all backend calls go through the two Lua proxies.

### 4.1 Threat-Sentinel pages (via `sentinel-api-proxy.lp`)

| Page (LP) | Route | JS | Purpose |
|-----------|-------|-----|---------|
| `sentinel.lp` | `lymaGroups/sentinel/sentinel` | `sentinel.js` | IP-Sentinel client IP listing (from `/network/devices`) + links to detail |
| `sentinel-detail.lp` | `lymaGroups/pages/sentinel-detail?ip=<addr>` | `sentinel-detail.js` | IP enrichment detail (ASN, geo, proxy, reputation) |
| `sentinel-proxy.lp` | `lymaGroups/pages/sentinel-proxy?path=<mgmt-path>` | n/a (proxy) | Server-side proxy to ip-sentinel management API |
| `sentinel-clients.lp` | `lymaGroups/sentinel/sentinel-clients` | `sentinel-clients.js` | Threat-Sentinel client inventory (cursor, chips, detail tabs) |
| `sentinel-queries.lp` | `lymaGroups/sentinel/sentinel-queries` | `sentinel-queries.js` | Threat-Sentinel event query log (pagination, chips, CSV export) |
| `scoring.lp` | `lymaGroups/sentinel/scoring` | `scoring.js` | Threat-Sentinel scoring revisions + live client scores |
| `sentinel-api-proxy.lp` | `lymaGroups/sentinel/sentinel-api-proxy?path=<api-path>` | n/a (proxy) | Server-side proxy to Threat-Sentinel HTTP API |

### 4.2 Threat-DNS management pages

| Page (LP) | Route | Purpose |
|-----------|-------|---------|
| `threat-intelligence.lp` | `lymaGroups/pages/threat-intelligence` | Threat Intelligence management (renamed from Sentinel Settings; `sentinel-settings.lp` redirects via meta refresh to `threat-intelligence`) |
| `sentinel-settings.lp` | `lymaGroups/pages/sentinel-settings` | Redirect (0s meta refresh) to `threat-intelligence` |
| `update.lp` / `update.js` | `lymaGroups/pages/update` | ThreatDNS update page |
| `threat-list-details.lp` / `.js` / `.css` | `lymaGroups/pages/threat-list-details` | Threat list details page |

### 4.3 Proxy contract (both proxies)

```
Browser GET  /admin/lymaGroups/pages/sentinel-proxy?path=/management/lists
Proxy GET    http://ip-sentinel:8087/management/lists
```

- Path allowlist only; everything else → `400 invalid_path`
- Non-GET methods tunneled: `?_m=METHOD&_b=<base64 body>` (CivetWeb only executes Lua for GET/HEAD)
- CSRF: `X-CSRF-TOKEN` must equal `mg.request_info.csrf_token` for state-changing methods
- Body streamed to temp file (`--data-binary @file`), never held in shell string
- `sentinel-proxy.lp`: management responses always HTTP 200 with JSON envelope (CivetWeb replaces 403/404 bodies with HTML error pages)
- `sentinel-api-proxy.lp`: always HTTP 200 with envelope `{"code":N,"data":…,"error":…}`
- `SENTINEL_UPSTREAM` / `SENTINEL_API_UPSTREAM` optional full `http(s)://host[:port]` override

---

## 5. IP-Sentinel lookup contract (via `sentinel-proxy.lp`)

Browser calls:
```
/admin/lymaGroups/pages/sentinel-proxy?path=/lookup/1.2.3.4
/admin/lymaGroups/pages/sentinel-proxy?path=/batch          (POST, tunnelled)
/admin/lymaGroups/pages/sentinel-proxy?path=/health
/admin/lymaGroups/pages/sentinel-proxy?path=/healthz
/admin/lymaGroups/pages/sentinel-proxy?path=/readyz
```

Upstream: `http://ip-sentinel:<SENTINEL_PORT>` (default 8087)

| Upstream endpoint | Method | Purpose |
|-------------------|--------|---------|
| `/health` | GET | Health (status ok + databases) |
| `/healthz` | GET | Liveness (process up) |
| `/readyz` | GET | Readiness (management optional, reported disabled not unhealthy) |
| `/lookup/{ip}` | GET | Full enrichment: ASN + geo + proxy + reputation |
| `/lookup/domain/{domain}` | GET | Domain threat lookup |
| `/batch` | POST | Bulk enrichment, max 500 IPs |
| `/metrics` | GET | Prometheus metrics |
| `/management/*` | GET/POST/PUT/PATCH/DELETE | Managed lists, policy, scoring, classifications, history, backups |

### `/lookup/{ip}` response shape

```json
{
  "ip": "8.8.8.8",
  "asn": {"asn":15169,"organization":"Google LLC","country_iso":"US"},
  "geo": {"country_iso":"US","country_name":"United States","region":"California","city":"Mountain View","isp":"Google LLC","latitude":37.4056,"longitude":-122.0775,"timezone":"America/Los_Angeles"},
  "proxy": {"is_proxy":false,"proxy_type":"","country_code":"","country_name":"","region":"","city":""},
  "reputation": {"matches":[],"risk_score":0.0,"categories":[]}
}
```

Error responses:
- `400 {"error":"invalid ip"}` — malformed IP
- `404 {"error":"no data for ip"}` — private or not in any database

---

## 6. Conventions & invariants

1. **No browser→backend calls.** Threat-Sentinel API and ip-sentinel management are reachable only from server-side Lua proxies. The browser sends ThreatDNS CSRF token only.
2. **No credentials in browser.** `ts_session`, `SENTINEL_API_SESSION`, `SENTINEL_AUTH_TOKEN` never cross to the client. `Set-Cookie` from upstream is stripped by `sentinel-api-proxy.lp`.
3. **Time format:** ISO-8601 UTC with trailing `Z`. Decimal sub-second timestamps preserved.
4. **Cursor pagination:** filter-bound keyset cursors (`next_cursor`); cursor bound to filters → `400 invalid_cursor` if filters differ (Threat-Sentinel events).
5. **Error envelope (Threat-Sentinel via proxy):** `{"error":{"code":"<code>","message":"<message>","request_id":"<uuid>"}}`. Proxy envelope: `{"code":<http_status>,"data":<body|null>,"error":{code,message}}`.
6. **Error codes:** `validation_failed` (422), `invalid_cursor` (400), `invalid_time_range` (400), `revision_conflict` (409), `csrf_denied` (403), `origin_denied` (403), `not_found` (404), `database_unavailable` (503), `request_denied` (401/403).
7. **Rate limits:** `api.requests_per_minute: 120`, `max_page_size: 200` (Threat-Sentinel).
8. **Max 30-day window** for event time ranges; limit 1–200.
9. **Base64 tunnel body:** `mg.base64_decode` appends a trailing NUL byte; proxy strips exactly one NUL before forwarding (ip-sentinel `Go json.Decode` rejects it).
10. **`/management/` prefix is 12 chars** — prefix detection derived from constant length to avoid off-by-one.

---

## 7. How the browser reaches ip-sentinel / Threat-Sentinel

**IP-Sentinel enrichment (per-IP detail):**
1. `sentinel-detail.lp` renders page, includes `sentinel-detail.js`
2. JS calls `SENTINEL_API_BASE + "/lookup/" + ip` where `SENTINEL_API_BASE = "/admin/lymaGroups/pages/sentinel-proxy?path="`
3. `sentinel-proxy.lp` validates path allowlist, strips/tunnels method, forwards via `curl` to `http://ip-sentinel:8087/lookup/<ip>`, injecting `Authorization: Bearer $SENTINEL_AUTH_TOKEN` if set
4. Upstream JSON returned to browser (management path → always 200 + JSON; passthrough path → pass-through status)

**Threat-Sentinel data (clients, events, scoring, lists):**
1. Custom LP page (e.g. `sentinel-clients.lp`) includes `sentinel-api.js`
2. JS calls `window.SENTINEL.fetch(path)` → `sentinel-api-proxy.lp?path=<api-path>`
3. Proxy ensures server-side `ts_session` (login via `SENTINEL_API_SESSION`), adds `Cookie: ts_session=...` and `X-CSRF-Token: ...`, forwards via `curl` to `http://threat-sentinel-api:8000<path>`
4. Returns envelope `{"code":N,"data":…,"error":…}` always HTTP 200

---

## 8. Environment variables (ThreatDNS container, dev override)

| Variable | Default | Meaning |
|----------|---------|---------|
| `PIHOLE_DEV_PASSWORD` | `dev-app-password` | `FTLCONF_webserver_api_password` |
| `FTLCONF_webserver_api_max_sessions` | `64` | Max FTL API sessions |
| `SENTINEL_AUTH_TOKEN` | `` | ip-sentinel management bearer token (shared with ip-sentinel container) |
| `SENTINEL_PORT` | `8087` | ip-sentinel service port |
| `SENTINEL_API_SESSION` | `` | `user:password` for Threat-Sentinel API server-side session |
| `SENTINEL_API_UPSTREAM` | `http://threat-sentinel-api:8000` | Threat-Sentinel API upstream override |
| `SENTINEL_UPSTREAM` | `http://ip-sentinel:8087` | ip-sentinel upstream override |
| `SENTINEL_PROXY_DEBUG` | (unset) | Optional file for per-request proxy trace |

---

## 9. Related documents

- `docs/api/api-reference.md` — full Threat-Sentinel OpenAPI endpoint documentation
- `docs/api/openapi.json` — OpenAPI 3.1.0 spec (64 routes)
- `docs/architecture/pihole-api-reference.md` — ThreatDNS FTL API catalog
- `docs/architecture/threatdns-api.md` — deployed ThreatDNS probe evidence
- `app/config.py` — Threat-Sentinel config (36 approved keys, secret env names)
- `compose.override.yaml` — dev overlay composing ThreatDNS + ip-sentinel + Threat-Sentinel stack
- `.env.example` — production image env template