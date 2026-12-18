# lymaGroups Custom Files Reference

**Purpose:** Custom Lua pages (`.lp`) and JavaScript modules in the ThreatDNS Pi-hole web UI that integrate IP-Sentinel and Threat-Sentinel. These are LYMA CUSTOM extensions layered on top of Pi-hole core, not part of upstream Pi-hole.

**Roots:**
- `/opt/dev/threatdns-dev/src/web/lymaGroups/sentinel/` — Threat-Sentinel feature pages + shared proxy for Threat-Sentinel API
- `/opt/dev/threatdns-dev/src/web/lymaGroups/pages/` — IP-Sentinel feature pages + shared IP-Sentinel proxy

**Deploy target:** `./src/web:/var/www/html/admin:ro` (hot-reload mount in compose overlay)

---

## 1. File Inventory

### `lymaGroups/sentinel/` — Threat-Sentinel feature

| File | Role | Routes via proxy |
|------|------|------------------|
| `sentinel-api-proxy.lp` (575 lines) | Shared server-side proxy to Threat-Sentinel API backend (`threat-sentinel-api:8000`) | All Threat-Sentinel API calls from browser |
| `sentinel-api.js` | JS client wrapping `sentinel-api-proxy.lp` tunnel | N/A (library) |
| `sentinel.css` | Shared styles scoped to `#tsl-view` | N/A |
| `sentinel-clients.lp` + `sentinel-clients.js` | Client listing page | clients API |
| `sentinel-queries.lp` + `sentinel-queries.js` | Query listing page | queries API |
| `sentinel-scoring.lp` + `sentinel-scoring.js` | Scoring rules page | scoring API |
| `sentinel-rules.lp` + `sentinel-rules.js` | Rules management page | rules API |
| `sentinel-lists.lp` + `sentinel-lists.js` | Lists management page | lists API |
| `header_authenticated.lp` (referenced, path TBD) | Auth header include (provided by FTL/Pi-hole core) | N/A |

### `lymaGroups/pages/` — IP-Sentinel feature

| File | Role | Routes via proxy |
|------|------|------------------|
| `sentinel-proxy.lp` (594 lines) | Shared server-side proxy to IP-Sentinel (`ip-sentinel:8087`) | All IP-Sentinel API calls from browser |
| `sentinel.js` (658 lines) | Client IP listing page behavior | `/health`, `/batch`, `/lookup`, `/network/devices`, `/stats/*` |
| `sentinel-detail.js` (625 lines) | IP enrichment detail page behavior | `/lookup/{ip}`, `/network/devices`, `/stats/top_clients` |
| `sentinel.lp` | Client IP listing page (route `lymaGroups/pages/sentinel`) | N/A |
| `sentinel-detail.lp` | IP detail page (route `lymaGroups/pages/sentinel-detail?ip=`) | N/A |
| `sentinel-settings.lp` | Redirect → `threat-intelligence` (renamed page) | N/A |
| `sentinel.css` | shared styles scoped to `#tsl-view` (in sentinel/ dir) | N/A |

### Other pages
- `threat-intelligence.js` / `threat-intelligence.lp` — Threat-Sentinel page (separate feature)

---

## 2. Proxy Pattern (The Core Architecture)

Browser-side cross-origin AJAX to backend ports (8000 Threat-Sentinel API, 8087 IP-Sentinel) is unreliable (CORS/sandbox restrictions). All backend calls go through a same-origin **server-side Lua proxy** running inside the FTL/CivetWeb web server.

```
Browser GET /admin/lymaGroups/pages/sentinel-proxy?path=/lookup/8.8.8.8
    → Lua page shells out to curl
    → curl http://ip-sentinel:8087/lookup/8.8.8.8  (Docker network)
    → JSON back to browser
```

CivetWeb only executes Lua pages for GET/HEAD. Writes (POST/PUT/PATCH/DELETE) are **tunneled** as `GET ?_m=METHOD&_b=<base64(body)>`. The proxy base64-decodes, strips a trailing NUL byte, writes the body to a temp file, and sends it with `curl --data-binary @file`.

### `sentinel-proxy.lp` — IP-Sentinel proxy (594 lines)

**Route:** `lymaGroups/pages/sentinel-proxy?path=<upstream-path>`

**Upstream:** `http://ip-sentinel:<SENTINEL_PORT>` (overridable via `SENTINEL_UPSTREAM` env)

**Path allowlist:** `/health`, `/healthz`, `/readyz`, `/batch`, `/lookup/*`, `/management/*`

**Management-prefix detection:** `#MGMT_PREFIX` (= 12) — off-by-one fix (bug: prefix length check; documented so agents don't "fix" it without understanding).

**Auth:**
- Bearer `Authorization: Bearer $SENTINEL_AUTH_TOKEN` injected on every request when token non-empty
- Empty token = no header sent; management API runs unauthenticated on local bridge only (LYMA CUSTOM change from prior 503 auth_not_configured behavior)
- Token charset: `^[%w%._~%+/-]+$`
- Query-string tokens not supported

**CSRF:** Non-GET requires `X-CSRF-TOKEN` header matching `mg.request_info.csrf_token` (CivetWeb-supplied).

**Body handling:** Non-GET bodies streamed to temp file (`MAX_BODY` = 64 MiB). Temp file cleaned after curl.

**Content type:** From `X-Sentinel-Content-Type` header, default `application/json`.

**Tunneling limits:** `TUNNEL_MAX_ENCODED` = 12000 chars for `_b`.

**NUL-byte strip:** base64-decoded tunneled bodies have trailing NUL stripped (CivetWeb `base64_decode` appends a terminator Go's `json.Decode` rejects).

**Query re-encoding:** Query pairs re-encoded individually with strict `%XX` validation; path charset `^[%w%%%._~:/%-]+$`; `..` rejected.

**Management responses:** Always HTTP 200 (CivetWeb replaces 403/404 bodies with HTML error pages). Real outcome read from JSON envelope (`payload.error.code`). Non-JSON → error envelope; DELETE 204 → `{"status":"no_content"}`; `/export/*` passthrough as `application/zip`.

**Logging:** Debug via `SENTINEL_PROXY_DEBUG` env naming a file + `mg.cry()` on failures only. Failures logged, token values redacted (never logged).

### `sentinel-api-proxy.lp` — Threat-Sentinel API proxy (575 lines)

**Route:** `lymaGroups/sentinel/sentinel-api-proxy?path=<api-path>`

**Upstream:** `http://threat-sentinel-api:8000` (overridable via `SENTINEL_API_PORT` / `SENTINEL_API_UPSTREAM`)

**Allowlist:** `^/api/v1/` and `^/health/(live|ready)$` only.

**Auth model:** Server-side session login to upstream `/api/v1/auth/login`:
- Credentials from `SENTINEL_API_SESSION` env (format `user:password`); charset validated `^[%w%._~!&%%#]+$`
- Step 1: `GET /api/v1/auth/session` → obtains `ts_login_csrf` cookie
- Step 2: `POST /api/v1/auth/login` with `X-Login-CSRF` header + `Origin` → obtains `ts_session` cookie + `csrf_token` body
- Cookie + CSRF cached in-process `sessionState` (loginAt timestamp)
- Forwards `Cookie: ts_session=<...>` and `X-CSRF-Token: <...>` on writes
- Strips `Set-Cookie` from upstream responses (browser never sees upstream session cookie)

**Envelope contract:** `{"code":N,"data":...,"error":{code,message}}`

**Tunneling:** Same `_m`/`_b` base64 pattern; `MAX_TUNNEL` = 14000; NUL-byte strip; temp file buffering; 64 MiB cap (`MAX_BODY`); 502 on curl failure.

**CSRF check on non-GET:** via `X-CSRF-TOKEN` header.

**Query handling:** pairs re-encoded individually; key charset `^[%w_]+$`.

**Exports (`/export`):** base64-encoded as `{"export":true,"content_type":"text/csv","content":"<b64>"}`.

---

## 3. Creation Rules (How to Add New Features)

### Add a new LP page (IP-Sentinel pattern)

1. Create `lymaGroups/pages/<name>.lp`
2. At top: `mg.include('../../scripts/lua/header_authenticated.lp','r')` — path relative to the page file (this Lua include path is provided by FTL/Pi-hole core; actual scripts dir not found under `threatdns-dev` at that relative path)
3. Include `sentinel.css` via `<link rel="stylesheet">`
4. Include page JS via `pi-hole.fileversion()` cache-busting
5. Read IP from query via `GET("ip")` (for detail pages)
6. Add footer via `mg.include('../../scripts/lua/footer.lp','r')`

### Add page JS

1. Create `lymaGroups/pages/<name>.js`
2. `const SENTINEL_API_BASE = "/admin/lymaGroups/pages/sentinel-proxy?path=";`
3. All backend calls: `fetch(SENTINEL_API_BASE + encodeURIComponent("/lookup/..."))`
4. Non-GET: build tunnel URL `?_m=POST&_b=<base64(body)>`, include `X-CSRF-TOKEN` header from page's CSRF token
5. Parse JSON envelope; check `payload.error.code` before trusting HTTP 200

### Add a new proxy (for a different backend)

1. Copy `sentinel-proxy.lp` → new `.lp` under `lymaGroups/pages/` or `lymaGroups/sentinel/`
2. Set `UPSTREAM` env var name + default URL
3. Set `MAX_PATH`, `MAX_BODY`, `TUNNEL_MAX_ENCODED` constants
4. Define path allowlist (regex/prefix match)
5. Implement auth injection (bearer token, session cookie, or none)
6. Implement CSRF check for non-GET (`X-CSRF-TOKEN` vs `mg.request_info.csrf_token`)
7. Implement `_m`/`_b` tunneling with base64 decode + NUL strip + temp file
8. Implement query re-encoding with strict `%XX`
9. Implement response handling: JSON pass-through, non-JSON → error envelope, `/export` passthrough
10. Always return HTTP 200 for management paths so CivetWeb doesn't replace bodies

### How to add a new IP-Sentinel endpoint

1. Add handler in `internal/api/api.go` or `internal/api/mgmt.go`
2. Register route in `Server.Handler()` / `managementMux()`
3. Add path to `sentinel-proxy.lp` allowlist
4. Add JS caller using `SENTINEL_API_BASE`

---

## 4. Invariants (Never Violate)

| Invariant | Enforced where |
|-----------|----------------|
| Path allowlist only — no arbitrary upstream paths | `sentinel-proxy.lp`, `sentinel-api-proxy.lp` |
| No `..` in path | both proxies (path charset excludes `.` sequences) |
| Query pairs re-encoded individually, strict `%XX` | both proxies |
| Non-GET requires `X-CSRF-TOKEN` matching CivetWeb token | both proxies |
| Request bodies streamed to temp file (64 MiB cap), never in shell string | both proxies |
| Every shell-interpolated value validated against strict charset | both proxies |
| NUL byte stripped from base64-decoded tunneled bodies | both proxies |
| Management API responses always HTTP 200; real outcome in JSON envelope | `sentinel-proxy.lp` |
| Token values never logged | proxy debug logs redact |
| Empty `SENTINEL_AUTH_TOKEN` = no Authorization header, not 503 | `sentinel-proxy.lp` |
| `SENTINEL_DATA_DIR` unset = management API disabled, lookups still work | ip-sentinel main.go |
| `/export/*` served as `application/zip` passthrough | both proxies |
| All scripts executable in git (LF only) | `.gitattributes`, CI |

---

## 5. How-To for Coding Agents

### Debug a proxy failure
1. Check `docker compose logs threatdns` for `[LYMA PROXY]` / `mg.cry` lines
2. Set `SENTINEL_PROXY_DEBUG=/tmp/proxy.log` and tail it
3. Probe from inside threatdns container: `curl http://ip-sentinel:8087/health`
4. Verify path is on the allowlist and matches charset

### Add a new LP page + JS + proxy route
1. Create the LP page with `header_authenticated.lp` include, `sentinel.css`, page JS
2. Create page JS with `SENTINEL_API_BASE` and fetch calls through the proxy
3. If a new backend is needed, create a new proxy `.lp` (see rules above)
4. Add the proxy path to the allowlist
5. Wire the page into navigation / settings redirects

### Change proxy auth behavior
- IP-Sentinel: modify `bearerToken()` in `sentinel-proxy.lp`; token charset `^[%w%._~%+/-]+$`
- Threat-Sentinel: modify `ensureSession()` / `doLogin()` in `sentinel-api-proxy.lp`; credentials charset `^[%w%._~!&%%#]+$`
- Never log token values

---

## 6. Connections

| From → To | Path | Protocol | Auth |
|-----------|------|----------|------|
| Browser → threatdns | `/admin/lymaGroups/pages/sentinel-proxy?path=...` | HTTP same-origin | ThreatDNS session + CSRF token |
| threatdns (proxy) → ip-sentinel | `http://ip-sentinel:<SENTINEL_PORT>/...` | HTTP Docker network | `Authorization: Bearer SENTINEL_AUTH_TOKEN` (optional) |
| threatdns (proxy) → threat-sentinel-api | `http://threat-sentinel-api:8000/...` | HTTP Docker network | server-side `ts_session` cookie + CSRF |
| Browser → ip-sentinel direct | `http://<host>:HOST_SENTINEL_PORT/...` | HTTP published port | none (manual/ops only) |
