# Lymagroups Custom Files Reference — ThreatDNS Custom Pi-hole UI

**Location:** root of this repo  
**Source:** `threatdns-dev/src/web/lymaGroups/` (custom Lua Server Pages + JS + CSS under the Pi-hole admin tree)  
**Status:** deployed custom files (served via `./src/web:/var/www/html/admin:ro` in `compose.override.yaml`)  
**Audience:** coding agents adding new pages, proxies, or assets under `lymaGroups/`

---

## 1. What lymagroups/ is

`lymaGroups/` is the Lyma customization layer inside the ThreatDNS (custom Pi-hole) web admin. It lives at:

```
threatdns-dev/src/web/lymaGroups/
```

Every file here is served same-origin by the Pi-hole webserver (CivetWeb/FTL) at `/admin/lymaGroups/...`. The browser can reach these pages directly (they are the ThreatDNS admin UI itself), but the **backend services they call** (Threat-Sentinel API, ip-sentinel management) are reachable only through **server-side Lua proxies** — the browser never calls `http://threat-sentinel-api:8000` or `http://ip-sentinel:8087` directly.

### Directory layout

```
lymaGroups/
├── sentinel/                          # Threat-Sentinel custom pages + shared assets
│   ├── sentinel-api.js                # Threat-Sentinel API fetch helper (tunnel via sentinel-api-proxy.lp)
│   ├── sentinel-api-proxy.lp          # Lua server-side proxy → Threat-Sentinel HTTP API (:8000)
│   ├── sentinel.css                   # shared card/table/badge styles for #tsl-view pages
│   ├── scoring.js                     # Scoring page behavior (revisions, client scores)
│   ├── scoring.lp                     # Scoring page markup
│   ├── sentinel-clients.js            # Clients page behavior (cursor, chips, detail tabs)
│   ├── sentinel-clients.lp            # Clients page markup
│   ├── sentinel-queries.js            # Query Log page behavior (pagination, chips, CSV export)
│   └── sentinel-queries.lp            # Query Log page markup
├── pages/                             # IP-Sentinel + management pages
│   ├── sentinel.lp                    # IP-Sentinel client IP listing (from /network/devices)
│   ├── sentinel.js                    # client listing + threat score batch (/batch via proxy)
│   ├── sentinel-detail.lp             # IP enrichment detail (?ip=<addr>)
│   ├── sentinel-detail.js             # ASN/geo/proxy/reputation rendering + query stats
│   ├── sentinel-proxy.lp              # Lua server-side proxy → ip-sentinel management API (:8087)
│   ├── sentinel-settings.lp           # redirect (0s meta refresh) → threat-intelligence
│   ├── threat-intelligence.lp         # Threat Intelligence management page
│   ├── threat-intelligence.js         # Threat Intelligence page behavior
│   ├── threat-list-details.lp         # threat list details markup
│   ├── threat-list-details.js         # threat list details behavior
│   ├── threat-list-details.css        # threat list details styles
│   ├── update.lp                      # ThreatDNS update page
│   └── update.js                      # update page behavior
├── lyma-theme.css                     # theme CSS
├── lyma.css                           # base Lyma CSS
├── lyma.js                            # shared Lyma JS (footer.lp loads it)
└── scripts/lua/                       # shared Lua includes (header, footer, utils)
```

---

## 2. Page catalog (all custom `.lp` pages)

| LP file | Route (under `/admin/lymaGroups/`) | JS companion | Purpose |
|---------|-----------------------------------|--------------|---------|
| `sentinel.lp` | `pages/sentinel` | `sentinel.js` | IP-Sentinel client IP listing (Pi-hole `/network/devices`) + links to detail page |
| `sentinel-detail.lp` | `pages/sentinel-detail?ip=<addr>` | `sentinel-detail.js` | IP enrichment detail: ASN, geo, proxy, reputation, query stats |
| `sentinel-proxy.lp` | `pages/sentinel-proxy?path=<mgmt-path>` | (proxy only) | Server-side proxy → ip-sentinel management API (`http://ip-sentinel:8087`) |
| `sentinel-settings.lp` | `pages/sentinel-settings` | — | Redirect (meta refresh 0s) to `threat-intelligence` |
| `threat-intelligence.lp` | `pages/threat-intelligence` | `threat-intelligence.js` | Threat Intelligence management (renamed from Sentinel Settings) |
| `update.lp` | `pages/update` | `update.js` | ThreatDNS update page |
| `threat-list-details.lp` | `pages/threat-list-details` | `threat-list-details.js` | Threat list details |
| `scoring.lp` | `sentinel/scoring` | `scoring.js` | Threat-Sentinel scoring revisions + live client scores |
| `sentinel-clients.lp` | `sentinel/sentinel-clients` | `sentinel-clients.js` | Threat-Sentinel client inventory (cursor, chips, detail tabs) |
| `sentinel-queries.lp` | `sentinel/sentinel-queries` | `sentinel-queries.js` | Threat-Sentinel event query log (pagination, chips, CSV export) |
| `sentinel-api-proxy.lp` | `sentinel/sentinel-api-proxy?path=<api-path>` | (proxy only) | Server-side proxy → Threat-Sentinel HTTP API (`http://threat-sentinel-api:8000`) |

---

## 3. The two server-side proxies (critical)

### 3.1 `sentinel-proxy.lp` → ip-sentinel

**Route:** `/admin/lymaGroups/pages/sentinel-proxy?path=<upstream-path>`

Forwards to `http://ip-sentinel:<SENTINEL_PORT>` (default 8087) over `threatdns-net`.

**Allowed upstream paths:** `/health`, `/healthz`, `/readyz`, `/batch`, `/lookup/*`, `/management/*`

**Write tunneling:** CivetWeb only executes Lua pages for GET/HEAD. POST/PUT/PATCH/DELETE are tunneled inside GET as `?_m=METHOD&_b=<base64 body>`. The proxy:
- Validates `X-CSRF-TOKEN` == `mg.request_info.csrf_token` for state-changing methods
- Streams request body to a temp file (`--data-binary @file`), never in shell string
- Injects `Authorization: Bearer $SENTINEL_AUTH_TOKEN` if token set (validated against `[%w%._~%+-]+`)
- Management responses always HTTP 200 + JSON (CivetWeb replaces 403/404 bodies with HTML error pages)
- Strips exactly one trailing NUL from `mg.base64_decode` output (Go `json.Decode` rejects it)

**Browser call example:**
```js
$.ajax({
  url: "/admin/lymaGroups/pages/sentinel-proxy?path=" + encodeURIComponent("/lookup/8.8.8.8"),
  type: "GET",
  dataType: "json",
});
```

### 3.2 `sentinel-api-proxy.lp` → Threat-Sentinel API

**Route:** `/admin/lymaGroups/sentinel/sentinel-api-proxy?path=<api-path>`

Forwards to `http://threat-sentinel-api:8000` (or `SENTINEL_API_UPSTREAM` / `SENTINEL_API_PORT` env override).

**Allowed upstream paths:** `^/api/v1/` and `/health/(live|ready)$` — everything else → `400 invalid_path`

**Auth (server-side only):**
- Logs in via `POST /api/v1/auth/login` using `SENTINEL_API_SESSION` (`user:password` env)
- Caches `ts_session` cookie + `csrf_token` in-process (`sessionState`)
- Forwards `Cookie: ts_session=...` and `X-CSRF-Token: ...` on every call
- Strips `Set-Cookie` from upstream so browser never sees `ts_session`

**Write tunneling:** same `?_m=METHOD&_b=<base64 body>` pattern. Returns envelope always HTTP 200:
```json
{"code":<http_status>,"data":<body|null>,"error":{"code":...,"message":...}}
```

**Browser call example:**
```js
window.SENTINEL.fetch("/api/v1/clients", {method:"GET"});
// → GET /admin/lymaGroups/sentinel/sentinel-api-proxy?path=/api/v1/clients
```

---

## 4. Core shared assets

### 4.1 `sentinel-api.js` (Threat-Sentinel fetch helper)

Loaded by all Threat-Sentinel LP pages (`scoring.lp`, `sentinel-clients.lp`, `sentinel-queries.lp`).

```js
window.SENTINEL.API = webhome + "lymaGroups/sentinel/sentinel-api-proxy?path=";
window.SENTINEL.fetch(path, opts)   // GET by default; writes tunneled ?_m=&_b=
window.SENTINEL.endpoints           // endpoint builder map (health, events, clients, rules, scoring, lists, alerts, feeds, threatIntel, domains, settings)
window.SENTINEL.unwrap(envelope)    // returns envelope.data or throws {code,message,status}
window.SENTINEL.toast(msg, kind)    // Bootstrap notify
window.SENTINEL.error(msg)          // toast danger + console.error
window.SENTINEL.formatTime(iso)     // ISO-8601 UTC → locale string
window.SENTINEL.escapeHtml(text)    // XSS escape
```

Key rule: **all Threat-Sentinel calls go through `sentinel-api-proxy.lp`**. The browser never calls `:8000` directly.

### 4.2 `sentinel.css` (shared styles)

Scoped to `#tsl-view`. Provides:
- Page header, filter bar, pill-shaped action buttons (`.sentinel-btn-primary/-success/-danger/-warning/-info/-ghost`)
- Cards (`.sentinel-card`, `.sentinel-card-header`, `.sentinel-card-body`)
- Tables (`.sentinel-table`, `.sentinel-table-wrapper`)
- Badges (`.sentinel-badge`, `.sentinel-badge-success/-danger/-warning/-info/-secondary`)
- Field grid (`.sentinel-field-grid`, `dt`/`dd`)
- Loading/empty states (`.sentinel-loading`, `.sentinel-empty`)
- Pagination (`.sentinel-pagination`)

### 4.3 `lyma.js`, `lyma.css`, `lyma-theme.css`

Shared Lyma design-system CSS/JS loaded by `header.lp` / `footer.lp` includes.

---

## 5. How each page works (behavior summary)

### 5.1 `sentinel.lp` + `sentinel.js` — IP-Sentinel client listing

- Fetches Pi-hole `/stats/summary` (active clients) and `/network/devices` (device IPs)
- Renders client IPs in a DataTable with accepted/rejected query counts (`/stats/top_clients` + `?blocked=true`)
- Each IP links to `sentinel-detail.lp?ip=<addr>` or queries page `?client_ip=<ip>`
- `checkSentinelHealth()` polls `sentinel-proxy?path=/health` → status badge (online/degraded/offline)
- `loadSentinelClientQueryStats()` batch-looks up threat scores via `POST /batch` (tunnelled, 250 IPs per batch) through `sentinel-proxy.lp`

### 5.2 `sentinel-detail.lp` + `sentinel-detail.js` — IP enrichment detail

- Route: `?ip=<address>` (read via `GET("ip")` from `header.lp`)
- Calls `sentinel-proxy?path=/lookup/<ip>` → ip-sentinel `/lookup/{ip}`
- Renders: ASN/BGP card, Geolocation card, Proxy/VPN card (pill Yes/No), Threat Intelligence card (risk badge 0.0–1.0 + match list)
- `sentinelRiskLabel(score)`: ≥0.8 Critical, ≥0.5 High, ≥0.2 Low, else Clean
- All values escaped via `sentinelEscapeHtml()`; intentional HTML only for proxy pill badge

### 5.3 `sentinel-proxy.lp` — ip-sentinel management proxy

Strict path allowlist; CSRF for writes; tunnel writes; bearer token injection; always-200-JSON for management responses. See section 3.1.

### 5.4 `scoring.lp` + `scoring.js` — Threat-Sentinel scoring

- `GET /api/v1/scoring/revisions` — list revisions
- `POST /api/v1/scoring/revisions` — create revision (family weights total must equal 1000)
- `PATCH /api/v1/scoring/revisions/{id}` — update
- `DELETE /api/v1/scoring/revisions/{id}` — delete
- `POST` activate revision (`/api/v1/scoring/revisions/{id}/activate`)
- `GET /api/v1/clients` — live client scores
- `GET /api/v1/clients/{id}/risk` — per-client risk breakdown
- All via `sentinel-api-proxy.lp` tunnel; family weights validated client-side before submit

### 5.5 `sentinel-clients.lp` + `sentinel-clients.js` — Threat-Sentinel clients

- Cursor-based client inventory (`GET /api/v1/clients?cursor&limit`)
- Filters: hostname, client IP, score band, alert state, last_seen range
- Load-more pagination; detail panel with tabs: Summary / Risk / Metrics / Alerts / Domains / Timeline
- Sub-resources: `clientRisk`, `clientMetrics`, `clientAlerts`, `clientDomains`, `clientTimeline`, `clientSummary`

### 5.6 `sentinel-queries.lp` + `sentinel-queries.js` — Threat-Sentinel query log

- `GET /api/v1/events` — cursor-based event list
- Filters: domain, client, type, status, risk_min, sort, direction, from, to
- Page cache for Prev/Next navigation; ≤30-day window validation client-side
- Filter chips with remove buttons; CSV export via tunnelled GET
- Time inputs `YYYY/MM/DD HH:mm` → ISO-8601 UTC via `toISO()`

---

## 6. Conventions & invariants (coding agents MUST follow)

1. **No browser→backend calls.** Threat-Sentinel API (`:8000`) and ip-sentinel management (`:8087`) are reachable only from server-side Lua proxies. The browser sends ThreatDNS CSRF token only.
2. **No credentials in browser.** `ts_session`, `SENTINEL_API_SESSION`, `SENTINEL_AUTH_TOKEN` never cross to the client. `Set-Cookie` from upstream is stripped by `sentinel-api-proxy.lp`.
3. **All writes tunneled as GET.** CivetWeb executes Lua only for GET/HEAD. Use `?_m=METHOD&_b=<base64 body>` for POST/PUT/PATCH/DELETE.
4. **CSRF token required for writes.** `X-CSRF-TOKEN` header must equal `mg.request_info.csrf_token` (from `meta[name="csrf-token"]`).
5. **Base64 tunnel body:** `mg.base64_decode` appends one trailing NUL byte; proxy strips exactly one NUL before forwarding. When creating new tunnels, account for this.
6. **`/management/` prefix is 12 characters.** Prefix detection must derive from constant length (off-by-one fix already applied in `sentinel-proxy.lp`).
7. **Management responses always HTTP 200 + JSON.** CivetWeb replaces 403/404 bodies with HTML error pages; upstream status travels in the JSON envelope.
8. **Time format:** ISO-8601 UTC with trailing `Z`. Client-side `toISO()` converts `YYYY/MM/DD HH:mm` inputs.
9. **Max 30-day window** for event time ranges (enforced client-side in `sentinel-queries.js`).
10. **XSS escaping:** Use `window.SENTINEL.escapeHtml()` (Threat-Sentinel pages) or `sentinelEscapeHtml()` (IP-Sentinel pages) for all user-controlled values inserted into the DOM.
11. **No bundler, no TypeScript.** Plain jQuery + vanilla JS. Register new scripts via `pihole.fileversion('...')` in the `.lp` file.
12. **Path validation:** All user-controlled values reaching `curl` command lines are validated against narrow character sets before interpolation. Never put raw user input in a shell command.

---

## 7. How to create a new LP page

### Step 1 — Create the `.lp` file

```lua
<? --[[
*  ThreatDNS — <Page Title>
*  One-line description.
*
*  LYMA CUSTOM START: <feature>
*  File:      lymaGroups/<group>/<page>.lp
*  Route:     lymaGroups/<group>/<page>
*  JS:        lymaGroups/<group>/<page>.js
--]]
?>

<? mg.include('../../scripts/lua/header_authenticated.lp','r') ?>
<link rel="stylesheet" href="<?=pihole.fileversion('lymaGroups/<group>/<page>.css')?>">

<div id="<page>-view" class="tsl-view">
    <!-- page content -->
</div>

<script src="<?=pihole.fileversion('lymaGroups/<group>/<page>.js')?>"></script>

<? mg.include('../../scripts/lua/footer.lp','r') ?>
```

Key points:
- Always include `header_authenticated.lp` (ThreatDNS login gate)
- Use `pihole.fileversion('...')` for cache-busting on CSS/JS assets
- Guard JS with `if (!document.getElementById("<id>")) return;`

### Step 2 — Create the `.js` file

```js
/* ============================================================
 * <page>.js — <description>
 *
 * Loaded only on lymaGroups/<group>/<page>.lp.
 * Depends on: jQuery (header_authenticated.lp), sentinel-api.js (if Threat-Sentinel).
 * ============================================================ */

"use strict";

(function () {
  // Guard: only run on this page.
  if (!document.getElementById("<id>")) return;

  /* ---------- Init ---------- */
  $(document).ready(function () { … });

})();
```

### Step 3 — If calling Threat-Sentinel API

Use `window.SENTINEL.fetch(path, opts)` from `sentinel-api.js`:

```js
// GET
var data = await window.SENTINEL.fetch("/api/v1/clients");

// POST (tunneled automatically)
await window.SENTINEL.fetch("/api/v1/scoring/revisions", {
  method: "POST",
  body: {version: 2, weights: {malware: 400, phishing: 300, c2: 200, ads: 100}}
});
```

### Step 4 — If calling ip-sentinel management API

Use `sentinel-proxy.lp`:

```js
$.ajax({
  url: "/admin/lymaGroups/pages/sentinel-proxy?path=" + encodeURIComponent("/management/lists"),
  type: "GET",
  dataType: "json",
  beforeSend: function(xhr) {
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) xhr.setRequestHeader("X-CSRF-TOKEN", meta.getAttribute("content"));
  },
});
```

For writes, tunnel via `?_m=POST&_b=<base64>` (handled by `sentinel-proxy.lp` if you build a fetch wrapper similar to `sentinel-api.js`).

### Step 5 — Register CSS/JS

Add `<link>` and `<script>` tags in the `.lp` file using `pihole.fileversion()`. No build step — files are served directly from the working tree (dev) or image (prod).

---

## 8. How to create a new proxy

If you need a new server-side tunnel to a backend service, follow the `sentinel-proxy.lp` / `sentinel-api-proxy.lp` pattern:

```lua
<? --[[
*  <proxy-name>.lp — server-side proxy to <backend>
*  Route: lymaGroups/<group>/<proxy-name>.lp?path=<upstream-path>
--]]
?>

<?
-- 1. Resolve upstream from env (with fallback)
local UPSTREAM = os.getenv("BACKEND_URL") or "http://<service>:<port>"

-- 2. Validate path allowlist (narrow charset, no "..", length cap)
local proxyPath = mg.url_decode(getParam("path") or "")
if not proxyPath:match("^/allowed/prefix/") then
    sendError(400, "invalid_path", "Proxy path not allowed")
    return
end

-- 3. Tunnel method: _m + _b (base64 body)
-- 4. CSRF: X-CSRF-TOKEN == mg.request_info.csrf_token for writes
-- 5. Stream body to temp file; curl --data-binary @file
-- 6. Inject Authorization: Bearer $TOKEN if set (validate charset first)
-- 7. Return JSON envelope (always 200 for management, or pass-through for health)
?>
```

**Security rules for new proxies:**
- Validate every value interpolated into the curl command line against a narrow charset
- Never log bearer tokens (use `REDACTED_TOKEN` substitute)
- Cap tunnel body size (12 KB base64 for FTL's 16 KiB request head; 64 MiB for direct body)
- Strip exactly one trailing NUL from `mg.base64_decode` output
- Management responses → always HTTP 200 + JSON

---

## 9. Environment variables relevant to lymagroups

| Variable | Default | Meaning |
|----------|---------|---------|
| `SENTINEL_AUTH_TOKEN` | `` | ip-sentinel management bearer token |
| `SENTINEL_PORT` | `8087` | ip-sentinel service port |
| `SENTINEL_API_SESSION` | `` | `user:password` for Threat-Sentinel server-side session |
| `SENTINEL_API_UPSTREAM` | `http://threat-sentinel-api:8000` | Threat-Sentinel API upstream |
| `SENTINEL_UPSTREAM` | `http://ip-sentinel:8087` | ip-sentinel upstream |
| `PIHOLE_DEV_PASSWORD` | `dev-app-password` | FTL webserver API password (dev) |
| `SENTINEL_PROXY_DEBUG` | (unset) | Optional file for per-request proxy trace |

---

## 10. Related documents

- `THREATDNS_API_REFERENCE.md` — ThreatDNS custom Pi-hole + proxies
- `IP_SENTINEL_API_REFERENCE.md` — ip-sentinel enrichment + management API
- `compose.override.yaml` — dev overlay (ThreatDNS web admin mounted from `./src/web`)
- `.env.example` — env template
- `docs/api/api-reference.md` — Threat-Sentinel OpenAPI endpoint documentation