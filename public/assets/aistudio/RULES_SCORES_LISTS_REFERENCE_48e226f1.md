# Rules, Scores, Lists & Data Processing — Complete Reference

**Location:** root of this repo  
**Sources:** `threat-sentinel/app/` (Python API/engine) + `threatdns-dev/src/ip-sentinel/internal/` (Go manager/policy/store)  
**Scope:** End-to-end rules/scoring/lists lifecycle — how indicators are observed, matched, scored, classified, and acted upon; how every component is editable/addable  
**Status:** two cooperating services — Threat-Sentinel (Python/FastAPI, PostgreSQL) and ip-sentinel (Go, file-based JSON store)

---

## 1. High-Level Data Flow

```
┌─────────────┐      ┌──────────────────┐      ┌─────────────────┐
│   ThreatDNS │      │   Threat-Sentinel│      │    ip-sentinel  │
│   (Pi-hole) │      │   (Python)       │      │   (Go)          │
│  DNS logs   │─────▶│  Collector       │─────▶│  Lookup /       │
│  queries    │      │  Ingest → DB     │      │  Management     │
└─────────────┘      │  Analysis cycle  │      │  (lists/rules)  │
                     │  → signals       │      │                 │
                     │  → scores        │      └─────────────────┘
                     │  → alerts        │
                     └──────────────────┘
```

Threat-Sentinel observes DNS telemetry from ThreatDNS, evaluates rules against metrics/windows, produces detection signals, computes risk scores per client, and emits alerts. ip-sentinel maintains the managed intelligence layer (lists, rules, policy, scoring) and answers enrichment lookups for ThreatDNS clients via a Lua proxy.

---

## 2. Threat-Sentinel — Rules

### 2.1 Rule Definition Schema

Rule definitions live in `config/dns_rules.yaml` (version 1) and are also administrable through the API at `/api/v1/rules`. Each rule is versioned (`RuleVersion`) with lifecycle states: `draft → active → archived/retired`.

#### `config/dns_rules.yaml` deployed rules

```yaml
version: 1
rules:
  - id: behavioral.burst
    version: 1
    family: behavioral
    window_size: 1m
    cooldown_seconds: 1800
    severity: medium
    conditions:
      minimum_queries_per_minute: 100
      minimum_robust_deviation: 6
      baseline_required: true

  - id: response.nxdomain
    version: 1
    family: dns_response
    window_size: 5m
    cooldown_seconds: 1800
    severity: medium
    conditions:
      minimum_known_replies: 50
      minimum_ratio: 0.8

  - id: dga.lexical
    version: 2
    family: dga
    window_size: 5m
    cooldown_seconds: 1800
    severity: medium
    conditions:
      minimum_candidate_domains: 50
      minimum_label_length: 20
      minimum_entropy: 3.5
      minimum_nxdomain_ratio: 0.8
      minimum_known_replies: 50

  - id: tunnel.subdomains
    version: 2
    family: dns_tunneling
    window_size: 5m
    cooldown_seconds: 1800
    severity: medium
    conditions:
      minimum_distinct_subdomains: 100
      minimum_subdomain_length: 30
      minimum_entropy: 4.0

  - id: beacon.periodic
    version: 2
    family: beaconing
    window_size: 1h
    cooldown_seconds: 1800
    severity: medium
    conditions:
      minimum_hits: 20
      minimum_span_minutes: 30
      minimum_mean_interval_seconds: 10
      maximum_interval_cv: 0.1
      allowlisted_domains: []
```

### 2.2 Top-Level Rule Fields (`app/rules/schemas.py`)

| Field | Type | Constraint | Meaning |
|-------|------|------------|---------|
| `rule_id` | string | `^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$`, 1–128 chars | Stable rule identifier |
| `version` | int | ≥ 1 | Rule definition version (optimistic concurrency via `edit_revision`) |
| `family` | string | must be a registered detector family | Scoring family (e.g. `behavioral`, `dga`, `dns_tunneling`, `beaconing`, `dns_response`, `threat_intelligence`) |
| `window_size` | string | one of `1m, 5m, 15m, 1h, 24h` | Observation window |
| `cooldown_seconds` | int | ≥ 0 | Suppression window after a match |
| `severity` | string | `low`, `medium`, `high` | Rule severity band |
| `conditions` | object | detector-specific | Conditions validated against the detector registry |

### 2.3 Detector Registry (`app/rules/schemas.py`)

Each detector family has a fixed schema with bounded numeric conditions:

| Detector | Family | Conditions (bounds) |
|----------|--------|---------------------|
| `behavioral.burst` | `behavioral` | `minimum_queries_per_minute`, `minimum_robust_deviation`, `baseline_required` |
| `response.nxdomain` | `dns_response` | `minimum_known_replies`, `minimum_ratio` |
| `dga.lexical` | `dga` | `minimum_candidate_domains`, `minimum_label_length`, `minimum_entropy`, `minimum_nxdomain_ratio`, `minimum_known_replies` |
| `tunnel.subdomains` | `dns_tunneling` | `minimum_distinct_subdomains`, `minimum_subdomain_length`, `minimum_entropy` |
| `beacon.periodic` | `beaconing` | `minimum_hits`, `minimum_span_minutes`, `minimum_mean_interval_seconds`, `maximum_interval_cv`, `allowlisted_domains` |

### 2.4 Pattern Engine (`app/rules/pattern_engine.py`)

Advanced rules use bounded RE2-compatible domain patterns.

**Hard limits:**
- `MAX_PATTERN_BYTES = 1024`
- `MAX_ALTERNATION_BRANCHES = 100`
- `MAX_QUANTIFIER_UPPER_BOUND = 1000`
- `MAX_MATCH_SECONDS = 1.0`

**Unsupported constructs** (scan rejects): backreferences, lookaround, atomic groups, possessive quantifiers, Unicode properties, etc.

**Validation:** `validate_pattern(pattern)` → compiles to `re.compile` with anchoring; `match_domain(domain, pattern)` → `MatchResult{matched, evaluated_at}`.

### 2.5 Rule Catalog Lifecycle (`app/rules/catalog.py`)

States: `draft` → `active` → `archived` | `retired`.

Operations (all transactional, optimistic concurrency via `expected_revision` / `edit_revision`):

| Operation | Endpoint | Auth | Description |
|-----------|----------|------|-------------|
| List rules | `GET /api/v1/rules` | any | Paginated rule summaries |
| Create rule | `POST /api/v1/rules` | admin | Validate draft → insert as `draft` |
| Get version | `GET /api/v1/rules/{rule_id}/versions/{version}` | any | Full rule definition + hash |
| List versions | `GET /api/v1/rules/{rule_id}/versions` | any | Paginated version history |
| Update rule | `PATCH /api/v1/rules/{rule_id}/versions/{version}` | admin | New version, `expected_revision` required |
| Activate rule | `POST /api/v1/rules/{rule_id}/versions/{version}/activate` | admin | Transition draft→active |
| Archive rule | `DELETE /api/v1/rules/{rule_id}/versions/{version}` | admin | Transition to archived |
| Retire rule | `POST /.../retire` | admin | Transition to retired |
| Simulate rule | `POST /api/v1/rules/simulate` | admin | Dry-run against stored data, no persistence |
| Rule schemas | `GET /api/v1/rule-schemas` | any | Detector registry + bounds |

**Content hash:** `canonical_definition_hash(definition)` = SHA-256 of canonical JSON (sorted keys, compact separators). Used for change detection and conflict prevention.

**Simulation:** `simulate_rule_window()` evaluates deployed adapters over stored data without persistence — returns `RuleFinding{rule, matched_clients, evidence, new_signals, alert_updates}`.

### 2.6 How Rules Are Evaluated (`app/detection/behavioral.py`)

`evaluate_rules(metrics, rules, baseline_stats)`:
1. Load active rules from `config/dns_rules.yaml` (or override `rules` param)
2. For each rule, extract metric entries by name (e.g. `queries_per_minute`, `robust_deviation`, `nxdomain_ratio`)
3. Convert numeric values via `_number()` (rejects booleans, non-numeric)
4. Compare against rule conditions; emit `RuleFinding{rule, matched_clients, evidence}` per match
5. `analyze_metric_window()` runs rules + IOC matching + scoring, returns `AnalysisResult{findings, new_signals, alert_updates}`

---

## 3. Threat-Sentinel — Scoring

### 3.1 Scoring Configuration (`config/scoring.yaml`)

```yaml
version: 1
family_weights:
  threat_intelligence: 250
  dns_tunneling: 200
  dga: 150
  beaconing: 150
  behavioral: 100
  dns_response: 75
  domain_reputation: 75
decay_half_life_seconds: 3600
alert_threshold: 250
high_priority_threshold: 400
review_threshold: 600
urgent_review_threshold: 800
minimum_independent_families_for_high_confidence: 2
```

**Validation** (`app/scoring/config.py`):
- Exact key set required (no unknown/missing fields)
- `family_weights`: non-empty dict, string keys, positive int values
- `decay_half_life_seconds`: 60–31,536,000 seconds
- Thresholds: integers, `alert < high_priority < review < urgent_review`
- `minimum_independent_families_for_high_confidence ≥ 2`

### 3.2 Scoring Calculation (`app/scoring/calculator.py`)

**Pure deterministic function:** `calculate_score(signals, config, evaluated_at, available_families)` → `ScoreResult`

**SignalInput:**
```python
@dataclass(frozen=True)
class SignalInput:
    family: str              # scoring family
    strength: float          # 0.0–1.0 signal strength
    window_end: datetime     # timezone-aware UTC
    independence_key: str    # same key = same observation, deduped for confidence
    confidence: str          # low | medium | high
    evidence: dict           # raw evidence
    rule_id: str | None
    rule_version: int | None
```

**ScoreResult:**
```python
@dataclass(frozen=True)
class ScoreResult:
    score: int                  # 0–1000 composite risk
    confidence: str             # low | medium | high
    confidence_reasons: tuple[str, ...]
    contributions: dict[str, dict]  # per-family breakdown
    available_families: tuple[str, ...]
    algorithm_version: str
```

**Algorithm:**
1. Signals filtered by `evaluated_at` minus decay window (half-life from config)
2. **Risk score:** sum of `strength * family_weight` across supported families, decayed by age (`2^(-age/half_life)`), capped at 1000
3. **Confidence:** `high` if any signal has `confidence=high` OR ≥ `minimum_independent_families_for_high_confidence` independent families with `medium+` confidence; `medium` if one adequately supported family; `low` otherwise
4. **Confidence reasons:** human-readable explanation per confidence tier

### 3.3 Risk Levels (`app/scoring/persistence.py`)

`_risk_level(score, config)`:
- ≥ `urgent_review_threshold` (800) → `urgent_review`
- ≥ `review_threshold` (600) → `review`
- ≥ `high_priority_threshold` (400) → `high_priority`
- ≥ `alert_threshold` (250) → `alert`
- else → `recorded`

When `score >= alert_threshold`, `emit_or_update_alert()` is called; if `score >= urgent_review_threshold`, alert is escalated.

### 3.4 Scoring Revision Lifecycle (`app/rules/scoring.py` + `app/api/scoring.py`)

States: `draft` → `active` → `archived`.

| Operation | Endpoint | Auth | Description |
|-----------|----------|------|-------------|
| List revisions | `GET /api/v1/scoring/revisions` | any | Paginated scoring revision history |
| Create revision | `POST /api/v1/scoring/revisions` | admin | Validate payload against `ScoringConfig`, insert draft |
| Update revision | `PATCH /api/v1/scoring/revisions/{id}` | admin | `expected_hash` required (SHA-256 of payload) |
| Activate | `POST /api/v1/scoring/revisions/{id}/activate` | admin | Draft → active |
| Archive | `DELETE /api/v1/scoring/revisions/{id}` | admin | Active → archived |

**`ScoringRevisionSnapshot{id, version, content_hash, config}`** — `content_hash` is SHA-256 of the scoring YAML payload. `load_active_scoring_revision()` reads the active row from `ConfigRevision` table.

### 3.5 Persistence (`app/scoring/persistence.py`)

`score_client(connection, source_id, client_id, config_id, evaluated_at, config, available_families)`:
1. Loads detection signals for the client in the active horizon (30 days default)
2. Converts each `DetectionSignal` to `SignalInput` (family, strength from confidence, independence_key, window_end, evidence, rule_id)
3. Calls `calculate_score()` → `ScoreResult`
4. Upserts `RiskScore` row; if `score >= alert_threshold`, calls `emit_or_update_alert()`

---

## 4. Threat-Sentinel — Lists (Managed Intelligence)

### 4.1 Managed Lists (`app/managed_intelligence/` + `app/api/lists.py`)

Two list kinds:

| Kind | API prefix | Purpose |
|------|-----------|---------|
| Managed (static) lists | `/api/v1/lists` | Explicit indicator membership (IPs, domains, URLs, hashes) |
| Dynamic client lists | `/api/v1/lists/dynamic` | Predicate-based membership, recomputed from telemetry |

#### Managed list fields (`ListCreate`)
- `name` (1–128), `type` (`domain`|`ip`|`url`|`hash`), `category`, `tags[]`, `enabled` bool, `ttl_seconds`, `source`, `description`

Lifecycle: `draft → stage(content) → activate → retire → archive`. Content hash (SHA-256, 64 chars) used for optimistic concurrency (`expected_hash`).

Endpoints:
- `GET /api/v1/lists` — list summaries (paginated)
- `GET /api/v1/lists/{list_id}` — full document
- `GET /api/v1/lists/{list_id}/revisions` — version history
- `GET /api/v1/lists/{list_id}/entries` — indicators (paginated)
- `GET /api/v1/lists/{list_id}/matches` — observed matches
- `POST /api/v1/lists` — create (draft)
- `POST /api/v1/lists/{list_id}/stage` — stage content (text/CSV/JSON/zip, `format_hint=auto`)
- `POST /api/v1/lists/{list_id}/activate` — activate staged version
- `POST /api/v1/lists/{list_id}/retire` — retire
- `DELETE /api/v1/lists/{list_id}/versions/{version}` — archive draft
- `POST /api/v1/lists/{list_id}/entries` — add indicators
- `PUT /api/v1/lists/{list_id}/entries` — replace indicators
- `DELETE /api/v1/lists/{list_id}/entries` — remove indicators
- `POST /api/v1/lists/import/preview` — parse upload, no state change
- `POST /api/v1/lists/import/commit` — validate + apply atomically
- `GET /api/v1/lists/export` — ZIP export all
- `GET /api/v1/lists/export/{id}` — ZIP export single list

**Import formats:** text (one value/line), CSV, JSON, zip. Deduplicated (first occurrence kept). Summary rows capped to prevent flood. Malformed import never partially activates.

### 4.2 Dynamic Client Lists (`app/dynamic_lists/`)

Dynamic lists define membership via composed predicates evaluated against live telemetry.

#### Predicate schema (`app/dynamic_lists/predicates.py`)

**Hard limits:** `MAX_PREDICATES = 20`, `MAX_LOOKBACK_MINUTES = 10_080` (7 days), `MIN_SCORE_THRESHOLD = 0`, `MAX_SCORE_THRESHOLD = 1000`.

| Predicate kind | Parameters | Description |
|---------------|-----------|-------------|
| `score_threshold` | `threshold` (int), `operator` (`ge`|`gt`|`le`|`lt`) | Client risk score comparison |
| `alert_state` | `states[]` (`open`|`closed`) | Current alert state |
| `list_match` | `list_id` | Membership in a static list |
| `pattern_signal` | `pattern` (RE2-bounded) | Domain pattern match |
| `whitelist_presence` | `present` (bool) | Whitelisted or not |
| `exact_domain` | `domain` | Exact domain match |
| `domain_subtree` | `domain` | Domain + subdomains |
| `domain_regex` | `pattern` | Domain regex match |
| `query_type` | `query_types[]` (`A`|`AAAA`|`MX`|`TXT`|`NS`|`CNAME`|`PTR`|`SOA`|`SRV`|`ANY`) | DNS query type filter |
| `query_status` | `query_statuses[]` (`NOERROR`|`NXDOMAIN`|`SERVFAIL`|`REFUSED`|`TIMEOUT`) | Response status filter |
| `rule_match` | `rule_id` | Matched a specific rule |

**Subject type:** `client` or `domain`.

#### Condition composition (`app/dynamic_lists/conditions.py`)

- `composition`: `all` (AND — every predicate must match; empty = true/vacuous) or `any` (OR — at least one; empty = false)
- `validate_condition_revision(composition, predicates)` → normalized `(composition, tuple[PredicateRecord])`
- `canonical_condition_hash(composition, predicates)` → SHA-256 of canonical JSON
- Lifecycle states: `draft` | `active` | `archived` | `retired`
- `MAX_CONDITION_REVISION_EDITS = 100`

#### Evaluation (`app/dynamic_lists/evaluator.py`)

`build_observations(connection, source_id, client_id|domain_id, subject_type, window_start, window_end, lookback_start)` queries:
- `dns_events` — query types, statuses, counts, distinct domains
- `alerts` — alert states
- `risk_scores` — current score
- list matches / whitelist presence

Then `evaluate_condition(composition, predicates, observations)` → bool.

#### Dynamic list API (`/api/v1/lists/dynamic`)

| Operation | Endpoint | Auth |
|-----------|----------|------|
| List dynamic lists | `GET /api/v1/lists/dynamic` | any |
| Get dynamic list | `GET /api/v1/lists/dynamic/{list_id}` | any |
| Create dynamic list | `POST /api/v1/lists/dynamic` | admin |
| Stage conditions | `POST /api/v1/lists/dynamic/{list_id}/conditions` | admin |
| Activate condition | `POST /.../conditions/{version}/activate` | admin |
| Retire condition | `POST /.../conditions/{version}/retire` | admin |
| Archive condition | `POST /.../conditions/{version}/archive` | admin |
| Get condition | `GET /.../conditions/{version}` | any |
| Membership | `GET /.../membership` | any (paginated) |
| Membership history | `GET /.../membership/history` | any (paginated) |
| Evaluate | `POST /.../evaluate` | admin (recompute now) |
| Preview | `POST /.../preview` | admin (read-only) |
| Export | `GET /.../export` | any |

`MembershipReconciliationError` on reconciliation failure. `reconcile_membership()` produces `MembershipChange{entered|exited|remained}` with `evidence_references`.

---

## 5. Threat-Sentinel — Detection, Signals, Correlation

### 5.1 Signal Recording (`app/detection/signals.py`)

`record_signal()` — one normalized detection signal per IOC match, deduplicated by `source/client/detector/version/config/window/subject` (upsert, not double-count).

- `IOC_MATCH_RULE_ID = "ioc_domain_match"`, `IOC_MATCH_RULE_VERSION = 1`, `IOC_MATCH_FAMILY = "threat_intelligence"`
- `strength = confidence/1000` clamped 0–1; `confidence_str` from strength: ≥0.8 high, ≥0.5 medium, else low
- `ensure_ioc_rule_version()` requires migration-owned active IOC rule catalog entry

### 5.2 Behavioral Rules (`app/detection/behavioral.py`)

Versioned DNS rules over metrics + bounded raw-observation seams. `evaluate_rules()` produces `RuleFinding{rule, matched_clients, evidence}`. `analyze_metric_window()` orchestrates per-window: metrics → behavioral → IOC → scoring.

### 5.3 Analysis Cycle (`app/analysis/cycle.py`)

**Bounded orchestration:** `MAX_CLIENTS_PER_CYCLE = 50`, `MAX_WINDOWS_PER_CYCLE = 500`, `MAX_DOMAINS_PER_WINDOW = 200`. Window sizes: `1m, 5m, 15m, 1h, 24h, 7d, 30d`.

`run_analysis_cycle(source_id, now)`:
1. Acquire lease `analyze:{source_id}` (TTL 90s)
2. Discover eligible (closed, complete, unanalyzed) windows via `discover_eligible_windows()`
3. For each window: `_process_window()` → metrics → behavioral rules → IOC matching (`_evaluate_ioc_for_window`) → scoring (`score_client`)
4. Record `CycleResult{source_id, status, windows_processed, signals, alerts, families}`

IOC matching requires `_ioc_available()` (≥1 active threat-intel indicator). Matches produce `SignalInput` with `independence_key` per domain.

### 5.4 Whitelist (`app/api/whitelist.py`)

Response-protection / detection-suppression. `WhitelistCreate{kind, value, expires_at, reason, revision}`. Revoke requires `reason` + `revision` (optimistic concurrency). CSRF-protected.

---

## 6. Threat-Sentinel — Response Actions

### 6.1 Response Worker (`app/response/worker.py`)

Lease-based claim/dispatch/reconcile/expire/rollback.

- `LEASE_TTL = 30s`, `LEASE_KEY_PREFIX = "response:"`
- `MAX_DISPATCH_ATTEMPTS = 3`, `MAX_ROLLBACK_ATTEMPTS = 3`
- States: claimed → dispatched → terminal (completed/failed/rolled-back/expired)
- `IdempotencyConflict` — reused idempotency key with different payload hash
- `ScopeConflict` — active non-terminal action occupies target scope
- `RefusalError` — refused by mode/protection/budget/source

Modes (`config/settings.yaml` `response.mode`): `disabled` (default), `dry_run`, `live`.

### 6.2 Client Policy (`app/response/client_policy.py`)

Restrict-client-DNS policy for ThreatDNS integration. `CLIENT_POLICY_KIND = "restrict_client_dns"`. Narrow adapter for two lab-attested ThreatDNS schemas. DNS response parsing (`_parse_a_answers`, `_skip_dns_name`). Activation requires fresh evidence; restore is exact and reversible.

### 6.3 Managed List Policy (`app/response/managed_list_policy.py`)

Fail-closed policy for managed-list exact-domain action proposals. `MANAGED_LIST_POLICY_VERSION = "managed-list-v1"`. Eligible kinds: `domain`; scopes: `exact`; trust: `unverified|low|medium|high`; severity: `low|medium|high`. Refusal codes are stable; no I/O in `evaluate_managed_list_entry()`.

### 6.4 Auto IOC Policy (`app/response/auto_policy.py`)

Fail-closed policy for optional automatic exact-domain IOC proposals. `AUTO_POLICY_VERSION = "auto-ioc-v1"`. Requires `confirmed_ioc` detection kind, risk score bounds, available proposal key. Evaluates recorded state, durably queues one idempotent proposal per entry.

### 6.5 Simulator (`app/response/simulator.py`)

Deterministic fake external DNS source for testing. Outcomes: `SUCCESS`, `REFUSAL`, `TIMEOUT_BEFORE/AFTER_DISPATCH`, `CRASH_BEFORE/AFTER`, `LOST_LEASE`, `OUT_OF_BAND_CONFLICT`, `BUDGET_EXHAUSTED`. Readback states: `BLOCKED|UNBLOCKED|UNKNOWN`.

---

## 7. Threat-Sentinel — Database & Models

### 7.1 Core Models (`app/database/models.py`, 53 KB)

Key tables:

| Table | Purpose |
|-------|---------|
| `Source` | Data source identity (id, base_url, internal_cidrs) |
| `DetectionSignal` | Normalized IOC match signal (deduped) |
| `RiskScore` | Computed risk score per client |
| `MetricWindow` | Aggregated metrics per window |
| `Alert` | Alerts (state: open/closed, severity) |
| `RuleVersion` | Versioned rule definitions |
| `ConfigRevision` | Scoring revision history |
| `DynamicListDefinition` | Dynamic list configs |
| `DynamicListConditionRevision` | Condition versions |
| `DynamicListMembership` | Current dynamic membership |
| `DynamicListMembershipHistory` | Membership change audit |
| `WhitelistEntry` | Whitelist/suppression entries |
| `ResponseAction` | Response action lifecycle |

Audit: `write_audit()` in `app/api/audit.py` writes to `history/events.jsonl`-equivalent (fsync-before-return; torn tails skipped on read).

---

## 8. ip-sentinel — Indicator Type System

### 8.1 Types (`internal/indicator/indicator.go`)

**All accepted types:** `IPv4`, `IPv6`, `CIDRIPv4`, `CIDRIPv6`, `Domain`, `URL`, `HashSHA256`, `HashSHA1`, `HashMD5`

**Three concerns separated:**
- **Acceptance:** data model can store it (`AllTypes`)
- **Validation:** syntactically valid (`Normalize()`)
- **Matching:** matcher knows how to match it (`Capabilities()` — check before assuming)

**Matching capabilities** (exact-match types only): exact IPs, CIDR containment, exact/subdomain domains, exact URLs, exact hashes.

**Canonical key:** `<Type>:<Value>` (exact-match types only). **Digest:** SHA-256 of canonical indicator (stable de-duplication).

**Domain shape:** `^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$` — optional wildcard prefix `*.`.

---

## 9. ip-sentinel — Match Index

### 9.1 In-Memory Index (`internal/match/index.go`)

- Immutable, thread-safe snapshot; atomic swap by manager
- Bundled threat-intel stays in `internal/reputation`; managed state indexed separately
- `Build(docs []*store.ListDoc) *Index` — indexes every managed indicator
- `Lookup(indicator) []SourceRef` — returns matching lists; CIDR lookups scan prefixes by bit-length order
- `Snapshot{Get(), Swap()}` — swap-on-reload wrapper; reads never blocked by rebuild

---

## 10. ip-sentinel — Reputation (Bundled Threat Intel)

### 10.1 Bundled Feeds (`internal/reputation/reputation.go`)

Plain-text blocklists, Go stdlib only. Loaded from `THREAT_INTEL_DIR`:

| File | Format | Source |
|------|--------|--------|
| `blocklist-ipsets/*.ipset`, `*.netset` | FireHOL blocklist-ipsets | 14 FireHOL lists |
| `ipsum.txt` | `IP COUNT` | IPsum feed |
| `threatfox_ips.txt` | one IP per line | ThreatFox |

**Categories:** mapped by filename via `inferCategory()`; risk weight via `riskWeight(category)`.

**Lookup:** `Reader.Lookup(ipStr) Result` — checks all loaded lists; returns matches with category/tags.

**`Stats()`** — read-only discovery of bundled feeds for the management UI (no runtime behavior change to lookup paths).

---

## 11. ip-sentinel — Policy Engine

### 11.1 Policy Types (`internal/policy/policy.go`)

**SchemaVersion = 1**

**Condition:** leaf predicate with `Field`, `Operator`, `Value[]`, `Negate`.

**Group:** AND/OR/NOT node (tree). NOT(AND)=NAND, NOT(OR)=NOR.

**Action:** `classify`, `tag`, `score`, `severity`, `allow`, `block` — applied when rule matches.

**Rule:** `ID`, `Priority`, `Conditions` (Group), `Actions[]`, `Terminal` bool, `Enabled` bool.

**ScoringConfig:** versioned scoring (family weights, thresholds, decay).

**SeverityBand:** risk threshold → severity label (`none`|`info`|`low`|`medium`|`high`|`critical`).

**Policy:** immutable versioned activation snapshot (`Rules[]`, `ScoringConfig`, `SeverityBands[]`).

**Validation:**
- `Rule.Validate()` — rejects malformed rules (bad drafts never activate)
- `Group.validate(depth)` — bounded recursion depth
- `Condition.validate()` — field/operator/value checks
- `Policy.Validate()` — whole policy normalized in place
- `ScoringConfig.validate()` — weights, thresholds, bands

**Evaluation order:** ascending `Priority`, then ascending rule ID. Terminal rule stops later rules on that path. Evidence collected before rules run, never removed.

**`classifierShape = ^[a-z0-9][a-z0-9 _-]{0,63}$`** — classifier name validation.

### 11.2 Scoring Model (`internal/policy/score.go`)

**Evidence** (collected before rules, never mutated/dropped):
```go
type Evidence struct {
    SourceID    string   // "bundled" | "managed"
    SourceKind  string
    Category    string
    Reliability float64
    Weight      float64  // 0..1; 0 = excluded
    Tags        []string
}
```

**`ComputeScore(evidence, cfg) Score`:**
1. Group evidence by category; collapse duplicates (max weight, max reliability) — collapse count + sources reported
2. `effective = categoryWeight * sourceReliability`
3. `risk01 = 1 - Π(1 - effective*DiminishingFactor)`, summed descending effective order (reproducible)
4. `confidence01 = 1 - Π(1 - reliability*ConfidenceFactor)` over distinct categories
5. Risk = risk01 rounded 0–100; Confidence = 0–100; Severity from configured bands
6. No evidence → risk 0, confidence 0, severity "none"

**`RaiseSeverity(a, b)`** — rule actions can escalate but never silently downgrade evidence-driven severity.

### 11.3 Engine (`internal/policy/engine.go`)

`EvaluateFull(policy, context, manual) Evaluation` — deterministic, side-effect-free.

- `runRules()` → `Automatic` (rule evaluation with per-condition explanation via `RuleResult`)
- `resolve(auto, manual)` → `Evaluation` combining both lineages

**Precedence (documented):**
1. Manual classification wins
2. Manual decision overrides automatic decision flags
3. Automatic evidence never erased by manual changes

**Context:** everything the engine may read for one indicator (evidence, tags, indicators, manual state).

---

## 12. ip-sentinel — Manager (Orchestration)

### 12.1 Manager (`internal/manager/manager.go`)

**Concurrency:**
- `writeMu` serializes all management mutations (imports, activation)
- `stateMu` guards in-memory snapshots (lists, policy, manual, index); readers take read lock only
- Index rebuild happens outside state lock (`reloadAfterMutation`) so inspections never block

**`Manager` owns:** managed state (lists, indicator indexes, policy activation, inspection, imports/exports, backups, audit history). Bundled threat-intel stays in reputation reader (read-only here).

**Bootstrap:** opens data root, creates empty policy if needed, builds in-memory index.

### 12.2 Lists (`internal/manager/lists.go`)

- `CreateList(req, actor)` — new managed list + index rebuild
- `validateDynamicListRules(rules, selfID)` — rejects dynamic→dynamic rule references (cycle prevention); dynamic rules may reference score/category/static-list only
- `UpdateListMeta(id, patch, actor)` — partial metadata, ID never changes
- `SetListEnabled(id, enabled, actor)` — toggle participation in matching
- `DeleteList(id, actor)` — bundled feeds cannot be deleted
- `EvaluateDynamicLists(actor)` — recompute membership for all dynamic lists (rule conditions vs static-list indicators)
- `AddIndicators` / `RemoveIndicators` / `ReplaceIndicators` — membership mutations
- `SearchLists` / `SearchIndicators` — paginated discovery (bundled feeds not enumerated)

**List ID shape:** `^[a-z0-9][a-z0-9_-]{0,63}$` — prevents path escape.

### 12.3 Inspect (`internal/manager/inspect.go`)

`Inspect(raw, typeName, optPolicy)` — full pipeline:
1. Normalize indicator (`indicator.Normalize`)
2. Check capabilities (matchable types only)
3. Load bundled reputation matches + managed index matches → evidence
4. Apply active policy (or `optPolicy` for dry-run) → rule evaluation
5. Load manual state (always authoritative storage)
6. Resolve manual precedence → effective classification

**Statuses:** `matched`, `no_match`, `invalid`, `unsupported`.

**`InspectorResult`** includes: indicator, status, score (risk/confidence/severity), evidence[], automatic, manual, effective, tags, lists.

### 12.4 Ops (`internal/manager/ops.go`)

- `PreviewImport(fileName, data, targetList)` — parse, calculate effect, no state change
- `CommitImport(req)` — validate whole upload, apply atomically; malformed never partially activates
- `ExportAll` / `ExportList` — ZIP export
- `CreateBackup` / `RestoreBackup(name, actor)` — full recovery backup; restore validates archive, preserves current state in recovery dir, atomic swap
- `PruneBackups(keep, actor)` — operator-called only, never automatic
- `History(filter)` / `Event(id)` — durable audit events
- `SetManual(ind, state, actor)` / `DeleteManual(ind, actor)` — manual classification overrides
- `SearchClassifications(query)` — filter by indicator/classification/comment

---

## 13. ip-sentinel — Store (Persistence)

### 13.1 Data Layout (`internal/store/store.go`)

```
{SENTINEL_DATA_DIR}/          # default /var/lib/ip-sentinel
├── schema.json               # schema version + creation time
├── lists/<list-id>.json      # authoritative managed lists
├── policy/
│   ├── active.json           # active policy snapshot (rules + scoring)
│   ├── draft.json            # policy draft being edited
│   ├── prev-active.json      # last known-good (rollback target)
│   └── archive/<ts>.json     # immutable activation snapshots, newest first
├── history/events.jsonl      # append-only audit log (fsync-before-return)
├── backups/<name>.zip        # full recovery backups
└── tmp/                      # staging for uploads and atomic writes
```

**Bundled threat-intel** (`THREAT_INTEL_DIR`) is read-only source material — never written by store.

### 13.2 Atomic Writes

All writes: temp file → fsync → rename → chmod 0640. Readers only observe complete documents. Interrupted operations never leave partial active files.

### 13.3 Policy Store (`internal/store/policy.go`)

- `LoadPolicy(name)` — `active`|`draft`|`prev-active`; validates on read
- `SavePolicy(name, p)` — validate + atomic write
- `ActivatePolicy(next)` — safe activation:
  1. validate next policy
  2. preserve current active as `prev-active`
  3. archive timestamped snapshot of current active
  4. atomically replace `active.json`
- Failure before step 4 → previous active untouched
- `ListPolicyArchive()` — immutable snapshots, newest first

### 13.4 List Store (`internal/store/list.go`)

**List types:** `static` | `dynamic`. **Origins:** `managed` | `bundled` (bundled = read-only, discovered from `THREAT_INTEL_DIR`). **Categories:** UI-exposed list categories.

- `CreateList(meta, inds)` — existing IDs rejected
- `SaveList(doc)` — atomic write
- `UpdateListMeta(id, mutate)` — load/mutate/save atomically
- `SetEnabled(id, bool)` — toggle matching participation
- `ReplaceIndicators` / `AddIndicators` / `RemoveIndicators`
- `DeleteList(id)` — removes document
- `dedupeIndicators()` — first occurrence preserved

**`validID = ^[a-z0-9][a-z0-9_-]{0,63}$`** — rejects path escape / filesystem confusion.

---

## 14. ip-sentinel — API

### 14.1 Read-Only Enrichment API (`internal/api/api.go`)

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/health` | GET | Health + database status |
| `/healthz` | GET | Plain liveness (`{"status":"ok"}`) |
| `/readyz` | GET | Readiness (management = disabled, not unhealthy) |
| `/metrics` | GET | Prometheus counters |
| `/lookup/{ip}` | GET | Full enrichment (ASN + geo + proxy + reputation) |
| `/lookup/domain/{domain}` | GET | Domain threat lookup |
| `/batch` | POST | Bulk enrichment, max 500 IPs |
| `/` | GET | Embedded web UI |

**CORS:** enabled so Pi-hole web UI (different port) can call browser-side. Both containers share `threatdns-net` Docker bridge.

**Lookup flow:** LRU cache first, fall back to `sentinel()` → ASN + geo + proxy + reputation readers → populate `LookupResponse`.

### 14.2 Management API (`internal/api/mgmt.go`)

Public endpoints (`/management/status`, `/management/capabilities`) bypass auth. Everything else requires `Authorization: Bearer $SENTINEL_AUTH_TOKEN` or `X-Sentinel-Token` header (never query string).

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/management/status` | GET | Operational summary |
| `/management/status/detail` | GET | Full manager Status |
| `/management/capabilities` | GET | Static capability data |
| `/management/lists` | GET | List summaries (managed + bundled read-only) |
| `/management/lists` | POST | Create list |
| `/management/lists/{id}` | GET | Get list document |
| `/management/lists/{id}` | PATCH | Partial metadata patch |
| `/management/lists/{id}/enable` | POST | Toggle enabled |
| `/management/lists/{id}` | DELETE | Delete (bundled cannot) |
| `/management/lists/{id}/indicators` | GET/POST/PUT/DELETE | List indicators (add/replace/remove) |
| `/management/lists/{id}/evaluate` | POST | Recompute dynamic-list membership |
| `/management/policy` | GET | Active policy snapshot |
| `/management/policy/draft` | GET/POST | Draft CRUD |
| `/management/policy/activate` | POST | Activate draft |
| `/management/policy/rollback` | POST | Rollback to prev-active |
| `/management/policy/archive` | GET | Immutable snapshots, newest first |
| `/management/policy/validate` | POST | Validate without persisting |
| `/management/policy/scoring` | POST | Set scoring config on draft |
| `/management/rules` | POST/PUT/DELETE | Rule CRUD on draft |
| `/management/classifications` | GET/POST/DELETE | Manual classification overrides |
| `/management/inspect` | POST | Full inspection pipeline |
| `/management/inspect/query` | GET | Query-shaped inspection |
| `/management/import/preview` | POST | Parse upload, no state change |
| `/management/import/commit` | POST | Validate + apply atomically |
| `/management/export` | GET | Export all managed state as ZIP |
| `/management/export/{id}` | GET | Export single list |
| `/management/backups` | GET/POST | List / create backups |
| `/management/backups/{name}` | POST | Restore backup |
| `/management/backups/prune` | POST | Delete oldest beyond keep (operator only) |
| `/management/history` | GET | Audit events, newest first, paginated |
| `/management/history/{id}` | GET | One audit event |

**Envelope:** management responses always HTTP 200 + JSON (CivetWeb replaces 403/404 bodies with HTML error pages); upstream status travels in the JSON envelope.

---

## 15. ThreatDNS → ip-sentinel Integration

```
Browser → /admin/lymaGroups/pages/sentinel-proxy?path=/lookup/1.2.3.4
   → sentinel-proxy.lp (CivetWeb/Lua, inside threatdns container)
   → path allowlist + CSRF check + tunnel (?_m=METHOD&_b=base64)
   → curl http://ip-sentinel:8087/lookup/1.2.3.4
       (+ Authorization: Bearer $SENTINEL_AUTH_TOKEN if set)
   → ip-sentinel Go API
   → JSON back through proxy → browser
```

- `SENTINEL_PROXY_DEBUG` — optional file for per-request proxy trace
- Management responses: always 200 + JSON via proxy
- Base64 tunnel: `mg.base64_decode` appends one trailing NUL; stripped before forwarding

---

## 16. Implementation Guide — Adding/Editing Everything

### 16.1 Adding a New Rule (Threat-Sentinel)

**Option A — YAML file (`config/dns_rules.yaml`):**
1. Add rule entry with `id`, `version`, `family`, `window_size`, `cooldown_seconds`, `severity`, `conditions`
2. Conditions must match the detector registry schema (bounds enforced)
3. Restart engine to pick up (or use API to load)

**Option B — API (`POST /api/v1/rules`):**
1. `GET /api/v1/rule-schemas` — retrieve detector registry + bounds
2. Build `RuleDefinitionBody{rule_id, version, family, window_size, cooldown_seconds, severity, conditions}` + `reason`
3. POST → creates draft version
4. `POST /api/v1/rules/{id}/versions/{v}/activate` — activate
5. Optional: `POST /api/v1/rules/simulate` — dry-run against stored data first

**Pattern-based rules:** use `pattern_engine.validate_pattern()` (≤1024 bytes, ≤100 alternation branches, ≤1000 quantifier upper bound, ≤1s match time). No backreferences/lookaround.

### 16.2 Adding/Editing Scoring (Threat-Sentinel)

**Via API (`POST /api/v1/scoring/revisions`):**
1. `GET /api/v1/scoring/revisions` — see current active revision + hash
2. Build payload matching `ScoringConfig` schema (exact key set; `family_weights` dict; integer thresholds)
3. POST → draft revision (validated by `ScoringConfig` `__post_init__`)
4. `PATCH /api/v1/scoring/revisions/{id}` with `expected_hash` — update
5. `POST /.../{id}/activate` — activate
6. `analysis.py` `run_analysis_windows()` picks up active revision via `load_active_scoring_revision()`

**Weight tuning guidance:** `threat_intelligence:250` is highest; `domain_reputation:75` lowest. Total per-signal contribution capped at 1000. Decay half-life 3600s (1 hour) means signals age out quickly.

**Thresholds:** alert=250, high_priority=400, review=600, urgent_review=800. Score ≥ alert triggers `emit_or_update_alert()`; ≥ urgent_review escalates.

### 16.3 Adding a Managed List (ip-sentinel)

**Via API:**
1. `POST /management/lists` — `CreateListRequest{name, type, category, tags[], enabled, rules, ttl_seconds, source, description}`
2. `POST /management/lists/{id}/indicators` — add indicators (`IndicatorInput[]`)
3. Or `POST /management/import/preview` → `POST /management/import/commit` for bulk (text/CSV/JSON/zip)
4. List ID validated against `^[a-z0-9][a-z0-9_-]{0,63}$`
5. Bundled feeds cannot be deleted or modified (read-only)

**Dynamic list:**
1. `POST /management/lists/dynamic` — create with `DynamicListCreate`
2. `POST /management/lists/dynamic/{id}/conditions` — stage `composition` (`all`|`any`) + `predicates[]` (max 20, validated against predicate schema)
3. `POST /.../conditions/{version}/activate` — activate condition revision
4. `POST /.../evaluate` — recompute membership now (or wait for `EvaluateDynamicLists` cycle)
5. `GET /.../membership` — view current members; `/membership/history` for audit

### 16.4 Adding a Policy Rule (ip-sentinel)

1. `GET /management/policy/draft` — get current draft (copy of active if none)
2. `POST /management/rules` — `ruleRequest{id, priority, conditions{group}, actions[], terminal, enabled}`
3. Rule validated by `Rule.Validate()` before save
4. `POST /management/policy/scoring` — set scoring config on draft (weights, bands)
5. `POST /management/policy/validate` — dry-run validation
6. `POST /management/policy/activate` — safe activation (preserves prev-active, archives snapshot)
7. `POST /management/policy/rollback` — rollback if needed

**Rule evaluation order:** ascending Priority, then ascending ID. Terminal stops later rules on that path.

**Scoring:** `ComputeScore(evidence, cfg)` — category collapse, `effective = weight * reliability`, `risk01 = 1 - Π(1 - effective*DiminishingFactor)`, confidence from distinct categories, severity from bands.

### 16.5 Manual Classification Override (ip-sentinel)

1. `POST /management/classifications` — `classificationRequest{indicator, type, classification, severity, comment}`
2. Stored in `classifications/manual.json` (separate from automatic)
3. `EvaluateFull()` resolves: manual wins; manual overrides automatic decision flags; automatic evidence preserved
4. `GET /management/classifications` — list; `DELETE /management/classifications/{id}` — remove

### 16.6 Backup & Restore (ip-sentinel)

1. `POST /management/backups` — create full recovery backup (ZIP with manifest)
2. `GET /management/backups` — list, newest first
3. `POST /management/backups/{name}` — restore (validates archive, preserves current state, atomic swap)
4. `POST /management/backups/prune?keep=N` — operator-only pruning
5. Backup name: `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.zip$`

### 16.7 Full Potential — End-to-End Editable Flow

```
New indicator observed
      │
      ▼
ThreatDNS DNS log → Threat-Sentinel Collector → Ingest → DB
      │                                    │
      ▼                                    ▼
Analysis cycle (lease-bounded)           ip-sentinel Manager
  ├─ Metrics per window                  ├─ Managed lists (static/dynamic)
  ├─ Behavioral rules (dns_rules.yaml)   ├─ Policy rules (priority-ordered)
  ├─ IOC matching (threat intel)         ├─ Scoring config (weights/thresholds)
  └─ Scoring (family weights + decay)    └─ Manual classifications
      │                                    │
      ▼                                    ▼
RiskScore (0–1000) + Alert              Inspection result (score/label/lists)
      │                                    │
      └──────────────┬─────────────────────┘
                     ▼
          Response action (disabled/dry_run/live)
          → Client policy (restrict_client_dns)
          → Managed-list proposal
          → Auto IOC proposal
```

**Every layer is editable/addable:**
- Rules: YAML or API, versioned, simulated before activate
- Scores: API revisions, versioned, activated atomically
- Lists: static (manual/import) or dynamic (predicate-based), staged/activated
- Policy: draft → validate → activate → rollback, archived snapshots
- Classifications: manual overrides with documented precedence
- Backups: full ZIP export/restore with manifest validation
- Audit: append-only history, event-level granularity

---

## 17. Environment Variables (Threat-Sentinel)

| Variable | Default | Meaning |
|----------|---------|---------|
| `TS_API_DATABASE_URL` | — | Database URL (enables runtime app factory) |
| `SENTINEL_AUTH_TOKEN` | — | ip-sentinel management bearer token |
| `SENTINEL_PORT` | `8087` | ip-sentinel service port |
| `SENTINEL_API_SESSION` | — | `user:password` for Threat-Sentinel server-side session |
| `SENTINEL_API_UPSTREAM` | `http://threat-sentinel-api:8000` | Threat-Sentinel API upstream |
| `SENTINEL_UPSTREAM` | `http://ip-sentinel:8087` | ip-sentinel upstream |
| `PIHOLE_DEV_PASSWORD` | `dev-app-password` | FTL webserver API password |

---

## 18. Related Documents

- `THREATDNS_API_REFERENCE.md` — ThreatDNS custom Pi-hole + proxies
- `IP_SENTINEL_API_REFERENCE.md` — ip-sentinel enrichment + management API
- `LYMAGROUPS_CUSTOM_FILES_REFERENCE.md` — custom `lymaGroups/` files and proxy creation
- `threat-sentinel/docs/api/api-endpoints.md` — full OpenAPI endpoint catalog
- `threat-sentinel/config/scoring.yaml` — deployed scoring weights/thresholds
- `threat-sentinel/config/dns_rules.yaml` — deployed rule definitions
- `threatdns-dev/src/ip-sentinel/docs/architecture.md` — ip-sentinel architecture
- `threatdns-dev/src/ip-sentinel/docs/management.md` — ip-sentinel management lifecycle