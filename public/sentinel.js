/* ============================================================================
 * sentinel.js — Threat-Sentinel Console (Pure Vanilla JavaScript)
 * Zero dependencies. Uses safe DOM escaping, clean state transitions, and
 * mirrors the exact proxy envelopes of sentinel-api-proxy.lp & sentinel-proxy.lp.
 * ============================================================================ */

(function () {
  "use strict";

  const DATA = window.SENTINEL_DATA;
  if (!DATA) return;

  /* --------------------------------------------------------------------------
   * Utilities
   * -------------------------------------------------------------------------- */
  function escapeHtml(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function clone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function formatTime(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
    } catch {
      return String(iso);
    }
  }

  function formatShortTime(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return d.toISOString().slice(11, 16) + "Z";
    } catch {
      return String(iso);
    }
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1048576) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / 1048576).toFixed(2) + " MB";
  }

  function fakeHash(input) {
    const str = String(input);
    let h1 = 0xdeadbeef ^ str.length;
    let h2 = 0x41c6ce57 ^ str.length;
    for (let i = 0; i < str.length; i++) {
      const ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    const p1 = (h1 >>> 0).toString(16).padStart(8, "0");
    const p2 = (h2 >>> 0).toString(16).padStart(8, "0");
    return (p1 + p2 + p1.split("").reverse().join("") + p2.split("").reverse().join("")).slice(0, 64);
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime || "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function toast(msg, kind) {
    const host = document.getElementById("ts-toasts");
    if (!host) return;
    const el = document.createElement("div");
    el.className = "ts-toast" + (kind ? " ts-toast-" + kind : "");
    el.textContent = msg;
    host.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.2s ease";
      setTimeout(() => el.remove(), 220);
    }, 3200);
  }

  /* --------------------------------------------------------------------------
   * Application State
   * -------------------------------------------------------------------------- */
  const state = {
    view: "overview",
    scoringRevisions: clone(DATA.INITIAL_SCORING_REVISIONS),
    draftScoring: clone(DATA.INITIAL_SCORING_REVISIONS[0].config),
    rules: clone(DATA.INITIAL_RULES),
    clients: clone(DATA.INITIAL_CLIENTS),
    alerts: clone(DATA.INITIAL_ALERTS),
    events: clone(DATA.INITIAL_EVENTS),
    lists: clone(DATA.INITIAL_LISTS),
    dynamicLists: clone(DATA.INITIAL_DYNAMIC_LISTS),
    whitelist: clone(DATA.INITIAL_WHITELIST),
    responses: clone(DATA.INITIAL_RESPONSES),
    classifications: clone(DATA.INITIAL_CLASSIFICATIONS),
    backups: clone(DATA.INITIAL_BACKUPS),
    auditEvents: clone(DATA.INITIAL_AUDIT_EVENTS),
    responseMode: "disabled",
    policyState: {
      activeVersion: 3,
      prevActiveVersion: 2,
      draftStatus: "clean",
      activeRules: 3,
      lastValidatedAt: "2026-12-18T13:10:00Z"
    },

    // UI Filters & Selections
    clientsLimit: 6,
    clientsFilter: { search: "", band: "all", alert: "all", sort: "score_desc" },
    eventsFilter: { domain: "", client: "", type: "", status: "", minRisk: 0, from: "2026-12-01", to: "2026-12-18", sort: "time_desc" },
    eventsPage: 0,
    eventsPageSize: 8,
    alertFilter: { state: "all", severity: "all" },
    ruleFilter: { status: "all", search: "" },
    selectedListId: DATA.INITIAL_LISTS[0].id,
    selectedDynamicId: DATA.INITIAL_DYNAMIC_LISTS[0].id,
    pendingImport: null,
    calcSignals: [
      { id: "sig-1", family: "threat_intelligence", strength: 0.92, age_minutes: 8, confidence: "high", independence_key: "ioc:c2-gate" },
      { id: "sig-2", family: "dns_tunneling", strength: 0.85, age_minutes: 15, confidence: "high", independence_key: "tunnel:subdomains" },
      { id: "sig-3", family: "dga", strength: 0.76, age_minutes: 20, confidence: "medium", independence_key: "dga:5m" }
    ],
    apiLog: [],
    lastCycleAt: null,
    drawerClientId: null,
    drawerClientTab: "summary",
    drawerClientWindow: "5m"
  };

  /* --------------------------------------------------------------------------
   * Proxy Envelope Recorder (demonstrates real sentinel-api-proxy.lp shape)
   * -------------------------------------------------------------------------- */
  function recordApiCall(target, method, path, body, status, data, error) {
    const tunnelUrl = method === "GET"
      ? target + "?path=" + encodeURIComponent(path)
      : target + "?path=" + encodeURIComponent(path) + "&_m=" + method + "&_b=" + btoa(unescape(encodeURIComponent(JSON.stringify(body || {})))).slice(0, 48) + "...";

    state.apiLog.unshift({
      at: new Date().toISOString(),
      method,
      path,
      tunnelUrl,
      envelope: { code: status, data: data === undefined ? null : data, error: error || null }
    });
    if (state.apiLog.length > 25) state.apiLog.pop();
  }

  function pushAudit(type, summary, actor) {
    state.auditEvents.unshift({
      id: "evt-" + (806 + state.auditEvents.length),
      type,
      actor: actor || "secops-admin",
      at: new Date().toISOString(),
      summary
    });
  }

  /* --------------------------------------------------------------------------
   * Scoring Engine (exact mirror of app/scoring/calculator.py)
   * -------------------------------------------------------------------------- */
  function getActiveScoringConfig() {
    const active = state.scoringRevisions.find((r) => r.status === "active");
    return active ? active.config : state.scoringRevisions[0].config;
  }

  function getActiveScoringRevision() {
    return state.scoringRevisions.find((r) => r.status === "active") || state.scoringRevisions[0];
  }

  function riskLevel(score, cfg) {
    if (score >= cfg.urgent_review_threshold) return "urgent_review";
    if (score >= cfg.review_threshold) return "review";
    if (score >= cfg.high_priority_threshold) return "high_priority";
    if (score >= cfg.alert_threshold) return "alert";
    return "recorded";
  }

  function riskLabelText(level) {
    const map = {
      urgent_review: "Urgent review",
      review: "Review",
      high_priority: "High priority",
      alert: "Alert",
      recorded: "Recorded"
    };
    return map[level] || level;
  }

  function riskToneClass(level) {
    if (level === "urgent_review" || level === "critical" || level === "high") return "ts-state-danger";
    if (level === "review" || level === "high_priority" || level === "medium") return "ts-state-warn";
    if (level === "alert") return "ts-state-info";
    return "ts-state-muted";
  }

  function severityTagClass(sev) {
    if (sev === "critical" || sev === "high" || sev === "malicious") return "ts-tag-danger";
    if (sev === "medium" || sev === "suspicious") return "ts-tag-warn";
    if (sev === "low" || sev === "info") return "ts-tag-info";
    if (sev === "allowlisted" || sev === "clean" || sev === "none") return "ts-tag-ok";
    return "";
  }

  function calculateScore(signals, cfg) {
    const halfLife = Math.max(60, Number(cfg.decay_half_life_seconds) || 3600);
    const contributions = {};
    let total = 0;
    let hasHigh = false;
    const medPlusFamilies = new Set();

    (signals || []).forEach((sig) => {
      const weight = Number(cfg.family_weights[sig.family] || 0);
      const strength = Math.min(1, Math.max(0, Number(sig.strength) || 0));
      const ageSec = Math.max(0, (Number(sig.age_minutes) || 0) * 60);
      const decayFactor = Math.pow(2, -ageSec / halfLife);
      const pts = strength * weight * decayFactor;

      total += pts;
      if (!contributions[sig.family]) {
        contributions[sig.family] = { points: 0, count: 0, weight, decaySample: decayFactor };
      }
      contributions[sig.family].points += pts;
      contributions[sig.family].count += 1;

      if (sig.confidence === "high") hasHigh = true;
      if (sig.confidence === "high" || sig.confidence === "medium") {
        medPlusFamilies.add(sig.family);
      }
    });

    const score = Math.min(1000, Math.round(total));
    const minFam = Math.max(2, Number(cfg.minimum_independent_families_for_high_confidence) || 2);
    let confidence = "low";
    const reasons = [];

    if (hasHigh) {
      confidence = "high";
      reasons.push("At least one signal carries high detector confidence.");
    } else if (medPlusFamilies.size >= minFam) {
      confidence = "high";
      reasons.push(medPlusFamilies.size + " independent families report medium+ confidence (minimum " + minFam + ").");
    } else if (medPlusFamilies.size === 1) {
      confidence = "medium";
      reasons.push("One independent scoring family reports medium confidence.");
    } else {
      confidence = "low";
      reasons.push(signals.length ? "Signals are low confidence or decayed." : "No active detection signals inside decay horizon.");
    }

    return {
      score,
      confidence,
      reasons,
      contributions,
      level: riskLevel(score, cfg),
      algorithm_version: "decay-v1"
    };
  }

  function clientScore(client, cfg) {
    return calculateScore(client.signals, cfg || getActiveScoringConfig());
  }

  function clientOpenAlertCount(clientId) {
    return state.alerts.filter((a) => a.client_id === clientId && a.state === "open").length;
  }

  /* --------------------------------------------------------------------------
   * Indicator Classification Helper (mirrors internal/indicator/indicator.go)
   * -------------------------------------------------------------------------- */
  function detectIndicatorType(raw) {
    const val = String(raw || "").trim();
    if (!val) return null;
    if (/^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(val)) return "IPv4";
    if (/^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\/(3[0-2]|[12]?\d)$/.test(val)) return "CIDRIPv4";
    if (/^[0-9a-fA-F:]+::?[0-9a-fA-F:]*\/(12[0-8]|1[01]\d|[1-9]?\d)$/.test(val)) return "CIDRIPv6";
    if (/^[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,7}$/.test(val) || val.includes("::")) {
      if (/^[0-9a-fA-F:]+$/.test(val) && val.includes(":")) return "IPv6";
    }
    if (/^https?:\/\/[^\s/$.?#].[^\s]*$/i.test(val)) return "URL";
    if (/^[a-f0-9]{64}$/i.test(val)) return "HashSHA256";
    if (/^[a-f0-9]{40}$/i.test(val)) return "HashSHA1";
    if (/^[a-f0-9]{32}$/i.test(val)) return "HashMD5";
    if (/^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$/i.test(val)) return "Domain";
    return null;
  }

  /* --------------------------------------------------------------------------
   * Drawer & Modal Helpers
   * -------------------------------------------------------------------------- */
  function openDrawer(opts) {
    const drawer = document.getElementById("ts-drawer");
    const backdrop = document.getElementById("ts-drawer-backdrop");
    drawer.classList.toggle("is-wide", Boolean(opts.wide));
    document.getElementById("ts-drawer-title").textContent = opts.title || "Details";
    document.getElementById("ts-drawer-sub").textContent = opts.sub || "";
    document.getElementById("ts-drawer-body").innerHTML = opts.body || "";
    document.getElementById("ts-drawer-foot").innerHTML = opts.foot || "";
    drawer.classList.add("is-open");
    backdrop.classList.add("is-open");
    if (typeof opts.onMount === "function") opts.onMount();
  }

  function closeDrawer() {
    document.getElementById("ts-drawer").classList.remove("is-open");
    document.getElementById("ts-drawer-backdrop").classList.remove("is-open");
    state.drawerClientId = null;
  }

  function openModal(opts) {
    const backdrop = document.getElementById("ts-modal-backdrop");
    document.getElementById("ts-modal-title").textContent = opts.title || "Action";
    document.getElementById("ts-modal-body").innerHTML = opts.body || "";
    document.getElementById("ts-modal-foot").innerHTML = opts.foot || "";
    backdrop.classList.add("is-open");
    if (typeof opts.onMount === "function") opts.onMount();
  }

  function closeModal() {
    document.getElementById("ts-modal-backdrop").classList.remove("is-open");
  }

  /* --------------------------------------------------------------------------
   * Navigation & Counters
   * -------------------------------------------------------------------------- */
  const VIEW_LABELS = {
    overview: "Overview",
    clients: "Clients",
    queries: "Query Log",
    alerts: "Alerts & Whitelist",
    rules: "Detection Rules",
    scoring: "Scoring Engine",
    lists: "Lists & Dynamic",
    responses: "Response Actions",
    sentinel: "IP-Sentinel Inspector"
  };

  function updateSidebarCounts() {
    document.getElementById("nav-count-clients").textContent = state.clients.length;
    document.getElementById("nav-count-events").textContent = state.events.length;
    document.getElementById("nav-count-alerts").textContent = state.alerts.filter((a) => a.state === "open").length;
    document.getElementById("nav-count-rules").textContent = state.rules.filter((r) => r.status === "active").length;
    document.getElementById("nav-count-lists").textContent = state.lists.length + state.dynamicLists.length;

    const rm = document.getElementById("sidebar-response-mode");
    rm.textContent = state.responseMode;
    rm.className = "mono ts-state " + (state.responseMode === "live" ? "ts-state-danger" : state.responseMode === "dry_run" ? "ts-state-warn" : "ts-state-muted");
  }

  function navigateTo(viewId) {
    if (!VIEW_LABELS[viewId]) return;
    state.view = viewId;
    document.querySelectorAll(".ts-view").forEach((el) => el.classList.toggle("is-active", el.id === "view-" + viewId));
    document.querySelectorAll(".ts-nav-item").forEach((btn) => btn.classList.toggle("is-active", btn.dataset.nav === viewId));
    document.getElementById("ts-breadcrumb-current").textContent = VIEW_LABELS[viewId];

    // Close mobile sidebar
    document.getElementById("ts-sidebar").classList.remove("is-open");
    document.getElementById("ts-sidebar-backdrop").classList.remove("is-open");

    renderCurrentView();
    window.scrollTo({ top: 0, behavior: "auto" });
  }

  function renderCurrentView() {
    updateSidebarCounts();
    switch (state.view) {
      case "overview": renderOverview(); break;
      case "clients": renderClients(); break;
      case "queries": renderEvents(); break;
      case "alerts": renderAlerts(); renderWhitelist(); break;
      case "rules": renderRules(); renderSimSelect(); break;
      case "scoring": renderScoring(); break;
      case "lists": renderStaticLists(); renderDynamicLists(); renderImportTargets(); break;
      case "responses": renderResponses(); break;
      case "sentinel": renderSentinelClassifications(); renderPolicyAndBackups(); renderAuditHistory(); break;
    }
  }

  /* --------------------------------------------------------------------------
   * VIEW 1: OVERVIEW
   * -------------------------------------------------------------------------- */
  function renderOverview() {
    const cfg = getActiveScoringConfig();
    const scored = state.clients.map((c) => ({ client: c, res: clientScore(c, cfg) }));
    const openAlerts = state.alerts.filter((a) => a.state === "open");
    const urgentCount = scored.filter((x) => x.res.level === "urgent_review" || x.res.level === "review").length;
    const activeRules = state.rules.filter((r) => r.status === "active").length;
    const activeIndicators = state.lists.reduce((sum, l) => sum + (l.enabled ? l.entries.length : 0), 0);

    document.getElementById("overview-kpis").innerHTML = `
      <div class="ts-kpi-cell">
        <span class="ts-kpi-label">Monitored Clients</span>
        <span class="ts-kpi-value">${state.clients.length}</span>
        <span class="ts-kpi-sub">${urgentCount} in review or urgent tier</span>
      </div>
      <div class="ts-kpi-cell">
        <span class="ts-kpi-label">Open Alerts</span>
        <span class="ts-kpi-value">${openAlerts.length}</span>
        <span class="ts-kpi-sub">${openAlerts.filter((a) => a.severity === "critical").length} critical severity</span>
      </div>
      <div class="ts-kpi-cell">
        <span class="ts-kpi-label">Active Rules</span>
        <span class="ts-kpi-value">${activeRules}</span>
        <span class="ts-kpi-sub">${state.rules.filter((r) => r.status === "draft").length} draft awaiting activation</span>
      </div>
      <div class="ts-kpi-cell">
        <span class="ts-kpi-label">Enabled Indicators</span>
        <span class="ts-kpi-value">${activeIndicators}</span>
        <span class="ts-kpi-sub">${state.dynamicLists.length} dynamic client lists</span>
      </div>
    `;

    const bands = { urgent_review: 0, review: 0, high_priority: 0, alert: 0, recorded: 0 };
    scored.forEach((x) => { bands[x.res.level] = (bands[x.res.level] || 0) + 1; });
    const total = Math.max(1, scored.length);

    document.getElementById("overview-risk-dist").innerHTML = `
      <div class="ts-stack-bar" role="img" aria-label="Client risk distribution across five scoring bands">
        <div class="ts-stack-seg ts-stack-urgent" style="width:${(bands.urgent_review / total) * 100}%"></div>
        <div class="ts-stack-seg ts-stack-review" style="width:${(bands.review / total) * 100}%"></div>
        <div class="ts-stack-seg ts-stack-high" style="width:${(bands.high_priority / total) * 100}%"></div>
        <div class="ts-stack-seg ts-stack-alert" style="width:${(bands.alert / total) * 100}%"></div>
        <div class="ts-stack-seg ts-stack-recorded" style="width:${(bands.recorded / total) * 100}%"></div>
      </div>
      <div class="ts-legend">
        <span class="ts-legend-item"><span class="ts-legend-swatch ts-stack-urgent"></span>Urgent review (≥${cfg.urgent_review_threshold}): <strong class="mono">${bands.urgent_review}</strong></span>
        <span class="ts-legend-item"><span class="ts-legend-swatch ts-stack-review"></span>Review (≥${cfg.review_threshold}): <strong class="mono">${bands.review}</strong></span>
        <span class="ts-legend-item"><span class="ts-legend-swatch ts-stack-high"></span>High priority (≥${cfg.high_priority_threshold}): <strong class="mono">${bands.high_priority}</strong></span>
        <span class="ts-legend-item"><span class="ts-legend-swatch ts-stack-alert"></span>Alert (≥${cfg.alert_threshold}): <strong class="mono">${bands.alert}</strong></span>
        <span class="ts-legend-item"><span class="ts-legend-swatch ts-stack-recorded"></span>Recorded (&lt;${cfg.alert_threshold}): <strong class="mono">${bands.recorded}</strong></span>
      </div>
    `;

    const alertsBody = document.getElementById("overview-alerts-body");
    if (!openAlerts.length) {
      alertsBody.innerHTML = `<tr><td colspan="5" class="ts-empty">No open alerts requiring triage.</td></tr>`;
    } else {
      alertsBody.innerHTML = openAlerts.slice(0, 5).map((a) => `
        <tr class="is-clickable" data-inspect-client="${escapeHtml(a.client_id)}">
          <td><span class="mono ts-cell-primary">${escapeHtml(a.client_ip)}</span></td>
          <td>${escapeHtml(a.title)}<span class="ts-cell-sub mono">${escapeHtml(a.rule_id)} · ${escapeHtml(a.family)}</span></td>
          <td><span class="ts-tag ${severityTagClass(a.severity)}">${escapeHtml(a.severity)}</span></td>
          <td class="is-right mono ts-strong">${escapeHtml(a.score_at_emit)}</td>
          <td class="is-right"><button type="button" class="ts-btn-link" data-inspect-client="${escapeHtml(a.client_id)}">Inspect</button></td>
        </tr>
      `).join("");
    }

    const healthRows = [
      { name: "Threat-Sentinel API", endpoint: "/health/ready", state: "Ready", tone: "ts-state-ok", detail: "Session cookie proxy" },
      { name: "Analysis Cycle Engine", endpoint: "lease: 90s TTL", state: "Idle", tone: "ts-state-muted", detail: "Max 50 clients / 500 windows" },
      { name: "IP-Sentinel ASN / Geo", endpoint: "/health", state: "Loaded", tone: "ts-state-ok", detail: "GeoLite2-ASN + DB3 + City" },
      { name: "IP-Sentinel Proxy / Rep", endpoint: "/readyz", state: "Loaded", tone: "ts-state-ok", detail: "PX4 + 14 FireHOL + IPsum + ThreatFox" },
      { name: "Response Worker", endpoint: "mode", state: state.responseMode, tone: state.responseMode === "live" ? "ts-state-danger" : state.responseMode === "dry_run" ? "ts-state-warn" : "ts-state-muted", detail: "Lease TTL 30s" }
    ];

    document.getElementById("overview-health-list").innerHTML = healthRows.map((row) => `
      <div class="ts-row-item">
        <div>
          <div class="ts-strong">${escapeHtml(row.name)}</div>
          <div class="ts-small ts-muted">${escapeHtml(row.detail)} · <span class="mono">${escapeHtml(row.endpoint)}</span></div>
        </div>
        <span class="ts-state ${row.tone}">${escapeHtml(row.state)}</span>
      </div>
    `).join("");

    document.getElementById("overview-last-cycle").textContent = state.lastCycleAt
      ? "Last cycle: " + formatShortTime(state.lastCycleAt)
      : "Last cycle: ready";
  }

  function runAnalysisCycle() {
    const cfg = getActiveScoringConfig();
    let newSignals = 0;
    state.clients.forEach((c) => {
      const m = c.metrics["5m"];
      if (m && m.nxdomain_ratio >= 0.8 && m.known_replies >= 50) {
        newSignals += 1;
      }
    });
    state.lastCycleAt = new Date().toISOString();
    pushAudit("analysis.cycle", "Ran bounded cycle over " + state.clients.length + " clients (" + newSignals + " active window triggers).");
    recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/analysis/run", { window_sizes: ["1m", "5m", "15m", "1h", "24h"] }, 200, {
      status: "completed",
      clients_evaluated: state.clients.length,
      windows_processed: state.clients.length * 5,
      signals_observed: newSignals,
      active_scoring_threshold: cfg.alert_threshold
    });
    renderOverview();
    toast("Analysis cycle completed across " + state.clients.length + " clients.", "ok");
  }

  /* --------------------------------------------------------------------------
   * VIEW 2: CLIENTS INVENTORY + 6-TAB DETAIL DRAWER
   * -------------------------------------------------------------------------- */
  function getFilteredClients() {
    const cfg = getActiveScoringConfig();
    const q = state.clientsFilter.search.trim().toLowerCase();
    let rows = state.clients.map((c) => ({
      client: c,
      scoreRes: clientScore(c, cfg),
      openAlerts: clientOpenAlertCount(c.id)
    }));

    if (q) {
      rows = rows.filter((x) =>
        x.client.ip.toLowerCase().includes(q) ||
        x.client.hostname.toLowerCase().includes(q) ||
        x.client.subnet.toLowerCase().includes(q)
      );
    }
    if (state.clientsFilter.band !== "all") {
      rows = rows.filter((x) => x.scoreRes.level === state.clientsFilter.band);
    }
    if (state.clientsFilter.alert === "open") {
      rows = rows.filter((x) => x.openAlerts > 0);
    } else if (state.clientsFilter.alert === "none") {
      rows = rows.filter((x) => x.openAlerts === 0);
    }

    const s = state.clientsFilter.sort;
    rows.sort((a, b) => {
      if (s === "score_asc") return a.scoreRes.score - b.scoreRes.score;
      if (s === "queries_desc") return b.client.queries_24h - a.client.queries_24h;
      if (s === "last_seen") return Date.parse(b.client.last_seen) - Date.parse(a.client.last_seen);
      return b.scoreRes.score - a.scoreRes.score;
    });
    return rows;
  }

  function renderClients() {
    const rows = getFilteredClients();
    const visible = rows.slice(0, state.clientsLimit);
    const chipBar = document.getElementById("cl-chip-bar");
    const chips = [];

    if (state.clientsFilter.search) chips.push({ key: "search", label: "Search: " + state.clientsFilter.search });
    if (state.clientsFilter.band !== "all") chips.push({ key: "band", label: "Band: " + riskLabelText(state.clientsFilter.band) });
    if (state.clientsFilter.alert !== "all") chips.push({ key: "alert", label: "Alerts: " + state.clientsFilter.alert });

    chipBar.innerHTML = chips.map((ch) => `
      <span class="ts-filter-chip">${escapeHtml(ch.label)} <button type="button" data-cl-chip-rm="${ch.key}" aria-label="Remove filter">×</button></span>
    `).join("");

    const body = document.getElementById("clients-table-body");
    if (!visible.length) {
      body.innerHTML = `<tr><td colspan="8" class="ts-empty"><p class="ts-empty-title">No matching clients</p><p class="ts-empty-desc">Try clearing a filter chip or broadening your search.</p></td></tr>`;
    } else {
      body.innerHTML = visible.map(({ client, scoreRes, openAlerts }) => `
        <tr class="is-clickable" data-inspect-client="${escapeHtml(client.id)}">
          <td>
            <span class="mono ts-cell-primary">${escapeHtml(client.ip)}</span>
            <span class="ts-cell-sub">${escapeHtml(client.hostname)}${client.whitelisted ? " · whitelisted" : ""}</span>
          </td>
          <td><span class="ts-state ${riskToneClass(scoreRes.level)}">${escapeHtml(riskLabelText(scoreRes.level))}</span></td>
          <td class="is-right mono ts-strong">${scoreRes.score}</td>
          <td class="mono">${escapeHtml(scoreRes.confidence)}</td>
          <td class="is-right mono">${openAlerts}</td>
          <td class="is-right mono">${client.queries_24h.toLocaleString()}</td>
          <td class="mono ts-small">${escapeHtml(formatShortTime(client.last_seen))}</td>
          <td class="is-right"><button type="button" class="ts-btn-link" data-inspect-client="${escapeHtml(client.id)}">Open</button></td>
        </tr>
      `).join("");
    }

    document.getElementById("clients-cursor-info").textContent = "Showing " + visible.length + " of " + rows.length + " clients";
    document.getElementById("btn-clients-load-more").disabled = visible.length >= rows.length;
  }

  function openClientDrawer(clientId, initialTab) {
    const client = state.clients.find((c) => c.id === clientId);
    if (!client) return;
    state.drawerClientId = clientId;
    state.drawerClientTab = initialTab || "summary";
    recordApiCall("sentinel-api-proxy.lp", "GET", "/api/v1/clients/" + client.id + "/" + state.drawerClientTab, null, 200, { client_id: client.id, ip: client.ip });
    renderClientDrawer();
  }

  function renderClientDrawer() {
    const client = state.clients.find((c) => c.id === state.drawerClientId);
    if (!client) return;
    const cfg = getActiveScoringConfig();
    const res = clientScore(client, cfg);
    const tabs = [
      { id: "summary", label: "Summary" },
      { id: "risk", label: "Risk" },
      { id: "metrics", label: "Metrics" },
      { id: "alerts", label: "Alerts" },
      { id: "domains", label: "Domains" },
      { id: "timeline", label: "Timeline" }
    ];

    let tabHtml = "";
    if (state.drawerClientTab === "summary") {
      tabHtml = `
        <div class="ts-score-summary ts-mb-16">
          <div>
            <div class="ts-small ts-muted">Composite Risk Score</div>
            <div class="ts-score-big">${res.score}<span class="ts-small ts-muted" style="font-weight:400;"> / 1000</span></div>
          </div>
          <div>
            <div class="ts-state ${riskToneClass(res.level)}">${escapeHtml(riskLabelText(res.level))}</div>
            <div class="ts-small ts-muted">Confidence: <strong class="mono">${escapeHtml(res.confidence)}</strong> · ${escapeHtml(res.algorithm_version)}</div>
          </div>
        </div>
        <dl class="ts-kv-grid">
          <div class="ts-kv-item"><dt>Client IP</dt><dd class="mono">${escapeHtml(client.ip)}</dd></div>
          <div class="ts-kv-item"><dt>Hostname</dt><dd>${escapeHtml(client.hostname)}</dd></div>
          <div class="ts-kv-item"><dt>Subnet</dt><dd class="mono">${escapeHtml(client.subnet)}</dd></div>
          <div class="ts-kv-item"><dt>Queries (24h)</dt><dd class="mono">${client.queries_24h.toLocaleString()}</dd></div>
          <div class="ts-kv-item"><dt>Last Seen</dt><dd class="mono">${escapeHtml(formatTime(client.last_seen))}</dd></div>
          <div class="ts-kv-item"><dt>Protection Status</dt><dd>${client.whitelisted ? "Whitelisted" : "Standard monitoring"}</dd></div>
        </dl>
        <hr class="ts-hr" />
        <div class="ts-flex ts-flex-wrap">
          <button type="button" class="ts-btn" id="cd-jump-lookup">Inspect in IP-Sentinel</button>
          <button type="button" class="ts-btn" id="cd-jump-queries">Filter Query Log</button>
          <button type="button" class="ts-btn ts-btn-danger" id="cd-propose-restrict">Propose DNS Restriction</button>
        </div>
      `;
    } else if (state.drawerClientTab === "risk") {
      const entries = Object.entries(res.contributions).sort((a, b) => b[1].points - a[1].points);
      tabHtml = `
        <div class="ts-mb-16">
          <div class="ts-strong ts-mb-8">Confidence Reasoning</div>
          <div class="ts-notice">${escapeHtml(res.reasons.join(" "))}</div>
        </div>
        <div class="ts-strong ts-mb-12">Per-Family Decayed Contributions</div>
        ${entries.length ? `<div class="ts-bar-list">${entries.map(([fam, info]) => {
          const pct = Math.min(100, (info.points / Math.max(1, info.weight)) * 100);
          return `
            <div class="ts-bar-row">
              <div class="ts-bar-head">
                <span class="mono">${escapeHtml(fam)}</span>
                <span class="mono">${Math.round(info.points)} pts <span class="ts-muted">/ ${info.weight} weight · ${info.count} signal(s)</span></span>
              </div>
              <div class="ts-bar-track"><div class="ts-bar-fill ${pct > 80 ? "ts-bar-fill-danger" : pct > 50 ? "ts-bar-fill-warn" : ""}" style="width:${pct}%"></div></div>
            </div>
          `;
        }).join("")}</div>` : `<div class="ts-empty">No active family contributions inside the ${cfg.decay_half_life_seconds}s half-life window.</div>`}
        <hr class="ts-hr" />
        <div class="ts-strong ts-mb-8">Raw Signal Inputs</div>
        <pre class="ts-code">${escapeHtml(JSON.stringify(client.signals, null, 2))}</pre>
      `;
    } else if (state.drawerClientTab === "metrics") {
      const m = client.metrics[state.drawerClientWindow] || client.metrics["5m"];
      tabHtml = `
        <div class="ts-flex-between ts-mb-16">
          <span class="ts-strong">Windowed Behavioral Metrics</span>
          <div class="ts-segmented">
            ${["1m", "5m", "15m", "1h", "24h"].map((w) => `<button type="button" class="ts-seg-btn ${state.drawerClientWindow === w ? "is-active" : ""}" data-cd-win="${w}">${w}</button>`).join("")}
          </div>
        </div>
        <dl class="ts-kv-grid">
          <div class="ts-kv-item"><dt>Queries per minute</dt><dd class="mono">${m.queries_per_minute}</dd></div>
          <div class="ts-kv-item"><dt>Robust deviation (MAD)</dt><dd class="mono">${m.robust_deviation}</dd></div>
          <div class="ts-kv-item"><dt>NXDOMAIN ratio</dt><dd class="mono">${(m.nxdomain_ratio * 100).toFixed(1)}%</dd></div>
          <div class="ts-kv-item"><dt>Known replies</dt><dd class="mono">${m.known_replies.toLocaleString()}</dd></div>
          <div class="ts-kv-item"><dt>DGA candidate domains</dt><dd class="mono">${m.candidate_domains}</dd></div>
          <div class="ts-kv-item"><dt>Avg label length / entropy</dt><dd class="mono">${m.label_length} chars / ${m.entropy}</dd></div>
          <div class="ts-kv-item"><dt>Distinct subdomains</dt><dd class="mono">${m.distinct_subdomains}</dd></div>
          <div class="ts-kv-item"><dt>Beacon hits / interval CV</dt><dd class="mono">${m.beacon_hits} / ${m.interval_cv}</dd></div>
        </dl>
      `;
    } else if (state.drawerClientTab === "alerts") {
      const cAlerts = state.alerts.filter((a) => a.client_id === client.id);
      tabHtml = cAlerts.length ? `
        <div class="ts-row-list">
          ${cAlerts.map((a) => `
            <div class="ts-row-item">
              <div>
                <div class="ts-strong">${escapeHtml(a.title)}</div>
                <div class="ts-small ts-muted mono">${escapeHtml(a.id)} · ${escapeHtml(a.rule_id)} · score ${a.score_at_emit} · ${escapeHtml(a.state)}</div>
              </div>
              <button type="button" class="ts-btn ts-btn-sm" data-toggle-alert="${escapeHtml(a.id)}">${a.state === "open" ? "Close" : "Reopen"}</button>
            </div>
          `).join("")}
        </div>
      ` : `<div class="ts-empty">No alerts recorded for this client.</div>`;
    } else if (state.drawerClientTab === "domains") {
      tabHtml = `
        <div class="ts-table-wrap">
          <table class="ts-table">
            <thead>
              <tr><th>Domain</th><th>Type</th><th>Status</th><th class="is-right">Count</th><th class="is-right">Action</th></tr>
            </thead>
            <tbody>
              ${client.domains.map((d) => `
                <tr>
                  <td><span class="mono ts-cell-primary">${escapeHtml(d.domain)}</span>${d.ioc ? `<span class="ts-cell-sub ts-state-danger">IOC match: ${escapeHtml(d.list)}</span>` : ""}</td>
                  <td class="mono">${escapeHtml(d.qtype)}</td>
                  <td class="mono">${escapeHtml(d.status)}</td>
                  <td class="is-right mono">${d.count.toLocaleString()}</td>
                  <td class="is-right"><button type="button" class="ts-btn-link" data-quick-block="${escapeHtml(d.domain)}">Add to List</button></td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      `;
    } else if (state.drawerClientTab === "timeline") {
      tabHtml = `
        <div class="ts-row-list">
          ${client.timeline.map((t) => `
            <div class="ts-row-item">
              <div>
                <div class="ts-strong" style="font-weight:500;">${escapeHtml(t.text)}</div>
                <div class="ts-small ts-muted mono">${escapeHtml(t.kind)} · ${escapeHtml(formatTime(t.at))}</div>
              </div>
            </div>
          `).join("")}
        </div>
      `;
    }

    openDrawer({
      wide: true,
      title: client.ip,
      sub: client.hostname + " · " + client.subnet,
      body: `
        <div class="ts-tabs" role="tablist">
          ${tabs.map((t) => `<button type="button" class="ts-tab ${state.drawerClientTab === t.id ? "is-active" : ""}" data-cd-tab="${t.id}">${escapeHtml(t.label)}</button>`).join("")}
        </div>
        ${tabHtml}
      `,
      foot: `<button type="button" class="ts-btn" id="cd-close-btn">Done</button>`,
      onMount: () => {
        document.getElementById("cd-close-btn")?.addEventListener("click", closeDrawer);
        document.querySelectorAll("[data-cd-tab]").forEach((btn) => {
          btn.addEventListener("click", () => {
            state.drawerClientTab = btn.dataset.cdTab;
            recordApiCall("sentinel-api-proxy.lp", "GET", "/api/v1/clients/" + client.id + "/" + state.drawerClientTab, null, 200, { client_id: client.id });
            renderClientDrawer();
          });
        });
        document.querySelectorAll("[data-cd-win]").forEach((btn) => {
          btn.addEventListener("click", () => {
            state.drawerClientWindow = btn.dataset.cdWin;
            renderClientDrawer();
          });
        });
        document.querySelectorAll("[data-toggle-alert]").forEach((btn) => {
          btn.addEventListener("click", () => {
            toggleAlertState(btn.dataset.toggleAlert);
            renderClientDrawer();
          });
        });
        document.querySelectorAll("[data-quick-block]").forEach((btn) => {
          btn.addEventListener("click", () => {
            const target = state.lists.find((l) => l.id === "c2-blocklist");
            const dom = btn.dataset.quickBlock;
            if (target && !target.entries.some((e) => e.value === dom)) {
              target.entries.unshift({ value: dom, type: "Domain", added_at: new Date().toISOString(), matches: 0 });
              recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/lists/c2-blocklist/entries", { entries: [dom] }, 200, { added: 1 });
              toast("Added " + dom + " to C2 Infrastructure Blocklist.", "ok");
            } else {
              toast(dom + " is already in C2 Infrastructure Blocklist.");
            }
          });
        });
        document.getElementById("cd-jump-lookup")?.addEventListener("click", () => {
          closeDrawer();
          navigateTo("sentinel");
          document.getElementById("lookup-input").value = client.ip;
          runIpLookup(client.ip);
        });
        document.getElementById("cd-jump-queries")?.addEventListener("click", () => {
          closeDrawer();
          state.eventsFilter.client = client.ip;
          state.eventsPage = 0;
          document.getElementById("ev-filter-client").value = client.ip;
          navigateTo("queries");
        });
        document.getElementById("cd-propose-restrict")?.addEventListener("click", () => {
          const protectedHit = client.whitelisted;
          const rsp = {
            id: "rsp-" + (305 + state.responses.length),
            policy_version: "restrict_client_dns",
            kind: "restrict_client_dns",
            target: client.ip,
            client_ip: client.ip,
            state: protectedHit ? "failed" : state.responseMode === "disabled" ? "failed" : "claimed",
            attempts: 1,
            max_attempts: 3,
            idempotency_key: "idem-restrict-" + client.ip.replace(/\./g, "-"),
            refusal_code: protectedHit ? "protection_active" : state.responseMode === "disabled" ? "mode_disabled" : "",
            created_at: new Date().toISOString()
          };
          state.responses.unshift(rsp);
          recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/response/actions", rsp, 200, rsp);
          toast(rsp.refusal_code ? "Proposal refused: " + rsp.refusal_code : "Restriction proposal queued for " + client.ip + ".", rsp.refusal_code ? "warn" : "ok");
        });
      }
    });
  }

  /* --------------------------------------------------------------------------
   * VIEW 3: QUERY LOG / EVENTS (30-day window check + cursor pages + CSV)
   * -------------------------------------------------------------------------- */
  function validateEventDateRange() {
    const from = Date.parse(state.eventsFilter.from + "T00:00:00Z");
    const to = Date.parse(state.eventsFilter.to + "T23:59:59Z");
    if (isNaN(from) || isNaN(to)) return "Invalid date format.";
    if (from > to) return "Start date must be on or before end date (400 invalid_time_range).";
    const days = (to - from) / (1000 * 60 * 60 * 24);
    if (days > 30) return "Query range exceeds the 30-day Threat-Sentinel maximum (" + Math.ceil(days) + " days selected).";
    return "";
  }

  function getFilteredEvents() {
    const f = state.eventsFilter;
    const err = validateEventDateRange();
    if (err) return { rows: [], error: err };

    const fromMs = Date.parse(f.from + "T00:00:00Z");
    const toMs = Date.parse(f.to + "T23:59:59Z");
    let rows = state.events.filter((ev) => {
      const t = Date.parse(ev.timestamp);
      if (t < fromMs || t > toMs) return false;
      if (f.domain && !ev.domain.toLowerCase().includes(f.domain.toLowerCase())) return false;
      if (f.client && !ev.client_ip.includes(f.client.trim())) return false;
      if (f.type && ev.query_type !== f.type) return false;
      if (f.status && ev.status !== f.status) return false;
      if (ev.risk_score < (Number(f.minRisk) || 0)) return false;
      return true;
    });

    rows.sort((a, b) => {
      if (f.sort === "time_asc") return Date.parse(a.timestamp) - Date.parse(b.timestamp);
      if (f.sort === "risk_desc") return b.risk_score - a.risk_score;
      return Date.parse(b.timestamp) - Date.parse(a.timestamp);
    });
    return { rows, error: "" };
  }

  function renderEvents() {
    const { rows, error } = getFilteredEvents();
    const errBox = document.getElementById("ev-range-error");
    if (error) {
      errBox.style.display = "flex";
      errBox.textContent = error;
    } else {
      errBox.style.display = "none";
      errBox.textContent = "";
    }

    const f = state.eventsFilter;
    const chips = [];
    if (f.domain) chips.push({ key: "domain", label: "Domain: " + f.domain });
    if (f.client) chips.push({ key: "client", label: "Client: " + f.client });
    if (f.type) chips.push({ key: "type", label: "Type: " + f.type });
    if (f.status) chips.push({ key: "status", label: "Status: " + f.status });
    if (Number(f.minRisk) > 0) chips.push({ key: "minRisk", label: "Risk ≥ " + f.minRisk });

    document.getElementById("ev-chip-bar").innerHTML = chips.map((ch) => `
      <span class="ts-filter-chip">${escapeHtml(ch.label)} <button type="button" data-ev-chip-rm="${ch.key}" aria-label="Remove filter">×</button></span>
    `).join("");

    const totalPages = Math.max(1, Math.ceil(rows.length / state.eventsPageSize));
    if (state.eventsPage >= totalPages) state.eventsPage = totalPages - 1;
    const start = state.eventsPage * state.eventsPageSize;
    const slice = rows.slice(start, start + state.eventsPageSize);

    const body = document.getElementById("events-table-body");
    if (!slice.length) {
      body.innerHTML = `<tr><td colspan="7" class="ts-empty">${error ? "Adjust your time window to view events." : "No DNS events match the current filters."}</td></tr>`;
    } else {
      body.innerHTML = slice.map((ev) => `
        <tr class="is-clickable" data-ev-id="${escapeHtml(ev.id)}">
          <td class="mono ts-small">${escapeHtml(formatTime(ev.timestamp))}</td>
          <td class="mono">${escapeHtml(ev.client_ip)}</td>
          <td class="mono ts-cell-primary">${escapeHtml(ev.domain)}</td>
          <td class="mono">${escapeHtml(ev.query_type)}</td>
          <td><span class="ts-state ${ev.status === "NXDOMAIN" || ev.status === "REFUSED" ? "ts-state-warn" : ev.status === "SERVFAIL" || ev.status === "TIMEOUT" ? "ts-state-danger" : "ts-state-ok"}">${escapeHtml(ev.status)}</span></td>
          <td class="mono ts-small">${ev.matched_rule ? escapeHtml(ev.matched_rule) : "—"}${ev.list_match ? " · " + escapeHtml(ev.list_match) : ""}</td>
          <td class="is-right mono ts-strong">${ev.risk_score}</td>
        </tr>
      `).join("");
    }

    document.getElementById("events-page-info").textContent = "Page " + (state.eventsPage + 1) + " of " + totalPages + " · " + rows.length + " events";
    document.getElementById("btn-events-prev").disabled = state.eventsPage === 0;
    document.getElementById("btn-events-next").disabled = state.eventsPage >= totalPages - 1;
  }

  function exportEventsCsv() {
    const { rows, error } = getFilteredEvents();
    if (error) return toast(error, "danger");
    const header = ["id", "timestamp", "client_ip", "domain", "query_type", "status", "risk_score", "matched_rule", "list_match"];
    const csvCell = (v) => `"${String(v == null ? "" : v).replace(/"/g, '""')}"`;
    const csv = [header.join(","), ...rows.map((r) => header.map((k) => csvCell(r[k])).join(","))].join("\n");
    downloadFile("threat-sentinel-events.csv", csv, "text/csv;charset=utf-8");
    recordApiCall("sentinel-api-proxy.lp", "GET", "/api/v1/events/export", null, 200, { export: true, content_type: "text/csv", rows: rows.length });
    toast("Exported " + rows.length + " events to CSV.", "ok");
  }

  /* --------------------------------------------------------------------------
   * VIEW 4: ALERTS & WHITELIST
   * -------------------------------------------------------------------------- */
  function toggleAlertState(alertId) {
    const a = state.alerts.find((x) => x.id === alertId);
    if (!a) return;
    a.state = a.state === "open" ? "closed" : "open";
    a.closed_at = a.state === "closed" ? new Date().toISOString() : undefined;
    recordApiCall("sentinel-api-proxy.lp", "PATCH", "/api/v1/alerts/" + a.id, { state: a.state }, 200, a);
    updateSidebarCounts();
    renderAlerts();
    toast("Alert " + a.id + " marked " + a.state + ".", "ok");
  }

  function renderAlerts() {
    let rows = state.alerts.slice();
    if (state.alertFilter.state !== "all") rows = rows.filter((a) => a.state === state.alertFilter.state);
    if (state.alertFilter.severity !== "all") rows = rows.filter((a) => a.severity === state.alertFilter.severity);

    const body = document.getElementById("alerts-table-body");
    if (!rows.length) {
      body.innerHTML = `<tr><td colspan="7" class="ts-empty">No alerts match these filters.</td></tr>`;
      return;
    }
    body.innerHTML = rows.map((a) => `
      <tr>
        <td class="mono ts-small">${escapeHtml(a.id)}</td>
        <td><button type="button" class="ts-btn-link mono" data-inspect-client="${escapeHtml(a.client_id)}">${escapeHtml(a.client_ip)}</button></td>
        <td><span class="ts-cell-primary">${escapeHtml(a.title)}</span><span class="ts-cell-sub mono">${escapeHtml(a.rule_id)} · ${escapeHtml(a.family)}</span></td>
        <td><span class="ts-tag ${severityTagClass(a.severity)}">${escapeHtml(a.severity)}</span></td>
        <td><span class="ts-state ${a.state === "open" ? "ts-state-warn" : "ts-state-muted"}">${escapeHtml(a.state)}</span></td>
        <td class="is-right mono ts-strong">${a.score_at_emit}</td>
        <td class="is-right ts-nowrap">
          <button type="button" class="ts-btn ts-btn-sm" data-alert-toggle="${escapeHtml(a.id)}">${a.state === "open" ? "Close" : "Reopen"}</button>
        </td>
      </tr>
    `).join("");
  }

  function renderWhitelist() {
    const body = document.getElementById("whitelist-table-body");
    if (!state.whitelist.length) {
      body.innerHTML = `<tr><td colspan="7" class="ts-empty">No whitelist suppression entries configured.</td></tr>`;
      return;
    }
    body.innerHTML = state.whitelist.map((w) => `
      <tr>
        <td class="mono ts-small">${escapeHtml(w.kind)}</td>
        <td class="mono ts-cell-primary">${escapeHtml(w.value)}</td>
        <td>${escapeHtml(w.reason)}</td>
        <td class="mono ts-small">${escapeHtml(formatTime(w.expires_at))}</td>
        <td class="is-right mono">r${w.revision}</td>
        <td><span class="ts-state ${w.active ? "ts-state-ok" : "ts-state-muted"}">${w.active ? "active" : "revoked"}</span></td>
        <td class="is-right">${w.active ? `<button type="button" class="ts-btn ts-btn-sm ts-btn-danger" data-wl-revoke="${escapeHtml(w.id)}">Revoke</button>` : "—"}</td>
      </tr>
    `).join("");
  }

  function openAddWhitelistModal() {
    openModal({
      title: "Add Whitelist Entry",
      body: `
        <div class="ts-form-grid">
          <div class="ts-field">
            <label class="ts-label" for="wl-kind">Entry kind</label>
            <select id="wl-kind" class="ts-select">
              <option value="domain">domain</option>
              <option value="client_ip">client_ip</option>
              <option value="cidr">cidr</option>
            </select>
          </div>
          <div class="ts-field">
            <label class="ts-label" for="wl-exp">Expires (UTC date)</label>
            <input id="wl-exp" class="ts-input mono" type="date" value="2027-12-31" />
          </div>
          <div class="ts-field ts-form-span-2">
            <label class="ts-label" for="wl-value">Value</label>
            <input id="wl-value" class="ts-input mono" type="text" placeholder="e.g. updates.internal.local or 10.20.20.9" />
          </div>
          <div class="ts-field ts-form-span-2">
            <label class="ts-label" for="wl-reason">Reason</label>
            <input id="wl-reason" class="ts-input" type="text" placeholder="Required audit justification" />
          </div>
        </div>
      `,
      foot: `
        <button type="button" class="ts-btn" id="wl-cancel">Cancel</button>
        <button type="button" class="ts-btn ts-btn-primary" id="wl-save">Create Entry</button>
      `,
      onMount: () => {
        document.getElementById("wl-cancel").addEventListener("click", closeModal);
        document.getElementById("wl-save").addEventListener("click", () => {
          const kind = document.getElementById("wl-kind").value;
          const value = document.getElementById("wl-value").value.trim();
          const exp = document.getElementById("wl-exp").value;
          const reason = document.getElementById("wl-reason").value.trim();
          if (!value || !reason) return toast("Value and reason are required.", "warn");
          const entry = {
            id: "wl-" + String(state.whitelist.length + 1).padStart(3, "0"),
            kind, value,
            expires_at: exp ? exp + "T23:59:59Z" : "2027-12-31T23:59:59Z",
            reason, revision: 1, active: true, created_at: new Date().toISOString()
          };
          state.whitelist.unshift(entry);
          recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/whitelist", entry, 200, entry);
          pushAudit("whitelist.create", "Added whitelist " + kind + " " + value + ".");
          closeModal();
          renderWhitelist();
          toast("Whitelist entry created.", "ok");
        });
      }
    });
  }

  function openRevokeWhitelistModal(wlId) {
    const entry = state.whitelist.find((w) => w.id === wlId);
    if (!entry) return;
    openModal({
      title: "Revoke Whitelist Entry (" + entry.value + ")",
      body: `
        <div class="ts-notice ts-mb-16">Optimistic concurrency check: supply matching revision <strong class="mono">${entry.revision}</strong> and a revocation reason.</div>
        <div class="ts-form-grid">
          <div class="ts-field">
            <label class="ts-label" for="wlr-rev">Expected revision</label>
            <input id="wlr-rev" class="ts-input mono" type="number" value="${entry.revision}" />
          </div>
          <div class="ts-field ts-form-span-2">
            <label class="ts-label" for="wlr-reason">Revocation reason</label>
            <input id="wlr-reason" class="ts-input" type="text" placeholder="Why is this protection being removed?" />
          </div>
        </div>
      `,
      foot: `
        <button type="button" class="ts-btn" id="wlr-cancel">Cancel</button>
        <button type="button" class="ts-btn ts-btn-danger-solid" id="wlr-confirm">Revoke</button>
      `,
      onMount: () => {
        document.getElementById("wlr-cancel").addEventListener("click", closeModal);
        document.getElementById("wlr-confirm").addEventListener("click", () => {
          const rev = Number(document.getElementById("wlr-rev").value);
          const reason = document.getElementById("wlr-reason").value.trim();
          if (rev !== entry.revision) {
            recordApiCall("sentinel-api-proxy.lp", "DELETE", "/api/v1/whitelist/" + entry.id, { revision: rev, reason }, 409, null, { code: "revision_conflict", message: "Expected revision " + entry.revision });
            return toast("409 revision_conflict: expected revision " + entry.revision + ".", "danger");
          }
          if (!reason) return toast("Revocation reason is required.", "warn");
          entry.active = false;
          entry.revision += 1;
          recordApiCall("sentinel-api-proxy.lp", "DELETE", "/api/v1/whitelist/" + entry.id, { revision: rev, reason }, 200, entry);
          pushAudit("whitelist.revoke", "Revoked whitelist " + entry.value + ": " + reason);
          closeModal();
          renderWhitelist();
          toast("Revoked " + entry.value + ".", "ok");
        });
      }
    });
  }

  /* --------------------------------------------------------------------------
   * VIEW 5: DETECTION RULES + SIMULATION + RE2 VALIDATOR
   * -------------------------------------------------------------------------- */
  function renderRules() {
    const q = state.ruleFilter.search.trim().toLowerCase();
    let rows = state.rules.slice();
    if (state.ruleFilter.status !== "all") rows = rows.filter((r) => r.status === state.ruleFilter.status);
    if (q) rows = rows.filter((r) => r.rule_id.toLowerCase().includes(q) || r.family.toLowerCase().includes(q));

    const body = document.getElementById("rules-table-body");
    if (!rows.length) {
      body.innerHTML = `<tr><td colspan="7" class="ts-empty">No rules match the current filter.</td></tr>`;
      return;
    }

    body.innerHTML = rows.map((r) => `
      <tr>
        <td>
          <span class="mono ts-cell-primary">${escapeHtml(r.rule_id)}</span>
          <span class="ts-cell-sub mono">hash ${escapeHtml(r.definition_hash.slice(0, 12))}</span>
        </td>
        <td class="mono">${escapeHtml(r.family)}</td>
        <td class="mono">${escapeHtml(r.window_size)} / ${r.cooldown_seconds}s</td>
        <td><span class="ts-tag ${severityTagClass(r.severity)}">${escapeHtml(r.severity)}</span></td>
        <td><span class="ts-state ${r.status === "active" ? "ts-state-ok" : r.status === "draft" ? "ts-state-info" : "ts-state-muted"}">${escapeHtml(r.status)}</span></td>
        <td class="is-right mono">v${r.version} · r${r.edit_revision}</td>
        <td class="is-right ts-nowrap">
          <div class="ts-flex" style="justify-content:flex-end;">
            <button type="button" class="ts-btn ts-btn-sm" data-rule-history="${escapeHtml(r.rule_id)}">History</button>
            ${r.status === "draft" ? `<button type="button" class="ts-btn ts-btn-sm ts-btn-primary" data-rule-activate="${escapeHtml(r.rule_id)}">Activate</button>` : ""}
            ${r.status === "active" ? `<button type="button" class="ts-btn ts-btn-sm" data-rule-retire="${escapeHtml(r.rule_id)}">Retire</button>` : ""}
            ${r.status !== "archived" ? `<button type="button" class="ts-btn ts-btn-sm ts-btn-danger" data-rule-archive="${escapeHtml(r.rule_id)}">Archive</button>` : ""}
          </div>
        </td>
      </tr>
    `).join("");
  }

  function renderSimSelect() {
    const sel = document.getElementById("sim-rule-select");
    if (!sel) return;
    sel.innerHTML = state.rules.map((r) => `<option value="${escapeHtml(r.rule_id)}">${escapeHtml(r.rule_id)} (v${r.version}, ${escapeHtml(r.status)})</option>`).join("");
  }

  function openRuleHistoryDrawer(ruleId) {
    const r = state.rules.find((x) => x.rule_id === ruleId);
    if (!r) return;
    openDrawer({
      title: r.rule_id,
      sub: "Family: " + r.family + " · Hash: " + r.definition_hash,
      body: `
        <div class="ts-strong ts-mb-8">Active Conditions</div>
        <pre class="ts-code ts-mb-16">${escapeHtml(JSON.stringify(r.conditions, null, 2))}</pre>
        <div class="ts-strong ts-mb-8">Version History</div>
        <div class="ts-row-list">
          ${r.history.map((h) => `
            <div class="ts-row-item" style="flex-direction:column; align-items:stretch; gap:8px;">
              <div class="ts-flex-between">
                <span class="mono ts-strong">v${h.version} · ${escapeHtml(h.status)}</span>
                <span class="ts-small ts-muted mono">${escapeHtml(formatTime(h.edited_at))}</span>
              </div>
              <div class="ts-small">${escapeHtml(h.reason)}</div>
              <pre class="ts-code">${escapeHtml(JSON.stringify(h.conditions, null, 2))}</pre>
            </div>
          `).join("")}
        </div>
      `,
      foot: `<button type="button" class="ts-btn" data-drawer-close="1">Close</button>`
    });
  }

  function openRuleSchemasDrawer() {
    openDrawer({
      title: "Detector Registry Schemas",
      sub: "GET /api/v1/rule-schemas — validated condition bounds",
      body: DATA.RULE_SCHEMAS.map((s) => `
        <div class="ts-mb-16">
          <div class="ts-flex-between ts-mb-8">
            <span class="mono ts-strong">${escapeHtml(s.detector_id)}</span>
            <span class="ts-small ts-muted mono">${escapeHtml(s.family)}</span>
          </div>
          <p class="ts-small ts-muted" style="margin:0 0 8px;">${escapeHtml(s.description)}</p>
          <pre class="ts-code">${escapeHtml(JSON.stringify(s.conditions, null, 2))}</pre>
        </div>
      `).join(""),
      foot: `<button type="button" class="ts-btn" data-drawer-close="1">Close</button>`
    });
  }

  function openCreateRuleModal() {
    const renderCondInputs = (detectorId) => {
      const schema = DATA.RULE_SCHEMAS.find((s) => s.detector_id === detectorId);
      if (!schema) return "";
      return schema.conditions.map((c) => {
        if (c.type === "boolean") {
          return `<label class="ts-checkbox-row ts-form-span-2"><input type="checkbox" data-cond-key="${c.key}" ${c.defaultValue ? "checked" : ""} /> <span>${escapeHtml(c.label)}</span></label>`;
        }
        if (c.type === "list") {
          return `<div class="ts-field ts-form-span-2"><label class="ts-label">${escapeHtml(c.label)}</label><input class="ts-input mono" data-cond-key="${c.key}" data-cond-type="list" value="${escapeHtml((c.defaultValue || []).join(", "))}" /></div>`;
        }
        return `
          <div class="ts-field">
            <label class="ts-label">${escapeHtml(c.label)}</label>
            <input class="ts-input mono" type="number" data-cond-key="${c.key}" min="${c.min}" max="${c.max}" step="${c.step}" value="${c.defaultValue}" />
            <span class="ts-hint">Bounds: ${c.min}–${c.max}</span>
          </div>
        `;
      }).join("");
    };

    openModal({
      title: "Create Draft Detection Rule",
      body: `
        <div class="ts-form-grid">
          <div class="ts-field">
            <label class="ts-label" for="nr-id">Rule ID</label>
            <input id="nr-id" class="ts-input mono" type="text" placeholder="e.g. dga.custom-check" value="dga.custom-check" />
            <span class="ts-hint">Pattern: ^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$</span>
          </div>
          <div class="ts-field">
            <label class="ts-label" for="nr-detector">Detector template</label>
            <select id="nr-detector" class="ts-select">
              ${DATA.RULE_SCHEMAS.map((s) => `<option value="${s.detector_id}">${s.detector_id} (${s.family})</option>`).join("")}
            </select>
          </div>
          <div class="ts-field">
            <label class="ts-label" for="nr-window">Window size</label>
            <select id="nr-window" class="ts-select">
              <option value="1m">1m</option><option value="5m" selected>5m</option><option value="15m">15m</option><option value="1h">1h</option><option value="24h">24h</option>
            </select>
          </div>
          <div class="ts-field">
            <label class="ts-label" for="nr-cooldown">Cooldown (seconds)</label>
            <input id="nr-cooldown" class="ts-input mono" type="number" min="0" value="1800" />
          </div>
          <div class="ts-field">
            <label class="ts-label" for="nr-severity">Severity</label>
            <select id="nr-severity" class="ts-select">
              <option value="low">low</option><option value="medium" selected>medium</option><option value="high">high</option>
            </select>
          </div>
          <div class="ts-field">
            <label class="ts-label" for="nr-reason">Change reason</label>
            <input id="nr-reason" class="ts-input" type="text" value="Draft tuning rule" />
          </div>
        </div>
        <hr class="ts-hr" />
        <div class="ts-strong ts-small ts-mb-12">Detector Conditions</div>
        <div id="nr-conds" class="ts-form-grid">${renderCondInputs(DATA.RULE_SCHEMAS[0].detector_id)}</div>
      `,
      foot: `
        <button type="button" class="ts-btn" id="nr-cancel">Cancel</button>
        <button type="button" class="ts-btn ts-btn-primary" id="nr-save">Create Draft</button>
      `,
      onMount: () => {
        document.getElementById("nr-cancel").addEventListener("click", closeModal);
        document.getElementById("nr-detector").addEventListener("change", (e) => {
          document.getElementById("nr-conds").innerHTML = renderCondInputs(e.target.value);
        });
        document.getElementById("nr-save").addEventListener("click", () => {
          const ruleId = document.getElementById("nr-id").value.trim();
          if (!/^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$/.test(ruleId)) {
            return toast("Rule ID violates ^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$ pattern.", "danger");
          }
          if (state.rules.some((r) => r.rule_id === ruleId)) {
            return toast("Rule ID already exists in catalog.", "warn");
          }
          const detector = DATA.RULE_SCHEMAS.find((s) => s.detector_id === document.getElementById("nr-detector").value);
          const conditions = {};
          document.querySelectorAll("[data-cond-key]").forEach((el) => {
            const k = el.dataset.condKey;
            if (el.type === "checkbox") conditions[k] = el.checked;
            else if (el.dataset.condType === "list") conditions[k] = el.value.split(",").map((s) => s.trim()).filter(Boolean);
            else conditions[k] = Number(el.value);
          });
          const newRule = {
            rule_id: ruleId,
            version: 1,
            edit_revision: 1,
            family: detector.family,
            status: "draft",
            window_size: document.getElementById("nr-window").value,
            cooldown_seconds: Math.max(0, Number(document.getElementById("nr-cooldown").value) || 0),
            severity: document.getElementById("nr-severity").value,
            definition_hash: fakeHash(ruleId + JSON.stringify(conditions)),
            updated_at: new Date().toISOString(),
            conditions,
            history: [{ version: 1, status: "draft", edited_at: new Date().toISOString(), reason: document.getElementById("nr-reason").value.trim() || "Created draft", conditions }]
          };
          state.rules.unshift(newRule);
          recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/rules", newRule, 200, newRule);
          pushAudit("rule.create", "Created draft rule " + ruleId + ".");
          closeModal();
          renderRules();
          renderSimSelect();
          updateSidebarCounts();
          toast("Draft rule " + ruleId + " created.", "ok");
        });
      }
    });
  }

  function runRuleSimulation() {
    const ruleId = document.getElementById("sim-rule-select").value;
    const win = document.getElementById("sim-window-select").value;
    const rule = state.rules.find((r) => r.rule_id === ruleId);
    if (!rule) return;

    const matched = [];
    state.clients.forEach((c) => {
      const m = c.metrics[win] || c.metrics["5m"];
      const cond = rule.conditions;
      let hit = false;
      let evidence = {};
      if (rule.family === "behavioral") {
        hit = m.queries_per_minute >= cond.minimum_queries_per_minute && m.robust_deviation >= cond.minimum_robust_deviation;
        evidence = { qpm: m.queries_per_minute, robust_deviation: m.robust_deviation };
      } else if (rule.family === "dns_response") {
        hit = m.known_replies >= cond.minimum_known_replies && m.nxdomain_ratio >= cond.minimum_ratio;
        evidence = { known_replies: m.known_replies, nxdomain_ratio: m.nxdomain_ratio };
      } else if (rule.family === "dga") {
        hit = m.candidate_domains >= cond.minimum_candidate_domains && m.label_length >= cond.minimum_label_length && m.entropy >= cond.minimum_entropy && m.nxdomain_ratio >= cond.minimum_nxdomain_ratio;
        evidence = { candidate_domains: m.candidate_domains, entropy: m.entropy, nxdomain_ratio: m.nxdomain_ratio };
      } else if (rule.family === "dns_tunneling") {
        hit = m.distinct_subdomains >= cond.minimum_distinct_subdomains && m.subdomain_length >= cond.minimum_subdomain_length && m.entropy >= cond.minimum_entropy;
        evidence = { distinct_subdomains: m.distinct_subdomains, subdomain_length: m.subdomain_length, entropy: m.entropy };
      } else if (rule.family === "beaconing") {
        hit = m.beacon_hits >= cond.minimum_hits && m.span_minutes >= cond.minimum_span_minutes && m.mean_interval_seconds >= cond.minimum_mean_interval_seconds && m.interval_cv <= cond.maximum_interval_cv;
        evidence = { beacon_hits: m.beacon_hits, span_minutes: m.span_minutes, interval_cv: m.interval_cv };
      }
      if (hit) matched.push({ client: c.ip, hostname: c.hostname, evidence });
    });

    const out = { rule_id: rule.rule_id, window_size: win, matched_clients: matched.length, findings: matched, persisted: false };
    recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/rules/simulate", { rule_id: rule.rule_id, window: win }, 200, out);

    document.getElementById("sim-results").innerHTML = `
      <div class="ts-notice ${matched.length ? "ts-notice-info" : "ts-notice-ok"} ts-mb-12">
        <span>Dry-run complete for <strong class="mono">${escapeHtml(rule.rule_id)}</strong> over <strong>${escapeHtml(win)}</strong>: <strong>${matched.length}</strong> client(s) matched (zero signals persisted).</span>
      </div>
      ${matched.length ? `<pre class="ts-code">${escapeHtml(JSON.stringify(out, null, 2))}</pre>` : ""}
    `;
  }

  function validateRe2Pattern(pattern) {
    const errors = [];
    const bytes = new Blob([pattern]).size;
    if (!pattern) errors.push("Pattern cannot be empty.");
    if (bytes > 1024) errors.push("Pattern exceeds MAX_PATTERN_BYTES (1024 bytes, got " + bytes + ").");
    const altBranches = (pattern.match(/\|/g) || []).length + 1;
    if (altBranches > 100) errors.push("Alternation branches exceed MAX_ALTERNATION_BRANCHES (100).");
    if (/\(\?[=!<]/.test(pattern)) errors.push("Lookaround assertions are unsupported in RE2 mode.");
    if (/\\[1-9]/.test(pattern)) errors.push("Backreferences (\\1..\\9) are unsupported in RE2 mode.");
    if (/\(\?>/.test(pattern)) errors.push("Atomic groups are unsupported in RE2 mode.");
    if (/[*+?]\{|\}[+]|\+\+|\?\+/.test(pattern)) errors.push("Possessive quantifiers are unsupported in RE2 mode.");
    if (/\\[pP]\{/.test(pattern)) errors.push("Unicode property escapes are unsupported in RE2 mode.");
    const quantRegex = /\{(\d+)(?:,(\d*))?\}/g;
    let qm;
    while ((qm = quantRegex.exec(pattern)) !== null) {
      const upper = Number(qm[2] || qm[1]);
      if (upper > 1000) errors.push("Quantifier upper bound " + upper + " exceeds MAX_QUANTIFIER_UPPER_BOUND (1000).");
    }
    let compiled = null;
    if (!errors.length) {
      try {
        compiled = new RegExp(pattern, "i");
      } catch (e) {
        errors.push("Syntax error: " + e.message);
      }
    }
    return { valid: !errors.length, errors, bytes, altBranches, compiled };
  }

  function runRe2Check() {
    const pattern = document.getElementById("re2-pattern-input").value;
    const res = validateRe2Pattern(pattern);
    const statusBox = document.getElementById("re2-status");
    const matchesBox = document.getElementById("re2-matches");

    if (!res.valid) {
      statusBox.innerHTML = `<div class="ts-notice ts-notice-danger"><div><strong>Rejected by RE2 guardrails:</strong><br/>${res.errors.map(escapeHtml).join("<br/>")}</div></div>`;
      matchesBox.innerHTML = "";
      return;
    }

    const sampleDomains = Array.from(new Set(state.events.map((e) => e.domain)));
    const matched = sampleDomains.filter((d) => res.compiled.test(d));
    statusBox.innerHTML = `<div class="ts-notice ts-notice-ok"><span>Valid bounded RE2 pattern · ${res.bytes} / 1024 bytes · ${res.altBranches} / 100 alternation branches · matched <strong>${matched.length}</strong> of ${sampleDomains.length} observed domains.</span></div>`;
    matchesBox.innerHTML = `
      <div class="ts-table-wrap">
        <table class="ts-table">
          <thead><tr><th>Domain</th><th>Result</th></tr></thead>
          <tbody>
            ${sampleDomains.slice(0, 12).map((d) => {
              const hit = res.compiled.test(d);
              return `<tr><td class="mono">${escapeHtml(d)}</td><td><span class="ts-state ${hit ? "ts-state-info" : "ts-state-muted"}">${hit ? "matched" : "no match"}</span></td></tr>`;
            }).join("")}
          </tbody>
        </table>
      </div>
    `;
  }

  /* --------------------------------------------------------------------------
   * VIEW 6: SCORING ENGINE + LIVE CALCULATOR
   * -------------------------------------------------------------------------- */
  function validateScoringConfig(cfg) {
    const errs = [];
    const hl = Number(cfg.decay_half_life_seconds);
    if (isNaN(hl) || hl < 60 || hl > 31536000) errs.push("decay_half_life_seconds must be between 60 and 31,536,000.");
    if (Number(cfg.minimum_independent_families_for_high_confidence) < 2) errs.push("minimum_independent_families_for_high_confidence must be ≥ 2.");
    const a = Number(cfg.alert_threshold);
    const h = Number(cfg.high_priority_threshold);
    const r = Number(cfg.review_threshold);
    const u = Number(cfg.urgent_review_threshold);
    if (!(a < h && h < r && r < u)) errs.push("Thresholds must strictly ascend: alert < high_priority < review < urgent_review.");
    const total = DATA.SCORING_FAMILIES.reduce((s, f) => s + (Number(cfg.family_weights[f]) || 0), 0);
    if (total <= 0) errs.push("Total family weight must be positive.");
    return { valid: !errs.length, errs, total };
  }

  function renderScoring() {
    const activeRev = getActiveScoringRevision();
    const cfg = state.draftScoring;
    document.getElementById("scoring-active-meta").textContent = "Active revision " + activeRev.id + " · v" + activeRev.version + " · hash " + activeRev.content_hash.slice(0, 12);

    const weightsHost = document.getElementById("scoring-weights-editor");
    weightsHost.innerHTML = DATA.SCORING_FAMILIES.map((fam) => {
      const val = Number(cfg.family_weights[fam] || 0);
      return `
        <div class="ts-weight-row">
          <span class="mono ts-small">${escapeHtml(fam)}</span>
          <input type="range" class="ts-range" min="10" max="500" step="5" value="${val}" data-w-range="${fam}" aria-label="${fam} weight slider" />
          <input type="number" class="ts-input ts-input-sm mono" min="1" max="1000" value="${val}" data-w-num="${fam}" aria-label="${fam} weight value" />
        </div>
      `;
    }).join("");

    document.getElementById("sc-half-life").value = cfg.decay_half_life_seconds;
    document.getElementById("sc-min-families").value = cfg.minimum_independent_families_for_high_confidence;
    document.getElementById("sc-th-alert").value = cfg.alert_threshold;
    document.getElementById("sc-th-high").value = cfg.high_priority_threshold;
    document.getElementById("sc-th-review").value = cfg.review_threshold;
    document.getElementById("sc-th-urgent").value = cfg.urgent_review_threshold;

    weightsHost.querySelectorAll("[data-w-range]").forEach((el) => {
      el.addEventListener("input", () => {
        const fam = el.dataset.wRange;
        state.draftScoring.family_weights[fam] = Number(el.value);
        const num = weightsHost.querySelector(`[data-w-num="${fam}"]`);
        if (num) num.value = el.value;
        refreshScoringComputed();
      });
    });
    weightsHost.querySelectorAll("[data-w-num]").forEach((el) => {
      el.addEventListener("input", () => {
        const fam = el.dataset.wNum;
        state.draftScoring.family_weights[fam] = Math.max(0, Number(el.value) || 0);
        const rng = weightsHost.querySelector(`[data-w-range="${fam}"]`);
        if (rng) rng.value = Math.min(500, Math.max(10, Number(el.value) || 10));
        refreshScoringComputed();
      });
    });

    renderCalcSignals();
    refreshScoringComputed();
    renderScoringRevisions();
  }

  function renderCalcSignals() {
    const host = document.getElementById("calc-signals-list");
    host.innerHTML = state.calcSignals.map((sig, idx) => `
      <div style="padding:10px 12px; border:1px solid var(--divider); border-radius:6px; background:var(--bg-hover);">
        <div class="ts-form-grid">
          <div class="ts-field">
            <label class="ts-label">Family</label>
            <select class="ts-select ts-select-sm mono" data-cs-idx="${idx}" data-cs-field="family">
              ${DATA.SCORING_FAMILIES.map((f) => `<option value="${f}" ${sig.family === f ? "selected" : ""}>${f}</option>`).join("")}
            </select>
          </div>
          <div class="ts-field">
            <label class="ts-label">Confidence</label>
            <select class="ts-select ts-select-sm" data-cs-idx="${idx}" data-cs-field="confidence">
              <option value="high" ${sig.confidence === "high" ? "selected" : ""}>high</option>
              <option value="medium" ${sig.confidence === "medium" ? "selected" : ""}>medium</option>
              <option value="low" ${sig.confidence === "low" ? "selected" : ""}>low</option>
            </select>
          </div>
          <div class="ts-field">
            <label class="ts-label">Strength (0–1)</label>
            <input type="number" class="ts-input ts-input-sm mono" min="0" max="1" step="0.05" value="${sig.strength}" data-cs-idx="${idx}" data-cs-field="strength" />
          </div>
          <div class="ts-field">
            <label class="ts-label">Age (minutes)</label>
            <div class="ts-flex">
              <input type="number" class="ts-input ts-input-sm mono" min="0" max="10080" value="${sig.age_minutes}" data-cs-idx="${idx}" data-cs-field="age_minutes" />
              <button type="button" class="ts-btn ts-btn-sm ts-btn-danger" data-cs-rm="${idx}" aria-label="Remove signal">×</button>
            </div>
          </div>
        </div>
      </div>
    `).join("");

    host.querySelectorAll("[data-cs-field]").forEach((el) => {
      el.addEventListener("input", () => {
        const idx = Number(el.dataset.csIdx);
        const f = el.dataset.csField;
        state.calcSignals[idx][f] = (f === "strength" || f === "age_minutes") ? Number(el.value) : el.value;
        refreshScoringComputed();
      });
    });
    host.querySelectorAll("[data-cs-rm]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.calcSignals.splice(Number(btn.dataset.csRm), 1);
        renderCalcSignals();
        refreshScoringComputed();
      });
    });
  }

  function refreshScoringComputed() {
    const val = validateScoringConfig(state.draftScoring);
    const totalEl = document.getElementById("scoring-weight-total");
    totalEl.textContent = "Total: " + val.total;
    totalEl.className = "mono ts-strong " + (val.total === 1000 ? "ts-state-ok" : "ts-state-warn");

    const msgEl = document.getElementById("scoring-validation-msg");
    if (!val.valid) {
      msgEl.innerHTML = `<div class="ts-notice ts-notice-danger">${val.errs.map(escapeHtml).join("<br/>")}</div>`;
    } else if (val.total !== 1000) {
      msgEl.innerHTML = `<div class="ts-notice ts-notice-warn">Current weight sum is ${val.total}. Threat-Sentinel scoring UI recommends normalizing to 1000.</div>`;
    } else {
      msgEl.innerHTML = "";
    }

    // Live Calculator output
    const calc = calculateScore(state.calcSignals, state.draftScoring);
    const entries = Object.entries(calc.contributions).sort((a, b) => b[1].points - a[1].points);
    document.getElementById("calc-output").innerHTML = `
      <div class="ts-score-summary ts-mb-12">
        <div>
          <div class="ts-small ts-muted">Simulated Composite Risk</div>
          <div class="ts-score-big">${calc.score}<span class="ts-small ts-muted" style="font-weight:400;"> / 1000</span></div>
        </div>
        <div>
          <div class="ts-state ${riskToneClass(calc.level)}">${escapeHtml(riskLabelText(calc.level))}</div>
          <div class="ts-small ts-muted">Confidence: <strong class="mono">${escapeHtml(calc.confidence)}</strong></div>
        </div>
      </div>
      <div class="ts-small ts-muted ts-mb-12">${escapeHtml(calc.reasons.join(" "))}</div>
      <div class="ts-bar-list">
        ${entries.map(([fam, info]) => {
          const pct = Math.min(100, (info.points / Math.max(1, calc.score)) * 100);
          return `
            <div class="ts-bar-row">
              <div class="ts-bar-head"><span class="mono">${escapeHtml(fam)}</span><span class="mono">${Math.round(info.points)} pts</span></div>
              <div class="ts-bar-track"><div class="ts-bar-fill" style="width:${pct}%"></div></div>
            </div>
          `;
        }).join("")}
      </div>
    `;

    // Client impact preview
    const activeCfg = getActiveScoringConfig();
    document.getElementById("scoring-impact-body").innerHTML = state.clients.map((c) => {
      const a = clientScore(c, activeCfg);
      const d = clientScore(c, state.draftScoring);
      const delta = d.score - a.score;
      return `
        <tr>
          <td class="mono">${escapeHtml(c.ip)}</td>
          <td class="is-right mono">${a.score}</td>
          <td class="is-right mono ts-strong">${d.score}</td>
          <td class="is-right mono ${delta > 0 ? "ts-state-danger" : delta < 0 ? "ts-state-ok" : "ts-muted"}">${delta > 0 ? "+" + delta : delta}</td>
          <td><span class="ts-state ${riskToneClass(d.level)}">${escapeHtml(riskLabelText(d.level))}</span></td>
        </tr>
      `;
    }).join("");
  }

  function renderScoringRevisions() {
    document.getElementById("scoring-revisions-body").innerHTML = state.scoringRevisions.map((r) => `
      <tr>
        <td><span class="mono ts-cell-primary">${escapeHtml(r.id)}</span><span class="ts-cell-sub">v${r.version} · ${escapeHtml(r.note)}</span></td>
        <td><span class="ts-state ${r.status === "active" ? "ts-state-ok" : r.status === "draft" ? "ts-state-info" : "ts-state-muted"}">${escapeHtml(r.status)}</span></td>
        <td class="mono ts-small">${escapeHtml(r.content_hash.slice(0, 12))}</td>
        <td class="is-right">${r.status !== "active" ? `<button type="button" class="ts-btn ts-btn-sm" data-sc-activate-id="${escapeHtml(r.id)}">Activate</button>` : `<span class="ts-small ts-muted">In use</span>`}</td>
      </tr>
    `).join("");
  }

  /* --------------------------------------------------------------------------
   * VIEW 7: STATIC LISTS, DYNAMIC LISTS & IMPORT PREVIEW
   * -------------------------------------------------------------------------- */
  function renderStaticLists() {
    const host = document.getElementById("static-lists-container");
    host.innerHTML = state.lists.map((l) => `
      <div class="ts-row-item ${l.id === state.selectedListId ? "is-selected" : ""}" style="cursor:pointer;" data-select-list="${escapeHtml(l.id)}">
        <div>
          <div class="ts-strong">${escapeHtml(l.name)}</div>
          <div class="ts-small ts-muted mono">${escapeHtml(l.id)} · ${escapeHtml(l.type)} · ${l.entries.length} entries · ${escapeHtml(l.origin)}</div>
        </div>
        <span class="ts-state ${l.enabled ? "ts-state-ok" : "ts-state-muted"}">${l.enabled ? "enabled" : l.status}</span>
      </div>
    `).join("");

    const list = state.lists.find((l) => l.id === state.selectedListId) || state.lists[0];
    if (!list) return;
    const isBundled = list.origin === "bundled";
    const totalMatches = list.entries.reduce((s, e) => s + (e.matches || 0), 0);

    document.getElementById("static-list-detail").innerHTML = `
      <div class="ts-flex-between ts-flex-wrap ts-mb-12">
        <div>
          <h3 class="ts-panel-title" style="font-size:16px;">${escapeHtml(list.name)}</h3>
          <div class="ts-small ts-muted mono">${escapeHtml(list.id)} · ${escapeHtml(list.category)} · ${escapeHtml(list.origin)} · ${totalMatches} matches</div>
        </div>
        <div class="ts-flex ts-flex-wrap">
          ${!isBundled ? `<button type="button" class="ts-btn ts-btn-sm" id="sl-toggle-enabled">${list.enabled ? "Disable" : "Enable"}</button>` : ""}
          <button type="button" class="ts-btn ts-btn-sm" id="sl-export-one">Export JSON</button>
          ${!isBundled && list.status === "staged" ? `<button type="button" class="ts-btn ts-btn-sm ts-btn-primary" id="sl-activate">Activate</button>` : ""}
        </div>
      </div>
      <p class="ts-small ts-muted" style="margin:0 0 14px;">${escapeHtml(list.description)}</p>
      <dl class="ts-kv-grid ts-mb-16">
        <div class="ts-kv-item"><dt>Source</dt><dd class="mono">${escapeHtml(list.source)}</dd></div>
        <div class="ts-kv-item"><dt>TTL / Tags</dt><dd class="mono">${list.ttl_seconds}s · ${escapeHtml(list.tags.join(", ") || "none")}</dd></div>
      </dl>
      ${!isBundled ? `
        <div class="ts-flex ts-mb-16">
          <input id="sl-add-entry" class="ts-input ts-input-sm mono" type="text" placeholder="Add IPv4, IPv6, CIDR, Domain, URL, or Hash" />
          <button type="button" id="sl-add-btn" class="ts-btn ts-btn-primary ts-btn-sm">Add Entry</button>
        </div>
      ` : `<div class="ts-notice ts-mb-16">Bundled threat-intel feeds from <span class="mono">/data/threatintel</span> are read-only and cannot be deleted or edited.</div>`}
      <div class="ts-table-wrap">
        <table class="ts-table">
          <thead><tr><th>Indicator</th><th>Type</th><th class="is-right">Matches</th><th class="is-right">Action</th></tr></thead>
          <tbody>
            ${list.entries.map((e, i) => `
              <tr>
                <td class="mono ts-cell-primary">${escapeHtml(e.value)}</td>
                <td class="mono ts-small">${escapeHtml(e.type)}</td>
                <td class="is-right mono">${e.matches || 0}</td>
                <td class="is-right">${!isBundled ? `<button type="button" class="ts-btn-link" style="color:var(--danger-ink);" data-sl-rm="${i}">Remove</button>` : "—"}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

    document.getElementById("sl-toggle-enabled")?.addEventListener("click", () => {
      list.enabled = !list.enabled;
      recordApiCall("sentinel-api-proxy.lp", "PATCH", "/api/v1/lists/" + list.id, { enabled: list.enabled }, 200, list);
      renderStaticLists();
      toast(list.name + (list.enabled ? " enabled." : " disabled."), "ok");
    });
    document.getElementById("sl-activate")?.addEventListener("click", () => {
      list.status = "active";
      list.enabled = true;
      recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/lists/" + list.id + "/activate", {}, 200, list);
      pushAudit("list.activate", "Activated static list " + list.id + ".");
      renderStaticLists();
      toast("Activated " + list.name + ".", "ok");
    });
    document.getElementById("sl-export-one")?.addEventListener("click", () => {
      downloadFile(list.id + ".json", JSON.stringify(list, null, 2), "application/json");
      toast("Exported " + list.id + ".json.", "ok");
    });
    document.getElementById("sl-add-btn")?.addEventListener("click", () => {
      const val = document.getElementById("sl-add-entry").value.trim();
      const t = detectIndicatorType(val);
      if (!t) return toast("Invalid indicator format. Accepts IPv4, IPv6, CIDR, Domain, URL, or SHA/MD5 hash.", "danger");
      if (list.entries.some((e) => e.value.toLowerCase() === val.toLowerCase())) return toast("Duplicate indicator ignored (first occurrence preserved).", "warn");
      list.entries.unshift({ value: val, type: t, added_at: new Date().toISOString(), matches: 0 });
      recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/lists/" + list.id + "/entries", { indicator: val, type: t }, 200, { added: val });
      renderStaticLists();
      toast("Added " + t + " indicator.", "ok");
    });
    document.querySelectorAll("[data-sl-rm]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.slRm);
        const removed = list.entries.splice(idx, 1)[0];
        recordApiCall("sentinel-api-proxy.lp", "DELETE", "/api/v1/lists/" + list.id + "/entries", { value: removed.value }, 200, { removed: removed.value });
        renderStaticLists();
        toast("Removed " + removed.value + ".");
      });
    });
  }

  function evaluateDynamicList(dl) {
    const cfg = getActiveScoringConfig();
    const matched = state.clients.filter((c) => {
      const res = clientScore(c, cfg);
      const hasOpenAlert = clientOpenAlertCount(c.id) > 0;
      const results = dl.predicates.map((p) => {
        if (p.kind === "score_threshold") {
          if (p.operator === "ge") return res.score >= p.threshold;
          if (p.operator === "gt") return res.score > p.threshold;
          if (p.operator === "le") return res.score <= p.threshold;
          return res.score < p.threshold;
        }
        if (p.kind === "alert_state") return p.states.includes("open") ? hasOpenAlert : !hasOpenAlert;
        if (p.kind === "whitelist_presence") return Boolean(c.whitelisted) === Boolean(p.present);
        if (p.kind === "rule_match") return c.signals.some((s) => s.rule_id === p.rule_id);
        if (p.kind === "query_type") return c.domains.some((d) => p.query_types.includes(d.qtype));
        if (p.kind === "query_status") return c.domains.some((d) => p.query_statuses.includes(d.status));
        if (p.kind === "list_match") return c.domains.some((d) => d.list === p.list_id);
        if (p.kind === "exact_domain") return c.domains.some((d) => d.domain === p.domain);
        if (p.kind === "domain_subtree") return c.domains.some((d) => d.domain === p.domain || d.domain.endsWith("." + p.domain));
        if (p.kind === "pattern_signal" || p.kind === "domain_regex") {
          const check = validateRe2Pattern(p.pattern || "");
          return check.valid && c.domains.some((d) => check.compiled.test(d.domain));
        }
        return false;
      });
      if (dl.composition === "all") return results.every(Boolean);
      return results.some(Boolean);
    }).map((c) => c.ip);

    const prev = new Set(dl.membership);
    const next = new Set(matched);
    return {
      matched,
      entered: matched.filter((ip) => !prev.has(ip)),
      exited: dl.membership.filter((ip) => !next.has(ip)),
      remained: matched.filter((ip) => prev.has(ip))
    };
  }

  function renderDynamicLists() {
    document.getElementById("dynamic-lists-container").innerHTML = state.dynamicLists.map((dl) => `
      <div class="ts-row-item ${dl.id === state.selectedDynamicId ? "is-selected" : ""}" style="cursor:pointer;" data-select-dyn="${escapeHtml(dl.id)}">
        <div>
          <div class="ts-strong">${escapeHtml(dl.name)}</div>
          <div class="ts-small ts-muted mono">${escapeHtml(dl.id)} · ${escapeHtml(dl.composition.toUpperCase())} · ${dl.predicates.length} predicates · ${dl.membership.length} members</div>
        </div>
        <span class="ts-state ts-state-ok">v${dl.version}</span>
      </div>
    `).join("");

    const dl = state.dynamicLists.find((x) => x.id === state.selectedDynamicId) || state.dynamicLists[0];
    if (!dl) return;

    document.getElementById("dynamic-list-detail").innerHTML = `
      <div class="ts-flex-between ts-flex-wrap ts-mb-12">
        <div>
          <h3 class="ts-panel-title" style="font-size:16px;">${escapeHtml(dl.name)}</h3>
          <div class="ts-small ts-muted mono">${escapeHtml(dl.id)} · subject: ${escapeHtml(dl.subject_type)} · lookback: ${dl.lookback_minutes}m · max 20 predicates</div>
        </div>
        <div class="ts-flex">
          <button type="button" class="ts-btn ts-btn-sm" id="dl-preview">Preview</button>
          <button type="button" class="ts-btn ts-btn-sm ts-btn-primary" id="dl-evaluate">Evaluate Now</button>
        </div>
      </div>
      <div class="ts-flex ts-mb-16">
        <span class="ts-small ts-strong">Composition:</span>
        <div class="ts-segmented">
          <button type="button" class="ts-seg-btn ${dl.composition === "all" ? "is-active" : ""}" data-dl-comp="all">ALL (AND)</button>
          <button type="button" class="ts-seg-btn ${dl.composition === "any" ? "is-active" : ""}" data-dl-comp="any">ANY (OR)</button>
        </div>
      </div>
      <div class="ts-strong ts-small ts-mb-8">Predicates (${dl.predicates.length} / 20)</div>
      <div class="ts-row-list ts-mb-16" style="border:1px solid var(--divider); border-radius:6px;">
        ${dl.predicates.map((p, idx) => `
          <div class="ts-row-item">
            <span class="mono ts-small"><strong>${escapeHtml(p.kind)}</strong> · ${escapeHtml(JSON.stringify(p).replace(/^\{|\}$/g, ""))}</span>
            <button type="button" class="ts-btn-link" style="color:var(--danger-ink);" data-dl-rm-pred="${idx}">Remove</button>
          </div>
        `).join("")}
      </div>
      <div class="ts-flex ts-flex-wrap ts-mb-16">
        <select id="dl-add-kind" class="ts-select ts-select-sm" style="width:200px;">
          ${DATA.PREDICATE_KINDS.map((pk) => `<option value="${pk.kind}">${pk.kind}</option>`).join("")}
        </select>
        <input id="dl-add-param" class="ts-input ts-input-sm mono" style="flex:1; min-width:160px;" placeholder="Param (e.g. 500, open, TXT, tunnel.subdomains)" value="250" />
        <button type="button" id="dl-add-pred" class="ts-btn ts-btn-sm">Add Predicate</button>
      </div>
      <div id="dl-eval-diff" class="ts-mb-16"></div>
      <div class="ts-strong ts-small ts-mb-8">Current Membership (${dl.membership.length})</div>
      <div class="mono ts-small ts-mb-16">${dl.membership.length ? dl.membership.map(escapeHtml).join(" · ") : "No matching members"}</div>
      <div class="ts-strong ts-small ts-mb-8">Membership History</div>
      <div class="ts-row-list">
        ${dl.history.slice(0, 4).map((h) => `
          <div class="ts-row-item">
            <div>
              <div class="ts-small">${escapeHtml(h.reason)}</div>
              <div class="ts-small ts-muted mono">entered: ${h.entered.length} · exited: ${h.exited.length} · remained: ${h.remained.length}</div>
            </div>
            <span class="mono ts-small ts-muted">${escapeHtml(formatShortTime(h.at))}</span>
          </div>
        `).join("")}
      </div>
    `;

    document.querySelectorAll("[data-dl-comp]").forEach((btn) => {
      btn.addEventListener("click", () => {
        dl.composition = btn.dataset.dlComp;
        renderDynamicLists();
      });
    });
    document.querySelectorAll("[data-dl-rm-pred]").forEach((btn) => {
      btn.addEventListener("click", () => {
        dl.predicates.splice(Number(btn.dataset.dlRmPred), 1);
        renderDynamicLists();
      });
    });
    document.getElementById("dl-add-pred")?.addEventListener("click", () => {
      if (dl.predicates.length >= 20) return toast("MAX_PREDICATES (20) reached.", "warn");
      const kind = document.getElementById("dl-add-kind").value;
      const raw = document.getElementById("dl-add-param").value.trim();
      let pred = { kind };
      if (kind === "score_threshold") pred = { kind, operator: "ge", threshold: Math.min(1000, Math.max(0, Number(raw) || 250)) };
      else if (kind === "alert_state") pred = { kind, states: [raw === "closed" ? "closed" : "open"] };
      else if (kind === "whitelist_presence") pred = { kind, present: raw === "true" };
      else if (kind === "query_type") pred = { kind, query_types: [raw.toUpperCase() || "TXT"] };
      else if (kind === "query_status") pred = { kind, query_statuses: [raw.toUpperCase() || "NXDOMAIN"] };
      else if (kind === "rule_match") pred = { kind, rule_id: raw || "tunnel.subdomains" };
      else if (kind === "list_match") pred = { kind, list_id: raw || "threatfox-domains" };
      else if (kind === "exact_domain" || kind === "domain_subtree") pred = { kind, domain: raw || "example.com" };
      else pred = { kind, pattern: raw || ".*\\.example$" };
      dl.predicates.push(pred);
      renderDynamicLists();
      toast("Predicate added. Click Preview or Evaluate Now.", "ok");
    });
    document.getElementById("dl-preview")?.addEventListener("click", () => {
      const diff = evaluateDynamicList(dl);
      recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/lists/dynamic/" + dl.id + "/preview", { composition: dl.composition, predicates: dl.predicates }, 200, diff);
      document.getElementById("dl-eval-diff").innerHTML = `<div class="ts-notice ts-notice-info">Preview (no state change): <strong>${diff.matched.length}</strong> match(es) · entered: ${escapeHtml(diff.entered.join(", ") || "none")} · exited: ${escapeHtml(diff.exited.join(", ") || "none")}</div>`;
    });
    document.getElementById("dl-evaluate")?.addEventListener("click", () => {
      const diff = evaluateDynamicList(dl);
      dl.membership = diff.matched;
      dl.history.unshift({ at: new Date().toISOString(), entered: diff.entered, exited: diff.exited, remained: diff.remained, reason: "Manual evaluate" });
      recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/lists/dynamic/" + dl.id + "/evaluate", {}, 200, diff);
      pushAudit("list.evaluate", "Evaluated dynamic list " + dl.id + " (" + diff.matched.length + " members).");
      renderDynamicLists();
      toast("Evaluated " + dl.name + ": " + diff.matched.length + " members.", "ok");
    });
  }

  function renderImportTargets() {
    const sel = document.getElementById("imp-target-list");
    if (!sel) return;
    sel.innerHTML = state.lists.filter((l) => l.origin === "managed").map((l) => `<option value="${escapeHtml(l.id)}">${escapeHtml(l.name)} (${escapeHtml(l.id)})</option>`).join("");
  }

  function previewImport() {
    const payload = document.getElementById("imp-payload").value;
    const fmt = document.getElementById("imp-format").value;
    let rawLines = [];
    if (fmt === "json" || (fmt === "auto" && payload.trim().startsWith("["))) {
      try {
        rawLines = JSON.parse(payload);
      } catch (e) {
        return toast("Invalid JSON array: " + e.message, "danger");
      }
    } else {
      rawLines = payload.split(/\r?\n/).map((line) => (fmt === "csv" ? line.split(",")[0] : line));
    }

    const seen = new Set();
    const valid = [];
    const duplicates = [];
    const invalid = [];

    rawLines.forEach((raw, i) => {
      const v = String(raw || "").trim();
      if (!v || v.startsWith("#")) return;
      const lower = v.toLowerCase();
      if (seen.has(lower)) {
        duplicates.push({ line: i + 1, value: v });
        return;
      }
      seen.add(lower);
      const t = detectIndicatorType(v);
      if (t) valid.push({ value: v, type: t });
      else invalid.push({ line: i + 1, value: v });
    });

    state.pendingImport = { listId: document.getElementById("imp-target-list").value, valid };
    document.getElementById("btn-imp-commit").disabled = !valid.length;
    recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/lists/import/preview", { format_hint: fmt, lines: rawLines.length }, 200, { valid: valid.length, duplicates: duplicates.length, invalid: invalid.length });

    document.getElementById("imp-preview-result").innerHTML = `
      <div class="ts-notice ${invalid.length ? "ts-notice-warn" : "ts-notice-ok"} ts-mb-12">
        <span>Parsed <strong>${valid.length}</strong> valid unique indicator(s) · <strong>${duplicates.length}</strong> duplicate(s) skipped · <strong>${invalid.length}</strong> invalid row(s). No state changed yet.</span>
      </div>
      ${invalid.length ? `<pre class="ts-code ts-mb-12">${escapeHtml(invalid.map((x) => "Line " + x.line + ": invalid indicator -> " + x.value).join("\n"))}</pre>` : ""}
      ${valid.length ? `<pre class="ts-code">${escapeHtml(valid.map((x) => x.type + ":" + x.value).join("\n"))}</pre>` : ""}
    `;
  }

  /* --------------------------------------------------------------------------
   * VIEW 8: RESPONSE ACTIONS
   * -------------------------------------------------------------------------- */
  function renderResponses() {
    const banner = document.getElementById("response-mode-banner");
    if (state.responseMode === "disabled") {
      banner.className = "ts-notice ts-mb-16";
      banner.textContent = "Response mode is disabled (default). Proposals can be simulated but no live blocking rules are dispatched.";
    } else if (state.responseMode === "dry_run") {
      banner.className = "ts-notice ts-notice-warn ts-mb-16";
      banner.textContent = "Response mode is dry_run. Lease claims and policy evaluations execute without modifying ThreatDNS upstream DNS answers.";
    } else {
      banner.className = "ts-notice ts-notice-danger ts-mb-16";
      banner.textContent = "Response mode is live. Verified exact-domain and client restriction actions dispatch immediately with exact rollback support.";
    }

    document.querySelectorAll("[data-resp-mode]").forEach((b) => b.classList.toggle("is-active", b.dataset.respMode === state.responseMode));

    document.getElementById("responses-table-body").innerHTML = state.responses.map((r) => `
      <tr>
        <td class="mono ts-small">${escapeHtml(r.id)}</td>
        <td class="mono ts-small">${escapeHtml(r.policy_version)}</td>
        <td><span class="mono ts-cell-primary">${escapeHtml(r.target)}</span><span class="ts-cell-sub">${escapeHtml(r.kind)}${r.refusal_code ? " · refused: " + escapeHtml(r.refusal_code) : ""}</span></td>
        <td class="mono ts-small">${escapeHtml(r.idempotency_key)}</td>
        <td><span class="ts-state ${r.state === "completed" ? "ts-state-ok" : r.state === "failed" ? "ts-state-danger" : r.state === "rolled_back" ? "ts-state-muted" : "ts-state-info"}">${escapeHtml(r.state)}</span></td>
        <td class="is-right mono">${r.attempts} / ${r.max_attempts}</td>
        <td class="is-right ts-nowrap">
          ${r.state === "dispatched" || r.state === "completed" ? `<button type="button" class="ts-btn ts-btn-sm" data-rsp-rollback="${escapeHtml(r.id)}">Rollback</button>` : ""}
          ${r.state === "claimed" ? `<button type="button" class="ts-btn ts-btn-sm ts-btn-primary" data-rsp-dispatch="${escapeHtml(r.id)}">Dispatch</button>` : ""}
        </td>
      </tr>
    `).join("");
  }

  /* --------------------------------------------------------------------------
   * VIEW 9: IP-SENTINEL INSPECTOR, CLASSIFICATIONS, POLICY, BACKUPS & HISTORY
   * -------------------------------------------------------------------------- */
  function runIpLookup(input) {
    const q = String(input || "").trim();
    const host = document.getElementById("lookup-result");
    if (!q) return;

    const match = DATA.IP_LOOKUPS[q];
    const manual = state.classifications.find((m) => m.indicator === q);

    if (!match) {
      const t = detectIndicatorType(q);
      if (t !== "IPv4" && t !== "IPv6" && t !== "Domain") {
        recordApiCall("sentinel-proxy.lp", "GET", "/lookup/" + q, null, 400, null, { code: "invalid_ip", message: "invalid ip" });
        host.innerHTML = `<div class="ts-notice ts-notice-danger">400 invalid ip: "${escapeHtml(q)}" is not a valid IPv4, IPv6, or domain.</div>`;
        return;
      }
      recordApiCall("sentinel-proxy.lp", "GET", "/lookup/" + q, null, 404, null, { code: "no_data", message: "no data for ip" });
      host.innerHTML = `<div class="ts-notice">404 no data for ip: try one of the sample buttons above (185.220.101.1, 194.26.135.42, 8.8.8.8, 198.51.100.44, 10.20.20.41).</div>`;
      return;
    }

    recordApiCall("sentinel-proxy.lp", "GET", "/lookup/" + q, null, 200, match);
    const risk = match.reputation.risk_score;
    const riskLabel = risk >= 0.8 ? "Critical" : risk >= 0.5 ? "High" : risk >= 0.2 ? "Low" : "Clean";

    host.innerHTML = `
      ${manual ? `<div class="ts-notice ts-notice-info ts-mb-16"><span>Manual override active: <strong class="mono">${escapeHtml(manual.classification)}</strong> (${escapeHtml(manual.severity)}) — ${escapeHtml(manual.comment)}. Automatic evidence remains preserved below.</span></div>` : ""}
      <div class="ts-grid-2">
        <div class="ts-panel">
          <div class="ts-panel-head"><h3 class="ts-panel-title">ASN / BGP Routing</h3></div>
          <div class="ts-panel-body">
            <dl class="ts-kv-grid">
              <div class="ts-kv-item"><dt>ASN</dt><dd class="mono">${match.asn.asn || "LOCAL"}</dd></div>
              <div class="ts-kv-item"><dt>Country</dt><dd class="mono">${escapeHtml(match.asn.country_iso)}</dd></div>
              <div class="ts-kv-item" style="grid-column:span 2;"><dt>Organization</dt><dd>${escapeHtml(match.asn.organization)}</dd></div>
            </dl>
          </div>
        </div>
        <div class="ts-panel">
          <div class="ts-panel-head"><h3 class="ts-panel-title">Geolocation (${escapeHtml(match.geo.source)})</h3></div>
          <div class="ts-panel-body">
            <dl class="ts-kv-grid">
              <div class="ts-kv-item"><dt>Location</dt><dd>${escapeHtml(match.geo.city)}, ${escapeHtml(match.geo.region)}</dd></div>
              <div class="ts-kv-item"><dt>Country</dt><dd>${escapeHtml(match.geo.country_name)} (${escapeHtml(match.geo.country_iso)})</dd></div>
              <div class="ts-kv-item"><dt>Timezone</dt><dd class="mono">${escapeHtml(match.geo.timezone)}</dd></div>
              <div class="ts-kv-item"><dt>Coordinates</dt><dd class="mono">${match.geo.latitude}, ${match.geo.longitude}</dd></div>
            </dl>
          </div>
        </div>
        <div class="ts-panel">
          <div class="ts-panel-head"><h3 class="ts-panel-title">Proxy / VPN / Tor (IP2Proxy PX4)</h3></div>
          <div class="ts-panel-body">
            <dl class="ts-kv-grid">
              <div class="ts-kv-item"><dt>Detected</dt><dd><span class="ts-state ${match.proxy.is_proxy ? "ts-state-danger" : "ts-state-ok"}">${match.proxy.is_proxy ? "Yes" : "No"}</span></dd></div>
              <div class="ts-kv-item"><dt>Proxy Type</dt><dd class="mono">${escapeHtml(match.proxy.proxy_type || "—")}</dd></div>
            </dl>
          </div>
        </div>
        <div class="ts-panel">
          <div class="ts-panel-head">
            <h3 class="ts-panel-title">Reputation Evidence</h3>
            <span class="ts-state ${risk >= 0.8 ? "ts-state-danger" : risk >= 0.5 ? "ts-state-warn" : "ts-state-ok"}">${riskLabel} (${risk.toFixed(2)})</span>
          </div>
          <div class="ts-panel-body">
            ${match.reputation.matches.length
              ? match.reputation.matches.map((m) => `<div class="ts-flex-between" style="padding:4px 0; border-bottom:1px solid var(--divider);"><span class="mono ts-small">${escapeHtml(m.list)}</span><span class="mono ts-small ts-muted">${escapeHtml(m.category)} · w=${m.weight}</span></div>`).join("")
              : `<span class="ts-small ts-muted">No FireHOL, IPsum, or ThreatFox matches found.</span>`}
          </div>
        </div>
      </div>
    `;
  }

  function runBatchLookup() {
    const lines = document.getElementById("batch-input").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean).slice(0, 500);
    const results = [];
    const errors = [];
    lines.forEach((ip) => {
      if (DATA.IP_LOOKUPS[ip]) results.push(DATA.IP_LOOKUPS[ip]);
      else if (detectIndicatorType(ip) !== "IPv4" && detectIndicatorType(ip) !== "IPv6") errors.push({ ip, error: "invalid ip address" });
      else errors.push({ ip, error: "no data for ip" });
    });
    recordApiCall("sentinel-proxy.lp", "POST", "/batch", lines, 200, { results: results.length, errors: errors.length });

    document.getElementById("batch-result").innerHTML = `
      <div class="ts-notice ts-mb-12">Returned <strong>${results.length}</strong> enriched result(s) and <strong>${errors.length}</strong> error(s).</div>
      <div class="ts-table-wrap">
        <table class="ts-table">
          <thead><tr><th>IP</th><th>ASN Org</th><th>Country</th><th>Proxy</th><th class="is-right">Rep. Risk</th></tr></thead>
          <tbody>
            ${results.map((r) => `
              <tr>
                <td class="mono ts-cell-primary">${escapeHtml(r.ip)}</td>
                <td>${escapeHtml(r.asn.organization)}</td>
                <td class="mono">${escapeHtml(r.geo.country_iso)}</td>
                <td class="mono">${r.proxy.is_proxy ? escapeHtml(r.proxy.proxy_type) : "No"}</td>
                <td class="is-right mono ts-strong">${r.reputation.risk_score.toFixed(2)}</td>
              </tr>
            `).join("")}
            ${errors.map((e) => `
              <tr>
                <td class="mono ts-state-danger">${escapeHtml(e.ip)}</td>
                <td colspan="4" class="ts-small ts-state-danger">${escapeHtml(e.error)}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;
  }

  function renderSentinelClassifications() {
    document.getElementById("class-table-body").innerHTML = state.classifications.map((c, idx) => `
      <tr>
        <td class="mono ts-cell-primary">${escapeHtml(c.indicator)}</td>
        <td class="mono ts-small">${escapeHtml(c.type)}</td>
        <td><span class="ts-tag ${severityTagClass(c.classification)}">${escapeHtml(c.classification)}</span></td>
        <td class="mono ts-small">${escapeHtml(c.severity)}</td>
        <td>${escapeHtml(c.comment)}</td>
        <td class="mono ts-small">${escapeHtml(c.actor)}</td>
        <td class="is-right"><button type="button" class="ts-btn-link" style="color:var(--danger-ink);" data-cls-rm="${idx}">Delete</button></td>
      </tr>
    `).join("");

    document.querySelectorAll("[data-cls-rm]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const removed = state.classifications.splice(Number(btn.dataset.clsRm), 1)[0];
        recordApiCall("sentinel-proxy.lp", "DELETE", "/management/classifications/" + removed.id, {}, 200, { deleted: removed.id });
        renderSentinelClassifications();
        toast("Removed manual override for " + removed.indicator + ".");
      });
    });
  }

  function renderPolicyAndBackups() {
    const p = state.policyState;
    document.getElementById("policy-status-kv").innerHTML = `
      <div class="ts-kv-item"><dt>Active Snapshot</dt><dd class="mono">policy-v${p.activeVersion}</dd></div>
      <div class="ts-kv-item"><dt>Rollback Target (prev-active)</dt><dd class="mono">policy-v${p.prevActiveVersion}</dd></div>
      <div class="ts-kv-item"><dt>Active Rules</dt><dd class="mono">${p.activeRules}</dd></div>
      <div class="ts-kv-item"><dt>Last Validated</dt><dd class="mono">${escapeHtml(formatShortTime(p.lastValidatedAt))}</dd></div>
    `;

    document.getElementById("backups-table-body").innerHTML = state.backups.map((b, idx) => `
      <tr>
        <td><span class="mono ts-cell-primary">${escapeHtml(b.name)}</span><span class="ts-cell-sub">manifest ${b.manifest_ok ? "verified" : "pending"} · ${escapeHtml(b.scope)}</span></td>
        <td class="is-right mono ts-small">${formatBytes(b.size_bytes)}</td>
        <td class="is-right"><button type="button" class="ts-btn ts-btn-sm" data-bk-restore="${idx}">Restore</button></td>
      </tr>
    `).join("");

    document.querySelectorAll("[data-bk-restore]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const b = state.backups[Number(btn.dataset.bkRestore)];
        recordApiCall("sentinel-proxy.lp", "POST", "/management/backups/" + b.name, {}, 200, { restored: b.name });
        pushAudit("backup.restore", "Atomically restored backup " + b.name + ".");
        renderAuditHistory();
        toast("Validated and restored " + b.name + ".", "ok");
      });
    });
  }

  function renderAuditHistory() {
    document.getElementById("audit-table-body").innerHTML = state.auditEvents.map((ev) => `
      <tr>
        <td class="mono ts-small">${escapeHtml(ev.id)}</td>
        <td class="mono ts-small ts-strong">${escapeHtml(ev.type)}</td>
        <td class="mono ts-small">${escapeHtml(ev.actor)}</td>
        <td>${escapeHtml(ev.summary)}</td>
        <td class="mono ts-small">${escapeHtml(formatTime(ev.at))}</td>
      </tr>
    `).join("");
  }

  /* --------------------------------------------------------------------------
   * API REFERENCE & LIVE ENVELOPE DRAWER
   * -------------------------------------------------------------------------- */
  function openApiReferenceDrawer() {
    let activeTab = "catalog";
    const render = () => {
      let body = "";
      if (activeTab === "catalog") {
        body = `
          <div class="ts-notice ts-mb-16">All writes from ThreatDNS browser pages are tunneled as <span class="mono">GET ?_m=METHOD&amp;_b=&lt;base64&gt;</span> with <span class="mono">X-CSRF-TOKEN</span>. Proxy strips trailing NUL from CivetWeb <span class="mono">base64_decode</span>.</div>
          <div class="ts-table-wrap">
            <table class="ts-table">
              <thead><tr><th>Method</th><th>Endpoint Path</th><th>Auth</th><th>Notes</th></tr></thead>
              <tbody>
                ${DATA.API_CATALOG.map((ep) => `
                  <tr>
                    <td><span class="ts-tag">${escapeHtml(ep.method)}</span></td>
                    <td class="mono ts-small">${escapeHtml(ep.path.trim())}</td>
                    <td class="ts-small ts-muted ts-nowrap">${escapeHtml(ep.auth)}</td>
                    <td class="ts-small">${escapeHtml(ep.note)}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        `;
      } else if (activeTab === "log") {
        body = state.apiLog.length ? state.apiLog.slice(0, 12).map((entry) => `
          <div class="ts-mb-16" style="border-bottom:1px solid var(--divider); padding-bottom:12px;">
            <div class="ts-flex-between ts-mb-8">
              <span class="mono ts-small"><strong>${escapeHtml(entry.method)}</strong> ${escapeHtml(entry.path)}</span>
              <span class="mono ts-small ts-muted">${escapeHtml(formatShortTime(entry.at))}</span>
            </div>
            <div class="ts-small ts-muted mono ts-mb-8" style="word-break:break-all;">${escapeHtml(entry.tunnelUrl)}</div>
            <pre class="ts-code">${escapeHtml(JSON.stringify(entry.envelope, null, 2))}</pre>
          </div>
        `).join("") : `<div class="ts-empty">Perform any action in the console to inspect the exact proxy envelope here.</div>`;
      } else {
        body = `
          <p class="ts-small ts-muted" style="margin-top:0;">Drop-in adapter connecting this reference UI to your real Pi-hole Lua proxies (<span class="mono">sentinel-api-proxy.lp</span> and <span class="mono">sentinel-proxy.lp</span>):</p>
          <pre class="ts-code">async function sentinelRequest(proxyBase, path, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
  let url = proxyBase + "?path=" + encodeURIComponent(path);
  const headers = { "Accept": "application/json" };

  if (method !== "GET") {
    const encoded = btoa(unescape(encodeURIComponent(JSON.stringify(options.body || {}))));
    url += "&_m=" + method + "&_b=" + encodeURIComponent(encoded);
    headers["X-CSRF-TOKEN"] = csrf;
  }

  const res = await fetch(url, { method: "GET", headers });
  const envelope = await res.json();
  if (envelope.error) {
    throw new Error(envelope.error.code + ": " + envelope.error.message);
  }
  return envelope.data;
}

// Usage:
// await sentinelRequest("/admin/lymaGroups/sentinel/sentinel-api-proxy", "/api/v1/clients");
// await sentinelRequest("/admin/lymaGroups/pages/sentinel-proxy", "/lookup/8.8.8.8");</pre>
        `;
      }

      openDrawer({
        wide: true,
        title: "API & Proxy Reference",
        sub: "Threat-Sentinel (:8000) and IP-Sentinel (:8087) contracts",
        body: `
          <div class="ts-tabs">
            <button type="button" class="ts-tab ${activeTab === "catalog" ? "is-active" : ""}" data-api-tab="catalog">Endpoint Catalog (${DATA.API_CATALOG.length})</button>
            <button type="button" class="ts-tab ${activeTab === "log" ? "is-active" : ""}" data-api-tab="log">Envelope Log (${state.apiLog.length})</button>
            <button type="button" class="ts-tab ${activeTab === "adapter" ? "is-active" : ""}" data-api-tab="adapter">Proxy Adapter</button>
          </div>
          ${body}
        `,
        foot: `<button type="button" class="ts-btn" id="api-close-btn">Close</button>`,
        onMount: () => {
          document.getElementById("api-close-btn")?.addEventListener("click", closeDrawer);
          document.querySelectorAll("[data-api-tab]").forEach((btn) => {
            btn.addEventListener("click", () => {
              activeTab = btn.dataset.apiTab;
              render();
            });
          });
        }
      });
    };
    render();
  }

  /* --------------------------------------------------------------------------
   * Event Binding & Initialization
   * -------------------------------------------------------------------------- */
  function bindEvents() {
    // Sidebar nav & jumps
    document.querySelectorAll("[data-nav]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.preventDefault();
        navigateTo(btn.dataset.nav);
      });
    });
    document.querySelectorAll("[data-nav-jump]").forEach((btn) => {
      btn.addEventListener("click", () => navigateTo(btn.dataset.navJump));
    });

    // Mobile sidebar drawer
    document.getElementById("ts-menu-btn").addEventListener("click", () => {
      document.getElementById("ts-sidebar").classList.toggle("is-open");
      document.getElementById("ts-sidebar-backdrop").classList.toggle("is-open");
    });
    document.getElementById("ts-sidebar-backdrop").addEventListener("click", () => {
      document.getElementById("ts-sidebar").classList.remove("is-open");
      document.getElementById("ts-sidebar-backdrop").classList.remove("is-open");
    });

    // Top bar API Reference drawer
    document.getElementById("btn-open-api-drawer").addEventListener("click", openApiReferenceDrawer);

    // Drawer / Modal close handlers
    document.getElementById("ts-drawer-close").addEventListener("click", closeDrawer);
    document.getElementById("ts-drawer-backdrop").addEventListener("click", closeDrawer);
    document.getElementById("ts-modal-close").addEventListener("click", closeModal);
    document.getElementById("ts-modal-backdrop").addEventListener("click", (e) => {
      if (e.target.id === "ts-modal-backdrop") closeModal();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") { closeModal(); closeDrawer(); }
    });

    // Subtabs inside each section
    document.querySelectorAll(".ts-view").forEach((section) => {
      section.querySelectorAll("[data-subtab]").forEach((tab) => {
        tab.addEventListener("click", () => {
          section.querySelectorAll("[data-subtab]").forEach((t) => t.classList.toggle("is-active", t === tab));
          section.querySelectorAll(".ts-subview").forEach((sv) => sv.classList.toggle("is-active", sv.id === "subtab-" + tab.dataset.subtab));
        });
      });
    });

    // Overview
    document.getElementById("btn-run-analysis").addEventListener("click", runAnalysisCycle);

    // Global delegated click handlers for dynamic rows
    document.body.addEventListener("click", (e) => {
      if (e.target.closest("[data-drawer-close]")) { closeDrawer(); return; }

      const insp = e.target.closest("[data-inspect-client]");
      if (insp) { openClientDrawer(insp.dataset.inspectClient); return; }

      const clChip = e.target.closest("[data-cl-chip-rm]");
      if (clChip) {
        const k = clChip.dataset.clChipRm;
        if (k === "search") { state.clientsFilter.search = ""; document.getElementById("cl-filter-search").value = ""; }
        if (k === "band") { state.clientsFilter.band = "all"; document.getElementById("cl-filter-band").value = "all"; }
        if (k === "alert") { state.clientsFilter.alert = "all"; document.getElementById("cl-filter-alert").value = "all"; }
        renderClients();
        return;
      }

      const evChip = e.target.closest("[data-ev-chip-rm]");
      if (evChip) {
        const k = evChip.dataset.evChipRm;
        state.eventsFilter[k] = k === "minRisk" ? 0 : "";
        document.getElementById("ev-filter-" + (k === "minRisk" ? "risk" : k)).value = state.eventsFilter[k];
        state.eventsPage = 0;
        renderEvents();
        return;
      }

      const evRow = e.target.closest("[data-ev-id]");
      if (evRow) {
        const ev = state.events.find((x) => x.id === evRow.dataset.evId);
        if (ev) {
          openDrawer({
            title: ev.domain,
            sub: "Event " + ev.id + " · " + formatTime(ev.timestamp),
            body: `<pre class="ts-code">${escapeHtml(JSON.stringify(ev, null, 2))}</pre>`,
            foot: `<button type="button" class="ts-btn" data-drawer-close="1">Close</button>`
          });
        }
        return;
      }

      const atog = e.target.closest("[data-alert-toggle]");
      if (atog) { toggleAlertState(atog.dataset.alertToggle); return; }

      const wlRev = e.target.closest("[data-wl-revoke]");
      if (wlRev) { openRevokeWhitelistModal(wlRev.dataset.wlRevoke); return; }

      const rh = e.target.closest("[data-rule-history]");
      if (rh) { openRuleHistoryDrawer(rh.dataset.ruleHistory); return; }

      const ra = e.target.closest("[data-rule-activate]");
      if (ra) {
        const r = state.rules.find((x) => x.rule_id === ra.dataset.ruleActivate);
        if (r) {
          r.status = "active"; r.edit_revision += 1;
          recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/rules/" + r.rule_id + "/versions/" + r.version + "/activate", {}, 200, r);
          pushAudit("rule.activate", "Activated rule " + r.rule_id + " (v" + r.version + ").");
          renderRules(); updateSidebarCounts(); toast("Activated " + r.rule_id + ".", "ok");
        }
        return;
      }

      const rr = e.target.closest("[data-rule-retire]");
      if (rr) {
        const r = state.rules.find((x) => x.rule_id === rr.dataset.ruleRetire);
        if (r) {
          r.status = "retired"; r.edit_revision += 1;
          recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/rules/" + r.rule_id + "/versions/" + r.version + "/retire", {}, 200, r);
          renderRules(); updateSidebarCounts(); toast("Retired " + r.rule_id + ".");
        }
        return;
      }

      const rar = e.target.closest("[data-rule-archive]");
      if (rar) {
        const r = state.rules.find((x) => x.rule_id === rar.dataset.ruleArchive);
        if (r) {
          r.status = "archived"; r.edit_revision += 1;
          recordApiCall("sentinel-api-proxy.lp", "DELETE", "/api/v1/rules/" + r.rule_id + "/versions/" + r.version, {}, 200, r);
          renderRules(); updateSidebarCounts(); toast("Archived " + r.rule_id + ".");
        }
        return;
      }

      const scAct = e.target.closest("[data-sc-activate-id]");
      if (scAct) {
        const id = scAct.dataset.scActivateId;
        state.scoringRevisions.forEach((r) => {
          if (r.id === id) { r.status = "active"; state.draftScoring = clone(r.config); }
          else if (r.status === "active") r.status = "archived";
        });
        recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/scoring/revisions/" + id + "/activate", {}, 200, { active: id });
        pushAudit("scoring.activate", "Activated scoring revision " + id + ".");
        renderScoring(); toast("Activated scoring revision " + id + ".", "ok");
        return;
      }

      const selList = e.target.closest("[data-select-list]");
      if (selList) { state.selectedListId = selList.dataset.selectList; renderStaticLists(); return; }

      const selDyn = e.target.closest("[data-select-dyn]");
      if (selDyn) { state.selectedDynamicId = selDyn.dataset.selectDyn; renderDynamicLists(); return; }

      const rspRb = e.target.closest("[data-rsp-rollback]");
      if (rspRb) {
        const rsp = state.responses.find((x) => x.id === rspRb.dataset.rspRollback);
        if (rsp) {
          rsp.state = "rolled_back";
          recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/response/actions/" + rsp.id + "/rollback", {}, 200, rsp);
          pushAudit("response.rollback", "Rolled back response action " + rsp.id + " (" + rsp.target + ").");
          renderResponses(); toast("Rolled back " + rsp.target + ".", "ok");
        }
        return;
      }

      const rspDp = e.target.closest("[data-rsp-dispatch]");
      if (rspDp) {
        const rsp = state.responses.find((x) => x.id === rspDp.dataset.rspDispatch);
        if (rsp) {
          rsp.state = state.responseMode === "live" ? "completed" : "dispatched";
          renderResponses(); toast("Action " + rsp.id + " transitioned to " + rsp.state + ".", "ok");
        }
      }
    });

    // Clients filters
    document.getElementById("cl-filter-search").addEventListener("input", (e) => { state.clientsFilter.search = e.target.value; renderClients(); });
    document.getElementById("cl-filter-band").addEventListener("change", (e) => { state.clientsFilter.band = e.target.value; renderClients(); });
    document.getElementById("cl-filter-alert").addEventListener("change", (e) => { state.clientsFilter.alert = e.target.value; renderClients(); });
    document.getElementById("cl-filter-sort").addEventListener("change", (e) => { state.clientsFilter.sort = e.target.value; renderClients(); });
    document.getElementById("btn-clients-load-more").addEventListener("click", () => { state.clientsLimit += 6; renderClients(); });
    document.getElementById("btn-clients-reset").addEventListener("click", () => {
      state.clientsFilter = { search: "", band: "all", alert: "all", sort: "score_desc" };
      state.clientsLimit = 6;
      document.getElementById("cl-filter-search").value = "";
      document.getElementById("cl-filter-band").value = "all";
      document.getElementById("cl-filter-alert").value = "all";
      document.getElementById("cl-filter-sort").value = "score_desc";
      renderClients();
    });

    // Events filters
    ["domain", "client", "type", "status", "risk", "from", "to", "sort"].forEach((key) => {
      const el = document.getElementById("ev-filter-" + key);
      const evtName = (key === "domain" || key === "client" || key === "risk") ? "input" : "change";
      el.addEventListener(evtName, () => {
        state.eventsFilter[key === "risk" ? "minRisk" : key] = el.value;
        state.eventsPage = 0;
        renderEvents();
      });
    });
    document.getElementById("btn-events-prev").addEventListener("click", () => { if (state.eventsPage > 0) { state.eventsPage -= 1; renderEvents(); } });
    document.getElementById("btn-events-next").addEventListener("click", () => { state.eventsPage += 1; renderEvents(); });
    document.getElementById("btn-queries-export").addEventListener("click", exportEventsCsv);
    document.getElementById("btn-queries-reset").addEventListener("click", () => {
      state.eventsFilter = { domain: "", client: "", type: "", status: "", minRisk: 0, from: "2026-12-01", to: "2026-12-18", sort: "time_desc" };
      state.eventsPage = 0;
      document.getElementById("ev-filter-domain").value = "";
      document.getElementById("ev-filter-client").value = "";
      document.getElementById("ev-filter-type").value = "";
      document.getElementById("ev-filter-status").value = "";
      document.getElementById("ev-filter-risk").value = "0";
      document.getElementById("ev-filter-from").value = "2026-12-01";
      document.getElementById("ev-filter-to").value = "2026-12-18";
      document.getElementById("ev-filter-sort").value = "time_desc";
      renderEvents();
    });

    // Alerts & Whitelist
    document.querySelectorAll("[data-alert-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.alertFilter.state = btn.dataset.alertFilter;
        document.querySelectorAll("[data-alert-filter]").forEach((b) => b.classList.toggle("is-active", b === btn));
        renderAlerts();
      });
    });
    document.getElementById("alert-severity-filter").addEventListener("change", (e) => { state.alertFilter.severity = e.target.value; renderAlerts(); });
    document.getElementById("btn-open-whitelist-modal").addEventListener("click", openAddWhitelistModal);

    // Rules
    document.querySelectorAll("[data-rule-status]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.ruleFilter.status = btn.dataset.ruleStatus;
        document.querySelectorAll("[data-rule-status]").forEach((b) => b.classList.toggle("is-active", b === btn));
        renderRules();
      });
    });
    document.getElementById("rule-search").addEventListener("input", (e) => { state.ruleFilter.search = e.target.value; renderRules(); });
    document.getElementById("btn-view-schemas").addEventListener("click", openRuleSchemasDrawer);
    document.getElementById("btn-new-rule").addEventListener("click", openCreateRuleModal);
    document.getElementById("btn-run-sim").addEventListener("click", runRuleSimulation);
    document.getElementById("btn-test-re2").addEventListener("click", runRe2Check);
    document.querySelectorAll("[data-re2-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("re2-pattern-input").value = btn.dataset.re2Preset;
        runRe2Check();
      });
    });

    // Scoring
    ["sc-half-life", "sc-min-families", "sc-th-alert", "sc-th-high", "sc-th-review", "sc-th-urgent"].forEach((id) => {
      document.getElementById(id).addEventListener("input", (e) => {
        const val = Number(e.target.value);
        if (id === "sc-half-life") state.draftScoring.decay_half_life_seconds = val;
        if (id === "sc-min-families") state.draftScoring.minimum_independent_families_for_high_confidence = val;
        if (id === "sc-th-alert") state.draftScoring.alert_threshold = val;
        if (id === "sc-th-high") state.draftScoring.high_priority_threshold = val;
        if (id === "sc-th-review") state.draftScoring.review_threshold = val;
        if (id === "sc-th-urgent") state.draftScoring.urgent_review_threshold = val;
        refreshScoringComputed();
      });
    });
    document.getElementById("btn-scoring-normalize").addEventListener("click", () => {
      const fams = DATA.SCORING_FAMILIES;
      const sum = fams.reduce((s, f) => s + (Number(state.draftScoring.family_weights[f]) || 1), 0);
      let acc = 0;
      fams.forEach((f, idx) => {
        if (idx === fams.length - 1) {
          state.draftScoring.family_weights[f] = Math.max(1, 1000 - acc);
        } else {
          const scaled = Math.max(1, Math.round(((Number(state.draftScoring.family_weights[f]) || 1) / sum) * 1000));
          state.draftScoring.family_weights[f] = scaled;
          acc += scaled;
        }
      });
      renderScoring();
      toast("Weights normalized to 1000.", "ok");
    });
    document.getElementById("btn-scoring-save-draft").addEventListener("click", () => {
      const v = validateScoringConfig(state.draftScoring);
      if (!v.valid) return toast(v.errs[0], "danger");
      const nextVer = state.scoringRevisions.length + 1;
      const rev = {
        id: "scr-" + String(nextVer).padStart(3, "0"),
        version: nextVer,
        status: "draft",
        content_hash: fakeHash(JSON.stringify(state.draftScoring) + nextVer),
        updated_at: new Date().toISOString(),
        author: "secops-admin",
        note: "Saved draft revision from console.",
        config: clone(state.draftScoring)
      };
      state.scoringRevisions.unshift(rev);
      recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/scoring/revisions", rev.config, 200, rev);
      renderScoringRevisions();
      toast("Saved draft revision " + rev.id + ".", "ok");
    });
    document.getElementById("btn-scoring-activate").addEventListener("click", () => {
      const v = validateScoringConfig(state.draftScoring);
      if (!v.valid) return toast(v.errs[0], "danger");
      const nextVer = state.scoringRevisions.length + 1;
      state.scoringRevisions.forEach((r) => { if (r.status === "active") r.status = "archived"; });
      const rev = {
        id: "scr-" + String(nextVer).padStart(3, "0"),
        version: nextVer,
        status: "active",
        content_hash: fakeHash(JSON.stringify(state.draftScoring) + nextVer),
        updated_at: new Date().toISOString(),
        author: "secops-admin",
        note: "Activated directly from scoring editor.",
        config: clone(state.draftScoring)
      };
      state.scoringRevisions.unshift(rev);
      recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/scoring/revisions/" + rev.id + "/activate", {}, 200, rev);
      pushAudit("scoring.activate", "Activated scoring revision " + rev.id + " (v" + rev.version + ").");
      renderScoring();
      toast("Activated scoring revision " + rev.id + ".", "ok");
    });
    document.getElementById("btn-calc-add-signal").addEventListener("click", () => {
      state.calcSignals.push({ id: "sig-" + Date.now(), family: "behavioral", strength: 0.7, age_minutes: 5, confidence: "medium", independence_key: "manual:" + Date.now() });
      renderCalcSignals();
      refreshScoringComputed();
    });

    // Lists
    document.getElementById("btn-export-all-lists").addEventListener("click", () => {
      downloadFile("threat-sentinel-lists.json", JSON.stringify({ static: state.lists, dynamic: state.dynamicLists }, null, 2), "application/json");
      toast("Exported all static and dynamic lists.", "ok");
    });
    document.getElementById("btn-new-static-list").addEventListener("click", () => {
      openModal({
        title: "Create Static Managed List",
        body: `
          <div class="ts-form-grid">
            <div class="ts-field"><label class="ts-label" for="nl-id">List ID</label><input id="nl-id" class="ts-input mono" placeholder="custom-ioc-domains" /><span class="ts-hint">^[a-z0-9][a-z0-9_-]{0,63}$</span></div>
            <div class="ts-field"><label class="ts-label" for="nl-type">Indicator type</label><select id="nl-type" class="ts-select"><option>domain</option><option>ip</option><option>url</option><option>hash</option></select></div>
            <div class="ts-field ts-form-span-2"><label class="ts-label" for="nl-name">Display name</label><input id="nl-name" class="ts-input" placeholder="Custom IOC Domains" /></div>
            <div class="ts-field"><label class="ts-label" for="nl-cat">Category</label><input id="nl-cat" class="ts-input" value="malware" /></div>
            <div class="ts-field"><label class="ts-label" for="nl-ttl">TTL (seconds)</label><input id="nl-ttl" class="ts-input mono" type="number" value="86400" /></div>
          </div>
        `,
        foot: `<button type="button" class="ts-btn" id="nl-cancel">Cancel</button><button type="button" class="ts-btn ts-btn-primary" id="nl-save">Create List</button>`,
        onMount: () => {
          document.getElementById("nl-cancel").addEventListener("click", closeModal);
          document.getElementById("nl-save").addEventListener("click", () => {
            const id = document.getElementById("nl-id").value.trim();
            const name = document.getElementById("nl-name").value.trim() || id;
            if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(id)) return toast("List ID must match ^[a-z0-9][a-z0-9_-]{0,63}$.", "danger");
            if (state.lists.some((l) => l.id === id)) return toast("List ID already exists.", "warn");
            const nl = {
              id, name, type: document.getElementById("nl-type").value, origin: "managed",
              category: document.getElementById("nl-cat").value.trim() || "custom", status: "staged", enabled: false,
              tags: ["custom"], ttl_seconds: Number(document.getElementById("nl-ttl").value) || 86400,
              source: "manual", content_hash: fakeHash(id), description: "User-created managed indicator list.", entries: []
            };
            state.lists.unshift(nl);
            state.selectedListId = id;
            recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/lists", nl, 200, nl);
            closeModal(); renderStaticLists(); renderImportTargets(); updateSidebarCounts();
            toast("Created list " + id + ".", "ok");
          });
        }
      });
    });
    document.getElementById("btn-new-dynamic-list").addEventListener("click", () => {
      const id = "dyn-list-" + (state.dynamicLists.length + 1);
      state.dynamicLists.unshift({
        id, name: "Dynamic List " + (state.dynamicLists.length + 1), subject_type: "client", composition: "all", status: "active", version: 1, lookback_minutes: 1440,
        condition_hash: fakeHash(id), description: "Custom predicate-driven dynamic client list.",
        predicates: [{ kind: "score_threshold", operator: "ge", threshold: 250 }],
        membership: [], history: []
      });
      state.selectedDynamicId = id;
      renderDynamicLists(); updateSidebarCounts();
      toast("Created " + id + ". Dynamic-to-dynamic references are disallowed.", "ok");
    });
    document.getElementById("btn-imp-preview").addEventListener("click", previewImport);
    document.getElementById("btn-imp-commit").addEventListener("click", () => {
      if (!state.pendingImport || !state.pendingImport.valid.length) return;
      const list = state.lists.find((l) => l.id === state.pendingImport.listId);
      if (!list) return;
      let added = 0;
      state.pendingImport.valid.forEach((item) => {
        if (!list.entries.some((e) => e.value.toLowerCase() === item.value.toLowerCase())) {
          list.entries.unshift({ value: item.value, type: item.type, added_at: new Date().toISOString(), matches: 0 });
          added += 1;
        }
      });
      recordApiCall("sentinel-api-proxy.lp", "POST", "/api/v1/lists/import/commit", { list_id: list.id, count: added }, 200, { added });
      pushAudit("list.import", "Committed " + added + " indicators into " + list.id + ".");
      state.pendingImport = null;
      document.getElementById("btn-imp-commit").disabled = true;
      renderStaticLists();
      toast("Committed " + added + " indicators to " + list.name + ".", "ok");
    });

    // Response mode & simulator
    document.querySelectorAll("[data-resp-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const next = btn.dataset.respMode;
        if (next === "live" && state.responseMode !== "live") {
          openModal({
            title: "Enable Live Response Mode?",
            body: `<p style="margin:0;">Switching to <strong class="mono">live</strong> allows eligible response proposals to modify active ThreatDNS rules immediately. Confirm to proceed in this reference console.</p>`,
            foot: `<button type="button" class="ts-btn" id="rm-cancel">Cancel</button><button type="button" class="ts-btn ts-btn-danger-solid" id="rm-confirm">Enable Live</button>`,
            onMount: () => {
              document.getElementById("rm-cancel").addEventListener("click", closeModal);
              document.getElementById("rm-confirm").addEventListener("click", () => {
                state.responseMode = "live"; closeModal(); renderResponses(); updateSidebarCounts(); toast("Response mode set to live.", "warn");
              });
            }
          });
        } else {
          state.responseMode = next; renderResponses(); updateSidebarCounts(); toast("Response mode set to " + next + ".");
        }
      });
    });
    document.getElementById("btn-resp-simulate").addEventListener("click", () => {
      const outcome = document.getElementById("resp-sim-outcome").value;
      const statusMap = {
        SUCCESS: { state: "completed", refusal: "" },
        REFUSAL: { state: "failed", refusal: "protection_active" },
        TIMEOUT_BEFORE_DISPATCH: { state: "expired", refusal: "timeout_before_dispatch" },
        OUT_OF_BAND_CONFLICT: { state: "failed", refusal: "scope_conflict" },
        BUDGET_EXHAUSTED: { state: "failed", refusal: "budget_exhausted" }
      };
      const m = statusMap[outcome];
      const rsp = {
        id: "rsp-" + (305 + state.responses.length),
        policy_version: "auto-ioc-v1",
        kind: "exact_domain_block",
        target: "sim-" + state.responses.length + ".example",
        client_ip: "10.20.20.41",
        state: m.state,
        attempts: 1,
        max_attempts: 3,
        idempotency_key: "idem-sim-" + Date.now().toString(36),
        refusal_code: m.refusal,
        created_at: new Date().toISOString()
      };
      state.responses.unshift(rsp);
      renderResponses();
      toast("Simulated " + outcome + " (" + rsp.state + ").", m.refusal ? "warn" : "ok");
    });

    // IP-Sentinel
    document.getElementById("btn-run-lookup").addEventListener("click", () => runIpLookup(document.getElementById("lookup-input").value));
    document.querySelectorAll("[data-lookup-sample]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("lookup-input").value = btn.dataset.lookupSample;
        runIpLookup(btn.dataset.lookupSample);
      });
    });
    document.getElementById("btn-run-batch").addEventListener("click", runBatchLookup);
    document.getElementById("btn-add-class").addEventListener("click", () => {
      openModal({
        title: "Set Manual Classification Override",
        body: `
          <div class="ts-form-grid">
            <div class="ts-field"><label class="ts-label" for="mc-ind">Indicator</label><input id="mc-ind" class="ts-input mono" value="185.220.101.1" /></div>
            <div class="ts-field"><label class="ts-label" for="mc-cls">Classification</label><select id="mc-cls" class="ts-select"><option>malicious</option><option>suspicious</option><option>allowlisted</option><option>clean</option></select></div>
            <div class="ts-field"><label class="ts-label" for="mc-sev">Severity</label><select id="mc-sev" class="ts-select"><option>critical</option><option>high</option><option>medium</option><option>low</option><option>none</option></select></div>
            <div class="ts-field"><label class="ts-label" for="mc-comment">Comment</label><input id="mc-comment" class="ts-input" placeholder="Analyst rationale" value="Verified Tor exit node" /></div>
          </div>
        `,
        foot: `<button type="button" class="ts-btn" id="mc-cancel">Cancel</button><button type="button" class="ts-btn ts-btn-primary" id="mc-save">Save Override</button>`,
        onMount: () => {
          document.getElementById("mc-cancel").addEventListener("click", closeModal);
          document.getElementById("mc-save").addEventListener("click", () => {
            const ind = document.getElementById("mc-ind").value.trim();
            const t = detectIndicatorType(ind);
            if (!t) return toast("Invalid indicator.", "danger");
            const existing = state.classifications.findIndex((x) => x.indicator === ind);
            const rec = {
              id: "mc-" + Date.now().toString(36), indicator: ind, type: t,
              classification: document.getElementById("mc-cls").value,
              severity: document.getElementById("mc-sev").value,
              comment: document.getElementById("mc-comment").value.trim() || "Manual override",
              updated_at: new Date().toISOString(), actor: "secops-admin"
            };
            if (existing >= 0) state.classifications[existing] = rec;
            else state.classifications.unshift(rec);
            recordApiCall("sentinel-proxy.lp", "POST", "/management/classifications", rec, 200, rec);
            closeModal(); renderSentinelClassifications();
            toast("Saved manual override for " + ind + ".", "ok");
          });
        }
      });
    });

    document.getElementById("btn-pol-validate").addEventListener("click", () => {
      state.policyState.lastValidatedAt = new Date().toISOString();
      pushAudit("policy.validate", "Dry-run validated draft policy without persisting.");
      recordApiCall("sentinel-proxy.lp", "POST", "/management/policy/validate", {}, 200, { valid: true });
      renderPolicyAndBackups(); renderAuditHistory(); toast("Draft policy validated cleanly.", "ok");
    });
    document.getElementById("btn-pol-activate").addEventListener("click", () => {
      state.policyState.prevActiveVersion = state.policyState.activeVersion;
      state.policyState.activeVersion += 1;
      pushAudit("config.activate", "Activated policy-v" + state.policyState.activeVersion + " (archived prev-active v" + state.policyState.prevActiveVersion + ").");
      recordApiCall("sentinel-proxy.lp", "POST", "/management/policy/activate", {}, 200, state.policyState);
      renderPolicyAndBackups(); renderAuditHistory(); toast("Activated policy-v" + state.policyState.activeVersion + ".", "ok");
    });
    document.getElementById("btn-pol-rollback").addEventListener("click", () => {
      const tmp = state.policyState.activeVersion;
      state.policyState.activeVersion = state.policyState.prevActiveVersion;
      state.policyState.prevActiveVersion = tmp;
      pushAudit("config.rollback", "Rolled back active policy to v" + state.policyState.activeVersion + ".");
      recordApiCall("sentinel-proxy.lp", "POST", "/management/policy/rollback", {}, 200, state.policyState);
      renderPolicyAndBackups(); renderAuditHistory(); toast("Rolled back to policy-v" + state.policyState.activeVersion + ".", "warn");
    });
    document.getElementById("btn-backup-create").addEventListener("click", () => {
      const name = "sentinel-" + new Date().toISOString().replace(/[:.]/g, "").slice(0, 15) + "Z.zip";
      state.backups.unshift({ name, size_bytes: 2890112, created_at: new Date().toISOString(), manifest_ok: true, scope: "full" });
      recordApiCall("sentinel-proxy.lp", "POST", "/management/backups", {}, 200, { name });
      renderPolicyAndBackups(); toast("Created recovery backup " + name + ".", "ok");
    });
    document.getElementById("btn-backup-prune").addEventListener("click", () => {
      const before = state.backups.length;
      if (before <= 2) return toast("Already at 2 backups or fewer.");
      state.backups = state.backups.slice(0, 2);
      recordApiCall("sentinel-proxy.lp", "POST", "/management/backups/prune?keep=2", {}, 200, { pruned: before - 2 });
      renderPolicyAndBackups(); toast("Pruned " + (before - 2) + " older backup(s).", "ok");
    });
  }

  function init() {
    bindEvents();
    renderOverview();
    updateSidebarCounts();
    runIpLookup("185.220.101.1");
    runRe2Check();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
