/* ============================================================================
 * sentinel-data.js — Reference Schemas, Sample Telemetry & Proxy Adapter Spec
 * Pure vanilla JavaScript (no libraries).
 *
 * NOTE: This file ships a cohesive local reference dataset matching the exact
 * Threat-Sentinel (/api/v1/*) and IP-Sentinel (/lookup/*, /management/*) JSON
 * envelopes documented in the reference files. In production inside ThreatDNS,
 * swap window.SENTINEL_PROXY_CALL for window.SENTINEL.fetch() targeting
 * /admin/lymaGroups/sentinel/sentinel-api-proxy?path=... and
 * /admin/lymaGroups/pages/sentinel-proxy?path=...
 * ============================================================================ */

(function () {
  "use strict";

  const NOW = Date.parse("2026-12-18T18:30:00Z");
  function isoOffset(minutesAgo) {
    return new Date(NOW - minutesAgo * 60 * 1000).toISOString();
  }

  /* ------------------------------------------------------------------------
   * Detector Registry (mirrors app/rules/schemas.py & config/dns_rules.yaml)
   * ------------------------------------------------------------------------ */
  const RULE_SCHEMAS = [
    {
      detector_id: "behavioral.burst",
      family: "behavioral",
      description: "Detects sudden per-client query rate spikes deviating from baseline.",
      window_sizes: ["1m", "5m", "15m", "1h", "24h"],
      conditions: [
        { key: "minimum_queries_per_minute", label: "Minimum queries / min", type: "number", min: 1, max: 100000, step: 1, defaultValue: 100 },
        { key: "minimum_robust_deviation", label: "Minimum robust deviation (MAD)", type: "number", min: 1, max: 100, step: 0.5, defaultValue: 6 },
        { key: "baseline_required", label: "Require historical baseline", type: "boolean", defaultValue: true }
      ]
    },
    {
      detector_id: "response.nxdomain",
      family: "dns_response",
      description: "Flags excessive NXDOMAIN ratios indicating scanning or dead C2 domains.",
      window_sizes: ["1m", "5m", "15m", "1h", "24h"],
      conditions: [
        { key: "minimum_known_replies", label: "Minimum known replies", type: "number", min: 1, max: 100000, step: 1, defaultValue: 50 },
        { key: "minimum_ratio", label: "Minimum NXDOMAIN ratio", type: "number", min: 0.05, max: 1, step: 0.01, defaultValue: 0.8 }
      ]
    },
    {
      detector_id: "dga.lexical",
      family: "dga",
      description: "Detects algorithmically generated domains using length, entropy, and NXDOMAIN rate.",
      window_sizes: ["1m", "5m", "15m", "1h", "24h"],
      conditions: [
        { key: "minimum_candidate_domains", label: "Minimum candidate domains", type: "number", min: 1, max: 50000, step: 1, defaultValue: 50 },
        { key: "minimum_label_length", label: "Minimum label length", type: "number", min: 6, max: 63, step: 1, defaultValue: 20 },
        { key: "minimum_entropy", label: "Minimum Shannon entropy", type: "number", min: 1, max: 6, step: 0.1, defaultValue: 3.5 },
        { key: "minimum_nxdomain_ratio", label: "Minimum NXDOMAIN ratio", type: "number", min: 0, max: 1, step: 0.01, defaultValue: 0.8 },
        { key: "minimum_known_replies", label: "Minimum known replies", type: "number", min: 1, max: 100000, step: 1, defaultValue: 50 }
      ]
    },
    {
      detector_id: "tunnel.subdomains",
      family: "dns_tunneling",
      description: "Identifies DNS exfiltration or tunneling via high-entropy unique subdomains.",
      window_sizes: ["1m", "5m", "15m", "1h", "24h"],
      conditions: [
        { key: "minimum_distinct_subdomains", label: "Minimum distinct subdomains", type: "number", min: 1, max: 100000, step: 1, defaultValue: 100 },
        { key: "minimum_subdomain_length", label: "Minimum subdomain length", type: "number", min: 8, max: 253, step: 1, defaultValue: 30 },
        { key: "minimum_entropy", label: "Minimum Shannon entropy", type: "number", min: 1, max: 6, step: 0.1, defaultValue: 4.0 }
      ]
    },
    {
      detector_id: "beacon.periodic",
      family: "beaconing",
      description: "Finds periodic C2 callbacks with low interval coefficient of variation.",
      window_sizes: ["15m", "1h", "24h"],
      conditions: [
        { key: "minimum_hits", label: "Minimum callback hits", type: "number", min: 3, max: 10000, step: 1, defaultValue: 20 },
        { key: "minimum_span_minutes", label: "Minimum span (minutes)", type: "number", min: 5, max: 1440, step: 1, defaultValue: 30 },
        { key: "minimum_mean_interval_seconds", label: "Min mean interval (s)", type: "number", min: 1, max: 86400, step: 1, defaultValue: 10 },
        { key: "maximum_interval_cv", label: "Max interval CV", type: "number", min: 0.01, max: 1, step: 0.01, defaultValue: 0.1 },
        { key: "allowlisted_domains", label: "Allowlisted domains (comma-separated)", type: "list", defaultValue: [] }
      ]
    }
  ];

  const SCORING_FAMILIES = [
    "threat_intelligence",
    "dns_tunneling",
    "dga",
    "beaconing",
    "behavioral",
    "dns_response",
    "domain_reputation"
  ];

  const PREDICATE_KINDS = [
    { kind: "score_threshold", label: "Risk score threshold", paramType: "score", desc: "Client risk score comparison (0–1000)" },
    { kind: "alert_state", label: "Alert state", paramType: "alert_state", desc: "Open or closed alert presence" },
    { kind: "list_match", label: "Static list match", paramType: "static_list", desc: "Matched an indicator in a static managed list" },
    { kind: "pattern_signal", label: "Pattern signal (RE2)", paramType: "pattern", desc: "Domain pattern signal match" },
    { kind: "whitelist_presence", label: "Whitelist presence", paramType: "boolean", desc: "Whether subject is currently whitelisted" },
    { kind: "exact_domain", label: "Exact domain", paramType: "text", desc: "Exact DNS name match" },
    { kind: "domain_subtree", label: "Domain subtree", paramType: "text", desc: "Domain and all child subdomains" },
    { kind: "domain_regex", label: "Domain regex (RE2)", paramType: "pattern", desc: "Bounded RE2 expression on query domain" },
    { kind: "query_type", label: "DNS query type", paramType: "qtypes", desc: "A, AAAA, MX, TXT, NS, CNAME, PTR, SOA, SRV, ANY" },
    { kind: "query_status", label: "DNS response status", paramType: "qstatuses", desc: "NOERROR, NXDOMAIN, SERVFAIL, REFUSED, TIMEOUT" },
    { kind: "rule_match", label: "Rule match", paramType: "rule", desc: "Triggered a specific detection rule ID" }
  ];

  const QUERY_TYPES = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "PTR", "SOA", "SRV", "ANY"];
  const QUERY_STATUSES = ["NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "TIMEOUT"];

  /* ------------------------------------------------------------------------
   * Initial Scoring Revisions (mirrors config/scoring.yaml)
   * ------------------------------------------------------------------------ */
  const INITIAL_SCORING_REVISIONS = [
    {
      id: "scr-002",
      version: 2,
      status: "active",
      content_hash: "9f84c201e7b13d64c29a8f50e2b1d74c6a8e01f329b7d54e1a0c98b32f1e4a77",
      updated_at: isoOffset(180),
      author: "secops-admin",
      note: "Balanced baseline weights matching config/scoring.yaml.",
      config: {
        family_weights: {
          threat_intelligence: 250,
          dns_tunneling: 200,
          dga: 150,
          beaconing: 150,
          behavioral: 100,
          dns_response: 75,
          domain_reputation: 75
        },
        decay_half_life_seconds: 3600,
        alert_threshold: 250,
        high_priority_threshold: 400,
        review_threshold: 600,
        urgent_review_threshold: 800,
        minimum_independent_families_for_high_confidence: 2
      }
    },
    {
      id: "scr-001",
      version: 1,
      status: "archived",
      content_hash: "3c11d902a5f64e88b01c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f30",
      updated_at: isoOffset(10080),
      author: "secops-admin",
      note: "Initial deployment weighting.",
      config: {
        family_weights: {
          threat_intelligence: 220,
          dns_tunneling: 180,
          dga: 160,
          beaconing: 140,
          behavioral: 120,
          dns_response: 100,
          domain_reputation: 80
        },
        decay_half_life_seconds: 7200,
        alert_threshold: 250,
        high_priority_threshold: 420,
        review_threshold: 620,
        urgent_review_threshold: 820,
        minimum_independent_families_for_high_confidence: 2
      }
    }
  ];

  /* ------------------------------------------------------------------------
   * Initial Rules (exact 5 deployed rules from config/dns_rules.yaml)
   * ------------------------------------------------------------------------ */
  const INITIAL_RULES = [
    {
      rule_id: "behavioral.burst",
      version: 1,
      edit_revision: 3,
      family: "behavioral",
      status: "active",
      window_size: "1m",
      cooldown_seconds: 1800,
      severity: "medium",
      definition_hash: "a1c4f9208e72b6114d9f0a3c22e84b76",
      updated_at: isoOffset(420),
      conditions: {
        minimum_queries_per_minute: 100,
        minimum_robust_deviation: 6,
        baseline_required: true
      },
      history: [
        { version: 1, status: "active", edited_at: isoOffset(420), reason: "Production baseline from dns_rules.yaml", conditions: { minimum_queries_per_minute: 100, minimum_robust_deviation: 6, baseline_required: true } }
      ]
    },
    {
      rule_id: "response.nxdomain",
      version: 1,
      edit_revision: 2,
      family: "dns_response",
      status: "active",
      window_size: "5m",
      cooldown_seconds: 1800,
      severity: "medium",
      definition_hash: "b72e91f30c44a10982df33e15b90c421",
      updated_at: isoOffset(1440),
      conditions: {
        minimum_known_replies: 50,
        minimum_ratio: 0.8
      },
      history: [
        { version: 1, status: "active", edited_at: isoOffset(1440), reason: "Initial NXDOMAIN ratio rule", conditions: { minimum_known_replies: 50, minimum_ratio: 0.8 } }
      ]
    },
    {
      rule_id: "dga.lexical",
      version: 2,
      edit_revision: 5,
      family: "dga",
      status: "active",
      window_size: "5m",
      cooldown_seconds: 1800,
      severity: "high",
      definition_hash: "c93d45e18f22b71055ac84f91e07d312",
      updated_at: isoOffset(600),
      conditions: {
        minimum_candidate_domains: 50,
        minimum_label_length: 20,
        minimum_entropy: 3.5,
        minimum_nxdomain_ratio: 0.8,
        minimum_known_replies: 50
      },
      history: [
        { version: 2, status: "active", edited_at: isoOffset(600), reason: "Raised minimum entropy to 3.5 to cut CDN false positives", conditions: { minimum_candidate_domains: 50, minimum_label_length: 20, minimum_entropy: 3.5, minimum_nxdomain_ratio: 0.8, minimum_known_replies: 50 } },
        { version: 1, status: "archived", edited_at: isoOffset(8640), reason: "Initial DGA threshold", conditions: { minimum_candidate_domains: 40, minimum_label_length: 16, minimum_entropy: 3.1, minimum_nxdomain_ratio: 0.7, minimum_known_replies: 30 } }
      ]
    },
    {
      rule_id: "tunnel.subdomains",
      version: 2,
      edit_revision: 4,
      family: "dns_tunneling",
      status: "active",
      window_size: "5m",
      cooldown_seconds: 1800,
      severity: "high",
      definition_hash: "d14a77b90e31c42891bf26a03d85e409",
      updated_at: isoOffset(900),
      conditions: {
        minimum_distinct_subdomains: 100,
        minimum_subdomain_length: 30,
        minimum_entropy: 4.0
      },
      history: [
        { version: 2, status: "active", edited_at: isoOffset(900), reason: "Tightened entropy floor to 4.0 for DNS tunneling", conditions: { minimum_distinct_subdomains: 100, minimum_subdomain_length: 30, minimum_entropy: 4.0 } },
        { version: 1, status: "archived", edited_at: isoOffset(12960), reason: "Initial tunneling rule", conditions: { minimum_distinct_subdomains: 80, minimum_subdomain_length: 24, minimum_entropy: 3.6 } }
      ]
    },
    {
      rule_id: "beacon.periodic",
      version: 2,
      edit_revision: 4,
      family: "beaconing",
      status: "active",
      window_size: "1h",
      cooldown_seconds: 1800,
      severity: "medium",
      definition_hash: "e85c62a47d19b53304df71c82a96f518",
      updated_at: isoOffset(1120),
      conditions: {
        minimum_hits: 20,
        minimum_span_minutes: 30,
        minimum_mean_interval_seconds: 10,
        maximum_interval_cv: 0.1,
        allowlisted_domains: ["ntp.org", "update.microsoft.com"]
      },
      history: [
        { version: 2, status: "active", edited_at: isoOffset(1120), reason: "Added OS telemetry allowlist", conditions: { minimum_hits: 20, minimum_span_minutes: 30, minimum_mean_interval_seconds: 10, maximum_interval_cv: 0.1, allowlisted_domains: ["ntp.org", "update.microsoft.com"] } },
        { version: 1, status: "archived", edited_at: isoOffset(14400), reason: "Initial beaconing detection", conditions: { minimum_hits: 20, minimum_span_minutes: 30, minimum_mean_interval_seconds: 10, maximum_interval_cv: 0.1, allowlisted_domains: [] } }
      ]
    },
    {
      rule_id: "dga.lexical-strict",
      version: 1,
      edit_revision: 1,
      family: "dga",
      status: "draft",
      window_size: "15m",
      cooldown_seconds: 900,
      severity: "high",
      definition_hash: "f02b83d14c66a90128ce55b74d12c622",
      updated_at: isoOffset(55),
      conditions: {
        minimum_candidate_domains: 30,
        minimum_label_length: 18,
        minimum_entropy: 3.3,
        minimum_nxdomain_ratio: 0.72,
        minimum_known_replies: 30
      },
      history: [
        { version: 1, status: "draft", edited_at: isoOffset(55), reason: "Candidate tighter DGA rule pending simulation", conditions: { minimum_candidate_domains: 30, minimum_label_length: 18, minimum_entropy: 3.3, minimum_nxdomain_ratio: 0.72, minimum_known_replies: 30 } }
      ]
    }
  ];

  /* ------------------------------------------------------------------------
   * Clients with Live Signals (powers real calculate_score() across app)
   * ------------------------------------------------------------------------ */
  const INITIAL_CLIENTS = [
    {
      id: "cl-10-20-20-41",
      ip: "10.20.20.41",
      hostname: "wkst-finance-04.corp.local",
      subnet: "10.20.20.0/24",
      last_seen: isoOffset(2),
      queries_24h: 18420,
      whitelisted: false,
      restrict_status: "none",
      metrics: {
        "1m": { queries_per_minute: 146, robust_deviation: 8.2, nxdomain_ratio: 0.87, known_replies: 132, candidate_domains: 64, label_length: 25, entropy: 4.28, distinct_subdomains: 142, subdomain_length: 39, beacon_hits: 32, span_minutes: 50, mean_interval_seconds: 90, interval_cv: 0.05 },
        "5m": { queries_per_minute: 124, robust_deviation: 7.4, nxdomain_ratio: 0.84, known_replies: 540, candidate_domains: 78, label_length: 24, entropy: 4.19, distinct_subdomains: 138, subdomain_length: 38, beacon_hits: 36, span_minutes: 55, mean_interval_seconds: 90, interval_cv: 0.06 },
        "15m": { queries_per_minute: 98, robust_deviation: 5.9, nxdomain_ratio: 0.78, known_replies: 1290, candidate_domains: 94, label_length: 22, entropy: 3.92, distinct_subdomains: 155, subdomain_length: 35, beacon_hits: 41, span_minutes: 58, mean_interval_seconds: 89, interval_cv: 0.07 },
        "1h": { queries_per_minute: 72, robust_deviation: 4.8, nxdomain_ratio: 0.69, known_replies: 4120, candidate_domains: 126, label_length: 22, entropy: 3.84, distinct_subdomains: 192, subdomain_length: 34, beacon_hits: 44, span_minutes: 60, mean_interval_seconds: 88, interval_cv: 0.06 },
        "24h": { queries_per_minute: 13, robust_deviation: 2.1, nxdomain_ratio: 0.28, known_replies: 18420, candidate_domains: 180, label_length: 19, entropy: 3.41, distinct_subdomains: 210, subdomain_length: 31, beacon_hits: 140, span_minutes: 600, mean_interval_seconds: 90, interval_cv: 0.08 }
      },
      signals: [
        { family: "threat_intelligence", strength: 0.96, age_minutes: 4, independence_key: "ioc:c2-gate-81.example", confidence: "high", rule_id: "ioc_domain_match", rule_version: 1, evidence: { domain: "c2-gate-81.example", list: "threatfox-domains" } },
        { family: "dns_tunneling", strength: 0.95, age_minutes: 6, independence_key: "tunnel:a8f2k.exfil-zone.example", confidence: "high", rule_id: "tunnel.subdomains", rule_version: 2, evidence: { distinct_subdomains: 138, mean_entropy: 4.19 } },
        { family: "dga", strength: 0.88, age_minutes: 9, independence_key: "dga:window-5m", confidence: "high", rule_id: "dga.lexical", rule_version: 2, evidence: { candidate_domains: 78, nxdomain_ratio: 0.84 } },
        { family: "beaconing", strength: 0.82, age_minutes: 12, independence_key: "beacon:sync-node.bad.example", confidence: "medium", rule_id: "beacon.periodic", rule_version: 2, evidence: { hits: 36, interval_cv: 0.06 } },
        { family: "behavioral", strength: 0.78, age_minutes: 3, independence_key: "burst:1m", confidence: "medium", rule_id: "behavioral.burst", rule_version: 1, evidence: { qpm: 146, robust_deviation: 8.2 } }
      ],
      domains: [
        { domain: "c2-gate-81.example", count: 412, status: "NOERROR", ioc: true, list: "threatfox-domains", qtype: "A" },
        { domain: "a9x8f2k4m9z1p3q7w2e8r5t1y4u0.exfil-zone.example", count: 138, status: "NOERROR", ioc: false, list: "", qtype: "TXT" },
        { domain: "qxmzjwpvkrtyblnfghdsa098.biz", count: 78, status: "NXDOMAIN", ioc: false, list: "", qtype: "A" },
        { domain: "sync-node.bad.example", count: 36, status: "NOERROR", ioc: true, list: "c2-blocklist", qtype: "AAAA" },
        { domain: "outlook.office365.com", count: 1480, status: "NOERROR", ioc: false, list: "", qtype: "A" }
      ],
      timeline: [
        { at: isoOffset(2), kind: "alert", text: "Alert escalated to urgent_review (composite score crossed 800)." },
        { at: isoOffset(4), kind: "signal", text: "Matched threat_intelligence rule ioc_domain_match on c2-gate-81.example." },
        { at: isoOffset(6), kind: "signal", text: "Matched dns_tunneling rule tunnel.subdomains (138 distinct subdomains, entropy 4.19)." },
        { at: isoOffset(9), kind: "signal", text: "Matched dga rule dga.lexical (78 candidate domains, 84% NXDOMAIN)." },
        { at: isoOffset(12), kind: "signal", text: "Matched beaconing rule beacon.periodic (CV 0.06 across 55m span)." }
      ]
    },
    {
      id: "cl-10-20-20-118",
      ip: "10.20.20.118",
      hostname: "srv-build-runner-02.corp.local",
      subnet: "10.20.20.0/24",
      last_seen: isoOffset(5),
      queries_24h: 42810,
      whitelisted: false,
      restrict_status: "none",
      metrics: {
        "1m": { queries_per_minute: 185, robust_deviation: 7.1, nxdomain_ratio: 0.42, known_replies: 170, candidate_domains: 48, label_length: 21, entropy: 3.62, distinct_subdomains: 112, subdomain_length: 32, beacon_hits: 28, span_minutes: 45, mean_interval_seconds: 120, interval_cv: 0.08 },
        "5m": { queries_per_minute: 152, robust_deviation: 6.8, nxdomain_ratio: 0.46, known_replies: 720, candidate_domains: 52, label_length: 21, entropy: 3.58, distinct_subdomains: 108, subdomain_length: 31, beacon_hits: 28, span_minutes: 45, mean_interval_seconds: 120, interval_cv: 0.08 },
        "15m": { queries_per_minute: 118, robust_deviation: 5.2, nxdomain_ratio: 0.38, known_replies: 1710, candidate_domains: 55, label_length: 18, entropy: 3.44, distinct_subdomains: 94, subdomain_length: 28, beacon_hits: 29, span_minutes: 48, mean_interval_seconds: 120, interval_cv: 0.09 },
        "1h": { queries_per_minute: 84, robust_deviation: 4.1, nxdomain_ratio: 0.31, known_replies: 4920, candidate_domains: 62, label_length: 17, entropy: 3.22, distinct_subdomains: 86, subdomain_length: 26, beacon_hits: 31, span_minutes: 56, mean_interval_seconds: 118, interval_cv: 0.08 },
        "24h": { queries_per_minute: 30, robust_deviation: 1.9, nxdomain_ratio: 0.14, known_replies: 42810, candidate_domains: 91, label_length: 16, entropy: 2.95, distinct_subdomains: 110, subdomain_length: 22, beacon_hits: 180, span_minutes: 1200, mean_interval_seconds: 120, interval_cv: 0.12 }
      },
      signals: [
        { family: "threat_intelligence", strength: 0.90, age_minutes: 14, independence_key: "ioc:drop-bin.malware.example", confidence: "high", rule_id: "ioc_domain_match", rule_version: 1, evidence: { domain: "drop-bin.malware.example", list: "threatfox-domains" } },
        { family: "dns_tunneling", strength: 0.85, age_minutes: 18, independence_key: "tunnel:ci-chunk.example", confidence: "high", rule_id: "tunnel.subdomains", rule_version: 2, evidence: { distinct_subdomains: 108, mean_entropy: 4.08 } },
        { family: "beaconing", strength: 0.72, age_minutes: 10, independence_key: "beacon:poll.runner-c2.example", confidence: "medium", rule_id: "beacon.periodic", rule_version: 2, evidence: { hits: 28, interval_cv: 0.08 } },
        { family: "behavioral", strength: 0.65, age_minutes: 5, independence_key: "burst:1m", confidence: "medium", rule_id: "behavioral.burst", rule_version: 1, evidence: { qpm: 185, robust_deviation: 7.1 } }
      ],
      domains: [
        { domain: "drop-bin.malware.example", count: 84, status: "NOERROR", ioc: true, list: "threatfox-domains", qtype: "A" },
        { domain: "poll.runner-c2.example", count: 28, status: "NOERROR", ioc: true, list: "c2-blocklist", qtype: "A" },
        { domain: "registry.npmjs.org", count: 6204, status: "NOERROR", ioc: false, list: "", qtype: "AAAA" },
        { domain: "ghcr.io", count: 1420, status: "NOERROR", ioc: false, list: "", qtype: "A" }
      ],
      timeline: [
        { at: isoOffset(5), kind: "signal", text: "Burst detected: 185 queries/min (robust deviation 7.1)." },
        { at: isoOffset(14), kind: "signal", text: "Matched threatfox-domains on drop-bin.malware.example." },
        { at: isoOffset(18), kind: "alert", text: "Alert opened in review band." }
      ]
    },
    {
      id: "cl-10-20-21-77",
      ip: "10.20.21.77",
      hostname: "laptop-eng-19.corp.local",
      subnet: "10.20.21.0/24",
      last_seen: isoOffset(8),
      queries_24h: 11240,
      whitelisted: false,
      restrict_status: "none",
      metrics: {
        "1m": { queries_per_minute: 112, robust_deviation: 6.2, nxdomain_ratio: 0.89, known_replies: 94, candidate_domains: 54, label_length: 23, entropy: 3.74, distinct_subdomains: 48, subdomain_length: 24, beacon_hits: 14, span_minutes: 25, mean_interval_seconds: 95, interval_cv: 0.14 },
        "5m": { queries_per_minute: 78, robust_deviation: 5.1, nxdomain_ratio: 0.86, known_replies: 360, candidate_domains: 62, label_length: 22, entropy: 3.68, distinct_subdomains: 46, subdomain_length: 22, beacon_hits: 16, span_minutes: 28, mean_interval_seconds: 95, interval_cv: 0.14 },
        "15m": { queries_per_minute: 42, robust_deviation: 3.6, nxdomain_ratio: 0.64, known_replies: 610, candidate_domains: 62, label_length: 20, entropy: 3.41, distinct_subdomains: 42, subdomain_length: 20, beacon_hits: 18, span_minutes: 32, mean_interval_seconds: 98, interval_cv: 0.15 },
        "1h": { queries_per_minute: 24, robust_deviation: 2.3, nxdomain_ratio: 0.35, known_replies: 1420, candidate_domains: 70, label_length: 19, entropy: 3.21, distinct_subdomains: 49, subdomain_length: 19, beacon_hits: 20, span_minutes: 45, mean_interval_seconds: 100, interval_cv: 0.16 },
        "24h": { queries_per_minute: 8, robust_deviation: 1.4, nxdomain_ratio: 0.12, known_replies: 11240, candidate_domains: 78, label_length: 17, entropy: 2.88, distinct_subdomains: 52, subdomain_length: 18, beacon_hits: 42, span_minutes: 240, mean_interval_seconds: 110, interval_cv: 0.22 }
      },
      signals: [
        { family: "threat_intelligence", strength: 0.92, age_minutes: 22, independence_key: "ioc:phish-auth.example", confidence: "high", rule_id: "ioc_domain_match", rule_version: 1, evidence: { domain: "phish-auth.example", list: "phishing-watchlist" } },
        { family: "dga", strength: 0.84, age_minutes: 10, independence_key: "dga:5m", confidence: "medium", rule_id: "dga.lexical", rule_version: 2, evidence: { candidate_domains: 62, entropy: 3.68 } },
        { family: "dns_response", strength: 0.78, age_minutes: 8, independence_key: "nx:5m", confidence: "medium", rule_id: "response.nxdomain", rule_version: 1, evidence: { ratio: 0.86, known_replies: 360 } },
        { family: "domain_reputation", strength: 0.65, age_minutes: 18, independence_key: "rep:newly-reg", confidence: "low", rule_id: "reputation.new_domain", rule_version: 1, evidence: { domain_age_days: 2 } }
      ],
      domains: [
        { domain: "phish-auth.example", count: 29, status: "NOERROR", ioc: true, list: "phishing-watchlist", qtype: "A" },
        { domain: "kzptvwqrmnblfdgchj01.net", count: 62, status: "NXDOMAIN", ioc: false, list: "", qtype: "A" },
        { domain: "github.com", count: 2140, status: "NOERROR", ioc: false, list: "", qtype: "A" }
      ],
      timeline: [
        { at: isoOffset(8), kind: "signal", text: "NXDOMAIN ratio reached 86% across 360 replies." },
        { at: isoOffset(10), kind: "signal", text: "DGA lexical candidate threshold exceeded (62 domains)." },
        { at: isoOffset(22), kind: "alert", text: "Matched phishing-watchlist indicator phish-auth.example." }
      ]
    },
    {
      id: "cl-10-20-22-14",
      ip: "10.20.22.14",
      hostname: "iot-camera-lobby.corp.local",
      subnet: "10.20.22.0/24",
      last_seen: isoOffset(1),
      queries_24h: 29100,
      whitelisted: false,
      restrict_status: "none",
      metrics: {
        "1m": { queries_per_minute: 62, robust_deviation: 3.1, nxdomain_ratio: 0.08, known_replies: 60, candidate_domains: 4, label_length: 10, entropy: 2.45, distinct_subdomains: 4, subdomain_length: 12, beacon_hits: 58, span_minutes: 60, mean_interval_seconds: 60, interval_cv: 0.02 },
        "5m": { queries_per_minute: 58, robust_deviation: 2.9, nxdomain_ratio: 0.07, known_replies: 280, candidate_domains: 4, label_length: 10, entropy: 2.41, distinct_subdomains: 4, subdomain_length: 12, beacon_hits: 58, span_minutes: 60, mean_interval_seconds: 60, interval_cv: 0.02 },
        "15m": { queries_per_minute: 55, robust_deviation: 2.6, nxdomain_ratio: 0.05, known_replies: 810, candidate_domains: 5, label_length: 10, entropy: 2.38, distinct_subdomains: 5, subdomain_length: 12, beacon_hits: 58, span_minutes: 60, mean_interval_seconds: 60, interval_cv: 0.02 },
        "1h": { queries_per_minute: 20, robust_deviation: 1.8, nxdomain_ratio: 0.04, known_replies: 1210, candidate_domains: 5, label_length: 10, entropy: 2.34, distinct_subdomains: 5, subdomain_length: 12, beacon_hits: 59, span_minutes: 60, mean_interval_seconds: 60, interval_cv: 0.02 },
        "24h": { queries_per_minute: 20, robust_deviation: 1.2, nxdomain_ratio: 0.03, known_replies: 29100, candidate_domains: 8, label_length: 10, entropy: 2.28, distinct_subdomains: 8, subdomain_length: 12, beacon_hits: 1410, span_minutes: 1440, mean_interval_seconds: 60, interval_cv: 0.02 }
      },
      signals: [
        { family: "beaconing", strength: 0.94, age_minutes: 7, independence_key: "beacon:hb.iot-relay.example", confidence: "high", rule_id: "beacon.periodic", rule_version: 2, evidence: { hits: 59, mean_interval_seconds: 60, interval_cv: 0.02 } },
        { family: "behavioral", strength: 0.80, age_minutes: 15, independence_key: "burst:offhours", confidence: "medium", rule_id: "behavioral.burst", rule_version: 1, evidence: { qpm: 62, robust_deviation: 3.1 } },
        { family: "domain_reputation", strength: 0.72, age_minutes: 20, independence_key: "rep:dynamic-dns", confidence: "medium", rule_id: "reputation.ddns", rule_version: 1, evidence: { provider: "dyn-example" } }
      ],
      domains: [
        { domain: "hb.iot-relay.example", count: 1410, status: "NOERROR", ioc: false, list: "", qtype: "A" },
        { domain: "pool.ntp.org", count: 180, status: "NOERROR", ioc: false, list: "", qtype: "A" }
      ],
      timeline: [
        { at: isoOffset(7), kind: "signal", text: "Periodic beaconing confirmed every 60s (CV 0.02)." },
        { at: isoOffset(15), kind: "alert", text: "Alert emitted at alert threshold (250)." }
      ]
    },
    {
      id: "cl-10-20-23-52",
      ip: "10.20.23.52",
      hostname: "wkst-marketing-08.corp.local",
      subnet: "10.20.23.0/24",
      last_seen: isoOffset(12),
      queries_24h: 8940,
      whitelisted: false,
      restrict_status: "none",
      metrics: {
        "1m": { queries_per_minute: 38, robust_deviation: 2.2, nxdomain_ratio: 0.19, known_replies: 36, candidate_domains: 12, label_length: 14, entropy: 2.91, distinct_subdomains: 11, subdomain_length: 18, beacon_hits: 9, span_minutes: 20, mean_interval_seconds: 130, interval_cv: 0.24 },
        "5m": { queries_per_minute: 32, robust_deviation: 1.9, nxdomain_ratio: 0.16, known_replies: 150, candidate_domains: 14, label_length: 14, entropy: 2.84, distinct_subdomains: 14, subdomain_length: 17, beacon_hits: 10, span_minutes: 25, mean_interval_seconds: 130, interval_cv: 0.25 },
        "15m": { queries_per_minute: 22, robust_deviation: 1.4, nxdomain_ratio: 0.11, known_replies: 320, candidate_domains: 14, label_length: 13, entropy: 2.72, distinct_subdomains: 16, subdomain_length: 15, beacon_hits: 12, span_minutes: 40, mean_interval_seconds: 135, interval_cv: 0.29 },
        "1h": { queries_per_minute: 12, robust_deviation: 1.1, nxdomain_ratio: 0.09, known_replies: 740, candidate_domains: 18, label_length: 13, entropy: 2.66, distinct_subdomains: 19, subdomain_length: 14, beacon_hits: 15, span_minutes: 55, mean_interval_seconds: 140, interval_cv: 0.31 },
        "24h": { queries_per_minute: 6, robust_deviation: 0.9, nxdomain_ratio: 0.05, known_replies: 8940, candidate_domains: 22, label_length: 12, entropy: 2.51, distinct_subdomains: 22, subdomain_length: 14, beacon_hits: 24, span_minutes: 200, mean_interval_seconds: 160, interval_cv: 0.35 }
      },
      signals: [
        { family: "domain_reputation", strength: 0.68, age_minutes: 18, independence_key: "rep:adtech", confidence: "low", rule_id: "reputation.tracker", rule_version: 1, evidence: { domain: "metrics-cdn.tracker.example" } },
        { family: "behavioral", strength: 0.45, age_minutes: 25, independence_key: "burst:minor", confidence: "low", rule_id: "behavioral.burst", rule_version: 1, evidence: { qpm: 38 } }
      ],
      domains: [
        { domain: "metrics-cdn.tracker.example", count: 312, status: "NOERROR", ioc: false, list: "", qtype: "A" },
        { domain: "fonts.googleapis.com", count: 140, status: "NOERROR", ioc: false, list: "", qtype: "AAAA" }
      ],
      timeline: [
        { at: isoOffset(18), kind: "signal", text: "Low-confidence reputation signal recorded." }
      ]
    },
    {
      id: "cl-10-20-20-5",
      ip: "10.20.20.5",
      hostname: "ns-internal-01.corp.local",
      subnet: "10.20.20.0/24",
      last_seen: isoOffset(1),
      queries_24h: 124500,
      whitelisted: true,
      restrict_status: "none",
      metrics: {
        "1m": { queries_per_minute: 210, robust_deviation: 1.1, nxdomain_ratio: 0.04, known_replies: 208, candidate_domains: 4, label_length: 9, entropy: 2.1, distinct_subdomains: 8, subdomain_length: 12, beacon_hits: 10, span_minutes: 60, mean_interval_seconds: 300, interval_cv: 0.18 },
        "5m": { queries_per_minute: 198, robust_deviation: 1.0, nxdomain_ratio: 0.03, known_replies: 990, candidate_domains: 5, label_length: 9, entropy: 2.1, distinct_subdomains: 9, subdomain_length: 12, beacon_hits: 10, span_minutes: 60, mean_interval_seconds: 300, interval_cv: 0.18 },
        "15m": { queries_per_minute: 190, robust_deviation: 0.9, nxdomain_ratio: 0.03, known_replies: 2850, candidate_domains: 6, label_length: 9, entropy: 2.1, distinct_subdomains: 12, subdomain_length: 12, beacon_hits: 12, span_minutes: 60, mean_interval_seconds: 300, interval_cv: 0.18 },
        "1h": { queries_per_minute: 185, robust_deviation: 0.8, nxdomain_ratio: 0.03, known_replies: 11100, candidate_domains: 8, label_length: 9, entropy: 2.0, distinct_subdomains: 14, subdomain_length: 11, beacon_hits: 14, span_minutes: 60, mean_interval_seconds: 300, interval_cv: 0.2 },
        "24h": { queries_per_minute: 86, robust_deviation: 0.5, nxdomain_ratio: 0.02, known_replies: 124500, candidate_domains: 12, label_length: 9, entropy: 2.0, distinct_subdomains: 18, subdomain_length: 11, beacon_hits: 40, span_minutes: 1440, mean_interval_seconds: 300, interval_cv: 0.2 }
      },
      signals: [],
      domains: [
        { domain: "pi.hole", count: 8400, status: "NOERROR", ioc: false, list: "", qtype: "A" },
        { domain: "time.cloudflare.com", count: 1440, status: "NOERROR", ioc: false, list: "", qtype: "A" }
      ],
      timeline: [
        { at: isoOffset(240), kind: "whitelist", text: "Protected by active whitelist entry wl-001 (internal resolver)." }
      ]
    },
    {
      id: "cl-10-20-24-88",
      ip: "10.20.24.88",
      hostname: "guest-tablet-03.corp.local",
      subnet: "10.20.24.0/24",
      last_seen: isoOffset(19),
      queries_24h: 4120,
      whitelisted: false,
      restrict_status: "none",
      metrics: {
        "1m": { queries_per_minute: 44, robust_deviation: 3.9, nxdomain_ratio: 0.82, known_replies: 54, candidate_domains: 19, label_length: 16, entropy: 3.12, distinct_subdomains: 12, subdomain_length: 18, beacon_hits: 4, span_minutes: 10, mean_interval_seconds: 40, interval_cv: 0.41 },
        "5m": { queries_per_minute: 28, robust_deviation: 2.8, nxdomain_ratio: 0.81, known_replies: 112, candidate_domains: 22, label_length: 16, entropy: 3.1, distinct_subdomains: 12, subdomain_length: 18, beacon_hits: 4, span_minutes: 10, mean_interval_seconds: 40, interval_cv: 0.41 },
        "15m": { queries_per_minute: 14, robust_deviation: 1.7, nxdomain_ratio: 0.44, known_replies: 198, candidate_domains: 22, label_length: 15, entropy: 2.9, distinct_subdomains: 12, subdomain_length: 17, beacon_hits: 5, span_minutes: 18, mean_interval_seconds: 42, interval_cv: 0.45 },
        "1h": { queries_per_minute: 6, robust_deviation: 1.1, nxdomain_ratio: 0.21, known_replies: 360, candidate_domains: 22, label_length: 14, entropy: 2.8, distinct_subdomains: 14, subdomain_length: 16, beacon_hits: 6, span_minutes: 40, mean_interval_seconds: 45, interval_cv: 0.48 },
        "24h": { queries_per_minute: 3, robust_deviation: 0.7, nxdomain_ratio: 0.09, known_replies: 4120, candidate_domains: 26, label_length: 13, entropy: 2.4, distinct_subdomains: 16, subdomain_length: 15, beacon_hits: 9, span_minutes: 120, mean_interval_seconds: 60, interval_cv: 0.5 }
      },
      signals: [
        { family: "dns_response", strength: 0.74, age_minutes: 19, independence_key: "nx:5m", confidence: "medium", rule_id: "response.nxdomain", rule_version: 1, evidence: { ratio: 0.81, known_replies: 112 } }
      ],
      domains: [
        { domain: "captive.old-portal.invalid", count: 91, status: "NXDOMAIN", ioc: false, list: "", qtype: "A" },
        { domain: "www.wikipedia.org", count: 140, status: "NOERROR", ioc: false, list: "", qtype: "AAAA" }
      ],
      timeline: [
        { at: isoOffset(19), kind: "signal", text: "NXDOMAIN spike detected (81% across 112 replies)." }
      ]
    },
    {
      id: "cl-10-20-21-204",
      ip: "10.20.21.204",
      hostname: "wkst-sec-lab.corp.local",
      subnet: "10.20.21.0/24",
      last_seen: isoOffset(3),
      queries_24h: 15680,
      whitelisted: false,
      restrict_status: "none",
      metrics: {
        "1m": { queries_per_minute: 92, robust_deviation: 5.4, nxdomain_ratio: 0.62, known_replies: 88, candidate_domains: 42, label_length: 22, entropy: 3.7, distinct_subdomains: 102, subdomain_length: 34, beacon_hits: 19, span_minutes: 40, mean_interval_seconds: 120, interval_cv: 0.09 },
        "5m": { queries_per_minute: 74, robust_deviation: 4.9, nxdomain_ratio: 0.59, known_replies: 350, candidate_domains: 52, label_length: 21, entropy: 3.61, distinct_subdomains: 104, subdomain_length: 33, beacon_hits: 21, span_minutes: 45, mean_interval_seconds: 120, interval_cv: 0.09 },
        "15m": { queries_per_minute: 48, robust_deviation: 3.2, nxdomain_ratio: 0.41, known_replies: 710, candidate_domains: 54, label_length: 20, entropy: 3.55, distinct_subdomains: 104, subdomain_length: 31, beacon_hits: 22, span_minutes: 50, mean_interval_seconds: 120, interval_cv: 0.09 },
        "1h": { queries_per_minute: 26, robust_deviation: 2.1, nxdomain_ratio: 0.25, known_replies: 1580, candidate_domains: 58, label_length: 19, entropy: 3.4, distinct_subdomains: 108, subdomain_length: 30, beacon_hits: 24, span_minutes: 58, mean_interval_seconds: 120, interval_cv: 0.09 },
        "24h": { queries_per_minute: 11, robust_deviation: 1.5, nxdomain_ratio: 0.14, known_replies: 15680, candidate_domains: 64, label_length: 18, entropy: 3.1, distinct_subdomains: 110, subdomain_length: 29, beacon_hits: 48, span_minutes: 240, mean_interval_seconds: 120, interval_cv: 0.11 }
      },
      signals: [
        { family: "dns_tunneling", strength: 0.88, age_minutes: 11, independence_key: "tunnel:lab-test", confidence: "high", rule_id: "tunnel.subdomains", rule_version: 2, evidence: { distinct_subdomains: 104, entropy: 4.12 } },
        { family: "dga", strength: 0.72, age_minutes: 14, independence_key: "dga:lab", confidence: "medium", rule_id: "dga.lexical", rule_version: 2, evidence: { candidate_domains: 52, entropy: 3.61 } },
        { family: "beaconing", strength: 0.68, age_minutes: 12, independence_key: "beacon:lab", confidence: "medium", rule_id: "beacon.periodic", rule_version: 2, evidence: { hits: 24, interval_cv: 0.09 } }
      ],
      domains: [
        { domain: "t8d9x2f4m1q7.tunnel-lab.example", count: 104, status: "NOERROR", ioc: false, list: "", qtype: "TXT" },
        { domain: "zkmqvrplbtwyxsjfnhgd.test", count: 52, status: "NXDOMAIN", ioc: false, list: "", qtype: "A" }
      ],
      timeline: [
        { at: isoOffset(11), kind: "signal", text: "Tunneling rule matched in lab validation run." }
      ]
    }
  ];

  /* ------------------------------------------------------------------------
   * Initial Alerts
   * ------------------------------------------------------------------------ */
  const INITIAL_ALERTS = [
    { id: "alt-1042", client_id: "cl-10-20-20-41", client_ip: "10.20.20.41", severity: "critical", state: "open", title: "Composite risk urgent review (multi-family match)", family: "threat_intelligence", rule_id: "ioc_domain_match", score_at_emit: 814, created_at: isoOffset(2), evidence: { domain: "c2-gate-81.example", matched_families: ["threat_intelligence", "dns_tunneling", "dga", "beaconing", "behavioral"] } },
    { id: "alt-1041", client_id: "cl-10-20-20-118", client_ip: "10.20.20.118", severity: "high", state: "open", title: "Known malware domain + outbound tunneling pattern", family: "dns_tunneling", rule_id: "tunnel.subdomains", score_at_emit: 520, created_at: isoOffset(18), evidence: { domain: "drop-bin.malware.example", distinct_subdomains: 108 } },
    { id: "alt-1040", client_id: "cl-10-20-21-77", client_ip: "10.20.21.77", severity: "high", state: "open", title: "Phishing indicator with lexical DGA burst", family: "dga", rule_id: "dga.lexical", score_at_emit: 412, created_at: isoOffset(22), evidence: { domain: "phish-auth.example", candidate_domains: 62, entropy: 3.68 } },
    { id: "alt-1039", client_id: "cl-10-20-22-14", client_ip: "10.20.22.14", severity: "medium", state: "open", title: "Low-jitter periodic DNS beaconing (60s)", family: "beaconing", rule_id: "beacon.periodic", score_at_emit: 268, created_at: isoOffset(15), evidence: { domain: "hb.iot-relay.example", interval_cv: 0.02 } },
    { id: "alt-1038", client_id: "cl-10-20-21-204", client_ip: "10.20.21.204", severity: "medium", state: "closed", title: "Tunneling signature from security lab workstation", family: "dns_tunneling", rule_id: "tunnel.subdomains", score_at_emit: 318, created_at: isoOffset(240), closed_at: isoOffset(180), evidence: { note: "Verified authorized red-team DNS test." } }
  ];

  /* ------------------------------------------------------------------------
   * Initial Events / Query Log (supports cursor cache + 30-day window check)
   * ------------------------------------------------------------------------ */
  const INITIAL_EVENTS = [
    { id: "ev-901", timestamp: isoOffset(1), client_ip: "10.20.20.41", domain: "c2-gate-81.example", query_type: "A", status: "NOERROR", risk_score: 840, matched_rule: "ioc_domain_match", list_match: "threatfox-domains", asn: "AS20473 Choopa LLC" },
    { id: "ev-902", timestamp: isoOffset(2), client_ip: "10.20.20.41", domain: "a9x8f2k4m9z1p3q7w2e8r5t1y4u0.exfil-zone.example", query_type: "TXT", status: "NOERROR", risk_score: 790, matched_rule: "tunnel.subdomains", list_match: "", asn: "AS64512 Local" },
    { id: "ev-903", timestamp: isoOffset(3), client_ip: "10.20.20.41", domain: "qxmzjwpvkrtyblnfghdsa098.biz", query_type: "A", status: "NXDOMAIN", risk_score: 640, matched_rule: "dga.lexical", list_match: "", asn: "Unresolved" },
    { id: "ev-904", timestamp: isoOffset(4), client_ip: "10.20.20.118", domain: "drop-bin.malware.example", query_type: "A", status: "NOERROR", risk_score: 615, matched_rule: "ioc_domain_match", list_match: "threatfox-domains", asn: "AS16509 Amazon" },
    { id: "ev-905", timestamp: isoOffset(5), client_ip: "10.20.20.118", domain: "poll.runner-c2.example", query_type: "AAAA", status: "NOERROR", risk_score: 520, matched_rule: "beacon.periodic", list_match: "c2-blocklist", asn: "AS24940 Hetzner" },
    { id: "ev-906", timestamp: isoOffset(7), client_ip: "10.20.22.14", domain: "hb.iot-relay.example", query_type: "A", status: "NOERROR", risk_score: 268, matched_rule: "beacon.periodic", list_match: "", asn: "AS14061 DigitalOcean" },
    { id: "ev-907", timestamp: isoOffset(8), client_ip: "10.20.21.77", domain: "phish-auth.example", query_type: "A", status: "NOERROR", risk_score: 488, matched_rule: "ioc_domain_match", list_match: "phishing-watchlist", asn: "AS13335 Cloudflare" },
    { id: "ev-908", timestamp: isoOffset(10), client_ip: "10.20.21.77", domain: "kzptvwqrmnblfdgchj01.net", query_type: "A", status: "NXDOMAIN", risk_score: 412, matched_rule: "dga.lexical", list_match: "", asn: "Unresolved" },
    { id: "ev-909", timestamp: isoOffset(11), client_ip: "10.20.21.204", domain: "t8d9x2f4m1q7.tunnel-lab.example", query_type: "TXT", status: "NOERROR", risk_score: 356, matched_rule: "tunnel.subdomains", list_match: "", asn: "Internal Lab" },
    { id: "ev-910", timestamp: isoOffset(13), client_ip: "10.20.20.41", domain: "sync-node.bad.example", query_type: "AAAA", status: "NOERROR", risk_score: 710, matched_rule: "beacon.periodic", list_match: "c2-blocklist", asn: "AS20473 Choopa LLC" },
    { id: "ev-911", timestamp: isoOffset(15), client_ip: "10.20.24.88", domain: "captive.old-portal.invalid", query_type: "A", status: "NXDOMAIN", risk_score: 145, matched_rule: "response.nxdomain", list_match: "", asn: "Unresolved" },
    { id: "ev-912", timestamp: isoOffset(18), client_ip: "10.20.23.52", domain: "metrics-cdn.tracker.example", query_type: "A", status: "NOERROR", risk_score: 92, matched_rule: "", list_match: "", asn: "AS15169 Google LLC" },
    { id: "ev-913", timestamp: isoOffset(22), client_ip: "10.20.20.118", domain: "registry.npmjs.org", query_type: "AAAA", status: "NOERROR", risk_score: 0, matched_rule: "", list_match: "", asn: "AS13335 Cloudflare" },
    { id: "ev-914", timestamp: isoOffset(28), client_ip: "10.20.20.5", domain: "time.cloudflare.com", query_type: "A", status: "NOERROR", risk_score: 0, matched_rule: "", list_match: "", asn: "AS13335 Cloudflare" },
    { id: "ev-915", timestamp: isoOffset(35), client_ip: "10.20.20.41", domain: "outlook.office365.com", query_type: "CNAME", status: "NOERROR", risk_score: 0, matched_rule: "", list_match: "", asn: "AS8075 Microsoft" },
    { id: "ev-916", timestamp: isoOffset(42), client_ip: "10.20.21.204", domain: "zkmqvrplbtwyxsjfnhgd.test", query_type: "MX", status: "NXDOMAIN", risk_score: 295, matched_rule: "dga.lexical", list_match: "", asn: "Unresolved" },
    { id: "ev-917", timestamp: isoOffset(51), client_ip: "10.20.20.118", domain: "ghcr.io", query_type: "A", status: "NOERROR", risk_score: 0, matched_rule: "", list_match: "", asn: "AS36459 GitHub" },
    { id: "ev-918", timestamp: isoOffset(63), client_ip: "10.20.24.88", domain: "legacy-sip.corp.local", query_type: "SRV", status: "SERVFAIL", risk_score: 88, matched_rule: "", list_match: "", asn: "Local" },
    { id: "ev-919", timestamp: isoOffset(79), client_ip: "10.20.23.52", domain: "blocked-beacon.ads.example", query_type: "PTR", status: "REFUSED", risk_score: 120, matched_rule: "", list_match: "", asn: "Local" },
    { id: "ev-920", timestamp: isoOffset(95), client_ip: "10.20.22.14", domain: "pool.ntp.org", query_type: "A", status: "TIMEOUT", risk_score: 20, matched_rule: "", list_match: "", asn: "Unresolved" },
    { id: "ev-921", timestamp: isoOffset(130), client_ip: "10.20.21.77", domain: "ns1.corp.local", query_type: "NS", status: "NOERROR", risk_score: 0, matched_rule: "", list_match: "", asn: "Local" },
    { id: "ev-922", timestamp: isoOffset(195), client_ip: "10.20.20.5", domain: "corp.local", query_type: "SOA", status: "NOERROR", risk_score: 0, matched_rule: "", list_match: "", asn: "Local" }
  ];

  /* ------------------------------------------------------------------------
   * Initial Static Managed Lists + Bundled Read-Only Feeds
   * ------------------------------------------------------------------------ */
  const INITIAL_LISTS = [
    {
      id: "threatfox-domains",
      name: "ThreatFox Active Domains",
      type: "domain",
      origin: "managed",
      category: "malware",
      status: "active",
      enabled: true,
      tags: ["ioc", "c2", "high-confidence"],
      ttl_seconds: 86400,
      source: "internal-curated",
      content_hash: "8c2f10a94d72e31b5a90f8c3d4e1b2a7f6c9d0e3b4a5f6c7d8e9a0b1c2d3e4f5",
      description: "Exact-domain IOC indicators curated from incident triage and ThreatFox exports.",
      entries: [
        { value: "c2-gate-81.example", type: "Domain", added_at: isoOffset(300), matches: 412 },
        { value: "drop-bin.malware.example", type: "Domain", added_at: isoOffset(900), matches: 84 },
        { value: "*.exfil-relay.example", type: "Domain", added_at: isoOffset(1400), matches: 0 }
      ]
    },
    {
      id: "c2-blocklist",
      name: "C2 Infrastructure Blocklist",
      type: "domain",
      origin: "managed",
      category: "c2",
      status: "active",
      enabled: true,
      tags: ["c2", "response-eligible"],
      ttl_seconds: 43200,
      source: "secops-manual",
      content_hash: "1a4b9c2d3e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b",
      description: "Verified command-and-control domains eligible for exact-domain response proposals.",
      entries: [
        { value: "sync-node.bad.example", type: "Domain", added_at: isoOffset(500), matches: 36 },
        { value: "poll.runner-c2.example", type: "Domain", added_at: isoOffset(650), matches: 28 }
      ]
    },
    {
      id: "phishing-watchlist",
      name: "Phishing Watchlist",
      type: "domain",
      origin: "managed",
      category: "phishing",
      status: "active",
      enabled: true,
      tags: ["phishing", "brand-protection"],
      ttl_seconds: 86400,
      source: "soc-feed",
      content_hash: "5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f",
      description: "Credential harvesting domains tracked for alert escalation.",
      entries: [
        { value: "phish-auth.example", type: "Domain", added_at: isoOffset(400), matches: 29 },
        { value: "sso-verify-login.example", type: "Domain", added_at: isoOffset(1800), matches: 0 }
      ]
    },
    {
      id: "corp-egress-deny-ips",
      name: "Blocked Egress IPs & CIDRs",
      type: "ip",
      origin: "managed",
      category: "abuse",
      status: "staged",
      enabled: false,
      tags: ["ip", "cidr"],
      ttl_seconds: 172800,
      source: "analyst-draft",
      content_hash: "7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c",
      description: "Staged IPv4/IPv6/CIDR indicators awaiting activation.",
      entries: [
        { value: "198.51.100.44", type: "IPv4", added_at: isoOffset(60), matches: 0 },
        { value: "203.0.113.0/24", type: "CIDRIPv4", added_at: isoOffset(60), matches: 0 },
        { value: "2001:db8:dead::/48", type: "CIDRIPv6", added_at: isoOffset(55), matches: 0 }
      ]
    },
    {
      id: "firehol-bundled-tor",
      name: "Bundled: tor_exits & et_tor",
      type: "ip",
      origin: "bundled",
      category: "tor",
      status: "active",
      enabled: true,
      tags: ["firehol", "read-only"],
      ttl_seconds: 0,
      source: "/data/threatintel",
      content_hash: "bundled-read-only-image-layer",
      description: "Read-only FireHOL Tor exit lists baked into ip-sentinel image (weight 0.95).",
      entries: [
        { value: "185.220.101.1", type: "IPv4", added_at: isoOffset(20160), matches: 14 },
        { value: "185.220.102.8", type: "IPv4", added_at: isoOffset(20160), matches: 7 }
      ]
    },
    {
      id: "spamhaus-drop-bundled",
      name: "Bundled: spamhaus_drop",
      type: "ip",
      origin: "bundled",
      category: "drop",
      status: "active",
      enabled: true,
      tags: ["spamhaus", "read-only"],
      ttl_seconds: 0,
      source: "/data/threatintel",
      content_hash: "bundled-read-only-image-layer",
      description: "Read-only Spamhaus DROP netset baked into ip-sentinel image (weight 1.00).",
      entries: [
        { value: "194.26.135.0/24", type: "CIDRIPv4", added_at: isoOffset(20160), matches: 2 }
      ]
    }
  ];

  /* ------------------------------------------------------------------------
   * Initial Dynamic Client Lists (11 predicates, all/any composition)
   * ------------------------------------------------------------------------ */
  const INITIAL_DYNAMIC_LISTS = [
    {
      id: "high-risk-active-clients",
      name: "High-Risk Active Clients",
      subject_type: "client",
      composition: "all",
      status: "active",
      version: 2,
      lookback_minutes: 1440,
      condition_hash: "4d9a2e7c1b8f0345a6e2d1c9f8b7a6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9",
      description: "Clients scoring >= 400 with an open alert and not protected by whitelist.",
      predicates: [
        { kind: "score_threshold", operator: "ge", threshold: 400 },
        { kind: "alert_state", states: ["open"] },
        { kind: "whitelist_presence", present: false }
      ],
      membership: ["10.20.20.41", "10.20.20.118", "10.20.21.77"],
      history: [
        { at: isoOffset(20), entered: ["10.20.21.77"], exited: [], remained: ["10.20.20.41", "10.20.20.118"], reason: "Scheduled evaluation cycle" },
        { at: isoOffset(120), entered: ["10.20.20.41", "10.20.20.118"], exited: [], remained: [], reason: "Condition v2 activated" }
      ]
    },
    {
      id: "tunnel-or-dga-suspects",
      name: "TXT Tunnel or DGA Suspects",
      subject_type: "client",
      composition: "any",
      status: "active",
      version: 1,
      lookback_minutes: 360,
      condition_hash: "7a1c3e5f9b2d4a6c8e0f1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5f7a9b1c3d",
      description: "Any client matching tunneling rule, DGA rule, or TXT query volume.",
      predicates: [
        { kind: "rule_match", rule_id: "tunnel.subdomains" },
        { kind: "rule_match", rule_id: "dga.lexical" },
        { kind: "query_type", query_types: ["TXT"] }
      ],
      membership: ["10.20.20.41", "10.20.20.118", "10.20.21.77", "10.20.21.204"],
      history: [
        { at: isoOffset(35), entered: ["10.20.21.204"], exited: [], remained: ["10.20.20.41", "10.20.20.118", "10.20.21.77"], reason: "Manual evaluate" }
      ]
    }
  ];

  /* ------------------------------------------------------------------------
   * Initial Whitelist Entries (optimistic concurrency revision)
   * ------------------------------------------------------------------------ */
  const INITIAL_WHITELIST = [
    { id: "wl-001", kind: "client_ip", value: "10.20.20.5", expires_at: "2027-12-31T23:59:59Z", reason: "Internal DNS forwarder (high baseline QPM expected).", revision: 2, active: true, created_at: isoOffset(4320) },
    { id: "wl-002", kind: "domain", value: "pool.ntp.org", expires_at: "2027-06-30T23:59:59Z", reason: "Suppress periodic NTP queries from beacon.periodic.", revision: 1, active: true, created_at: isoOffset(10080) },
    { id: "wl-003", kind: "cidr", value: "10.20.20.0/28", expires_at: "2027-03-01T00:00:00Z", reason: "Core network management subnet protection.", revision: 1, active: true, created_at: isoOffset(14400) }
  ];

  /* ------------------------------------------------------------------------
   * Initial Response Actions Queue (lease-based, dry_run/disabled/live)
   * ------------------------------------------------------------------------ */
  const INITIAL_RESPONSES = [
    { id: "rsp-301", policy_version: "auto-ioc-v1", kind: "exact_domain_block", target: "c2-gate-81.example", client_ip: "10.20.20.41", state: "dispatched", attempts: 1, max_attempts: 3, idempotency_key: "idem-c2-gate-81", refusal_code: "", created_at: isoOffset(3) },
    { id: "rsp-302", policy_version: "managed-list-v1", kind: "exact_domain_block", target: "drop-bin.malware.example", client_ip: "10.20.20.118", state: "completed", attempts: 1, max_attempts: 3, idempotency_key: "idem-drop-bin", refusal_code: "", created_at: isoOffset(16) },
    { id: "rsp-303", policy_version: "restrict_client_dns", kind: "restrict_client_dns", target: "10.20.20.5", client_ip: "10.20.20.5", state: "failed", attempts: 1, max_attempts: 3, idempotency_key: "idem-ns-protect", refusal_code: "protection_active", created_at: isoOffset(48) },
    { id: "rsp-304", policy_version: "managed-list-v1", kind: "exact_domain_block", target: "phish-auth.example", client_ip: "10.20.21.77", state: "rolled_back", attempts: 2, max_attempts: 3, idempotency_key: "idem-phish-auth", refusal_code: "", created_at: isoOffset(125) }
  ];

  /* ------------------------------------------------------------------------
   * IP-Sentinel Sample Lookups (/lookup/{ip} & /lookup/domain/{domain})
   * ------------------------------------------------------------------------ */
  const IP_LOOKUPS = {
    "8.8.8.8": {
      ip: "8.8.8.8",
      asn: { asn: 15169, organization: "Google LLC", country_iso: "US" },
      geo: { country_iso: "US", country_name: "United States", region: "California", city: "Mountain View", isp: "Google LLC", latitude: 37.4056, longitude: -122.0775, timezone: "America/Los_Angeles", source: "ip2location" },
      proxy: { is_proxy: false, proxy_type: "", country_code: "", country_name: "", region: "", city: "" },
      reputation: { matches: [], categories: [], risk_score: 0.0 }
    },
    "185.220.101.1": {
      ip: "185.220.101.1",
      asn: { asn: 205100, organization: "F3 Netze e.V.", country_iso: "DE" },
      geo: { country_iso: "DE", country_name: "Germany", region: "Hesse", city: "Frankfurt", isp: "F3 Netze e.V.", latitude: 50.1109, longitude: 8.6821, timezone: "Europe/Berlin", source: "ip2location" },
      proxy: { is_proxy: true, proxy_type: "TOR", country_code: "DE", country_name: "Germany", region: "Hesse", city: "Frankfurt" },
      reputation: {
        matches: [
          { list: "tor_exits", category: "tor", weight: 0.95 },
          { list: "et_tor", category: "tor", weight: 0.95 },
          { list: "ipsum.txt", category: "ipsum", weight: 0.60 }
        ],
        categories: ["tor", "ipsum"],
        risk_score: 0.98
      }
    },
    "194.26.135.42": {
      ip: "194.26.135.42",
      asn: { asn: 49981, organization: "WorldStream B.V.", country_iso: "NL" },
      geo: { country_iso: "NL", country_name: "Netherlands", region: "South Holland", city: "Naaldwijk", isp: "WorldStream B.V.", latitude: 51.9942, longitude: 4.2097, timezone: "Europe/Amsterdam", source: "maxmind" },
      proxy: { is_proxy: true, proxy_type: "DCH", country_code: "NL", country_name: "Netherlands", region: "South Holland", city: "Naaldwijk" },
      reputation: {
        matches: [
          { list: "spamhaus_drop", category: "drop", weight: 1.0 },
          { list: "threatfox_ips.txt", category: "threatfox", weight: 0.95 },
          { list: "c2_tracker", category: "c2", weight: 0.95 }
        ],
        categories: ["drop", "threatfox", "c2"],
        risk_score: 1.0
      }
    },
    "10.20.20.41": {
      ip: "10.20.20.41",
      asn: { asn: 0, organization: "Local Network", country_iso: "LOCAL" },
      geo: { country_iso: "LOCAL", country_name: "Private RFC1918", region: "-", city: "-", isp: "Internal Subnet", latitude: 0, longitude: 0, timezone: "UTC", source: "local" },
      proxy: { is_proxy: false, proxy_type: "", country_code: "", country_name: "", region: "", city: "" },
      reputation: { matches: [], categories: [], risk_score: 0.0 }
    },
    "198.51.100.44": {
      ip: "198.51.100.44",
      asn: { asn: 64496, organization: "Documentation Network", country_iso: "ZZ" },
      geo: { country_iso: "ZZ", country_name: "Reserved Test-Net", region: "-", city: "-", isp: "Example ISP", latitude: 0, longitude: 0, timezone: "UTC", source: "ip2location" },
      proxy: { is_proxy: true, proxy_type: "VPN", country_code: "ZZ", country_name: "Reserved Test-Net", region: "-", city: "-" },
      reputation: {
        matches: [
          { list: "abuseipdb_30d", category: "abuse", weight: 0.60 },
          { list: "bruteforceblocker", category: "brute_force", weight: 0.70 }
        ],
        categories: ["abuse", "brute_force"],
        risk_score: 0.87
      }
    }
  };

  const INITIAL_CLASSIFICATIONS = [
    { id: "mc-01", indicator: "194.26.135.42", type: "IPv4", classification: "malicious", severity: "critical", comment: "Confirmed C2 relay during IR-2026-114.", updated_at: isoOffset(310), actor: "secops-admin" },
    { id: "mc-02", indicator: "8.8.8.8", type: "IPv4", classification: "allowlisted", severity: "none", comment: "Approved upstream public DNS resolver.", updated_at: isoOffset(2880), actor: "secops-admin" }
  ];

  const INITIAL_BACKUPS = [
    { name: "sentinel-2026-12-18T0200Z.zip", size_bytes: 2841920, created_at: isoOffset(990), manifest_ok: true, scope: "full" },
    { name: "sentinel-2026-12-17T0200Z.zip", size_bytes: 2798104, created_at: isoOffset(2430), manifest_ok: true, scope: "full" },
    { name: "sentinel-2026-12-16T0200Z.zip", size_bytes: 2710440, created_at: isoOffset(3870), manifest_ok: true, scope: "full" }
  ];

  const INITIAL_AUDIT_EVENTS = [
    { id: "evt-805", type: "scoring.activate", actor: "secops-admin", at: isoOffset(180), summary: "Activated scoring revision scr-002 (v2)." },
    { id: "evt-804", type: "config.activate", actor: "secops-admin", at: isoOffset(310), summary: "Activated ip-sentinel policy snapshot with 3 rules." },
    { id: "evt-803", type: "list.evaluate", actor: "system", at: isoOffset(35), summary: "Recomputed dynamic list tunnel-or-dga-suspects (4 members)." },
    { id: "evt-802", type: "policy.validate", actor: "secops-admin", at: isoOffset(320), summary: "Dry-run validated draft policy successfully." },
    { id: "evt-801", type: "config.rollback", actor: "secops-admin", at: isoOffset(1950), summary: "Rolled back ip-sentinel policy to prev-active snapshot." }
  ];

  /* ------------------------------------------------------------------------
   * API Reference Catalog (for Developer & Proxy Drawer)
   * ------------------------------------------------------------------------ */
  const API_CATALOG = [
    { group: "Threat-Sentinel · Health", method: "GET", path: "/health/live", auth: "Public", note: "Liveness probe via sentinel-api-proxy.lp." },
    { group: "Threat-Sentinel · Health", method: "GET", path: "/health/ready", auth: "Public", note: "Readiness probe via sentinel-api-proxy.lp." },
    { group: "Threat-Sentinel · Clients", method: "GET", path: "/api/v1/clients?cursor=&limit=50", auth: "Session", note: "Cursor-paginated client inventory." },
    { group: "Threat-Sentinel · Clients", method: "GET", path: "/api/v1/clients/{id}/risk", auth: "Session", note: "Per-family decayed score breakdown & confidence reasons." },
    { group: "Threat-Sentinel · Clients", method: "GET", path: "/api/v1/clients/{id}/metrics", auth: "Session", note: "Windowed behavioral, entropy, and NXDOMAIN metrics." },
    { group: "Threat-Sentinel · Clients", method: "GET", path: "/api/v1/clients/{id}/alerts", auth: "Session", note: "Client alerts filtered by state." },
    { group: "Threat-Sentinel · Clients", method: "GET", path: "/api/v1/clients/{id}/domains", auth: "Session", note: "Observed domains and IOC matches." },
    { group: "Threat-Sentinel · Clients", method: "GET", path: "/api/v1/clients/{id}/timeline", auth: "Session", note: "Chronological signals, alerts, and actions." },
    { group: "Threat-Sentinel · Events", method: "GET", path: "/api/v1/events", auth: "Session", note: "Filter-bound cursor query log (max 30-day window, limit 1–200)." },
    { group: "Threat-Sentinel · Events", method: "GET", path: "/api/v1/events/export", auth: "Session", note: "CSV export returned base64-encoded inside proxy envelope." },
    { group: "Threat-Sentinel · Rules", method: "GET", path: "/api/v1/rule-schemas", auth: "Session", note: "Detector registry definitions and numeric bounds." },
    { group: "Threat-Sentinel · Rules", method: "GET", path: "/api/v1/rules", auth: "Session", note: "Paginated rule summaries." },
    { group: "Threat-Sentinel · Rules", method: "POST", path: "/api/v1/rules", auth: "Admin + CSRF", note: "Create draft rule (tunneled ?_m=POST&_b=<base64>)." },
    { group: "Threat-Sentinel · Rules", method: "PATCH", path: "/api/v1/rules/{rule_id}/versions/{v}", auth: "Admin + CSRF", note: "Update rule (requires expected_revision)." },
    { group: "Threat-Sentinel · Rules", method: "POST", path: "/api/v1/rules/{rule_id}/versions/{v}/activate", auth: "Admin + CSRF", note: "Transition draft -> active." },
    { group: "Threat-Sentinel · Rules", method: "DELETE", path: "/api/v1/rules/{rule_id}/versions/{v}", auth: "Admin + CSRF", note: "Archive rule version." },
    { group: "Threat-Sentinel · Rules", method: "POST", path: "/api/v1/rules/simulate", auth: "Admin + CSRF", note: "Dry-run rule evaluation without persisting signals." },
    { group: "Threat-Sentinel · Scoring", method: "GET", path: "/api/v1/scoring/revisions", auth: "Session", note: "Scoring revision history and SHA-256 content hashes." },
    { group: "Threat-Sentinel · Scoring", method: "POST", path: "/api/v1/scoring/revisions", auth: "Admin + CSRF", note: "Create draft scoring config." },
    { group: "Threat-Sentinel · Scoring", method: "PATCH", path: "/api/v1/scoring/revisions/{id}", auth: "Admin + CSRF", note: "Update scoring draft (requires expected_hash)." },
    { group: "Threat-Sentinel · Scoring", method: "POST", path: "/api/v1/scoring/revisions/{id}/activate", auth: "Admin + CSRF", note: "Atomically activate scoring revision." },
    { group: "Threat-Sentinel · Lists", method: "GET", path: "/api/v1/lists", auth: "Session", note: "Managed static list summaries." },
    { group: "Threat-Sentinel · Lists", method: "POST", path: "/api/v1/lists/{id}/stage", auth: "Admin + CSRF", note: "Stage content (text/CSV/JSON/zip)." },
    { group: "Threat-Sentinel · Lists", method: "POST", path: "/api/v1/lists/import/preview", auth: "Admin + CSRF", note: "Parse bulk upload without mutating state." },
    { group: "Threat-Sentinel · Lists", method: "POST", path: "/api/v1/lists/import/commit", auth: "Admin + CSRF", note: "Apply validated import atomically." },
    { group: "Threat-Sentinel · Dynamic", method: "GET", path: "/api/v1/lists/dynamic", auth: "Session", note: "Predicate-based dynamic lists." },
    { group: "Threat-Sentinel · Dynamic", method: "POST", path: "/api/v1/lists/dynamic/{id}/conditions", auth: "Admin + CSRF", note: "Stage composition (all|any) + up to 20 predicates." },
    { group: "Threat-Sentinel · Dynamic", method: "POST", path: "/api/v1/lists/dynamic/{id}/evaluate", auth: "Admin + CSRF", note: "Recompute membership and write history diff." },
    { group: "Threat-Sentinel · Whitelist", method: "GET/POST/DELETE", path: "/api/v1/whitelist", auth: "Admin + CSRF", note: "Suppression entries; revoke requires reason + revision." },
    { group: "IP-Sentinel · Enrichment", method: "GET", path: "/lookup/{ip}?fields=asn,geo,proxy,reputation", auth: "Proxy", note: "Single IPv4/IPv6 enrichment via sentinel-proxy.lp." },
    { group: "IP-Sentinel · Enrichment", method: "GET", path: "/lookup/domain/{domain}", auth: "Proxy", note: "Domain threat evidence lookup." },
    { group: "IP-Sentinel · Enrichment", method: "POST", path: "/batch", auth: "Proxy + CSRF", note: "Bulk enrichment up to 500 IPs per request." },
    { group: "IP-Sentinel · Management", method: "GET", path: "/management/status", auth: "Public", note: "Operational summary (HTTP 200 envelope)." },
    { group: "IP-Sentinel · Management", method: "GET/POST/DELETE", path: "/management/classifications", auth: "Bearer", note: "Manual classification overrides (precedence over auto)." },
    { group: "IP-Sentinel · Management", method: "POST", path: "/management/policy/activate", auth: "Bearer + CSRF", note: "Validate draft, archive prev-active, atomic swap." },
    { group: "IP-Sentinel · Management", method: "POST", path: "/management/policy/rollback", auth: "Bearer + CSRF", note: "Restore prev-active snapshot." },
    { group: "IP-Sentinel · Management", method: "GET/POST", path: "/management/backups", auth: "Bearer + CSRF", note: "Create, list, restore, or prune ZIP recovery backups." },
    { group: "IP-Sentinel · Management", method: "GET", path: "/management/history", auth: "Bearer", note: "Append-only audit events (events.jsonl)." }
  ];

  window.SENTINEL_DATA = {
    RULE_SCHEMAS,
    SCORING_FAMILIES,
    PREDICATE_KINDS,
    QUERY_TYPES,
    QUERY_STATUSES,
    INITIAL_SCORING_REVISIONS,
    INITIAL_RULES,
    INITIAL_CLIENTS,
    INITIAL_ALERTS,
    INITIAL_EVENTS,
    INITIAL_LISTS,
    INITIAL_DYNAMIC_LISTS,
    INITIAL_WHITELIST,
    INITIAL_RESPONSES,
    IP_LOOKUPS,
    INITIAL_CLASSIFICATIONS,
    INITIAL_BACKUPS,
    INITIAL_AUDIT_EVENTS,
    API_CATALOG
  };
})();
