# Ideas for later

Out of scope for phase 1. Collected here so they are not lost.

## Planned phases
- **AI chat agent** (Ollama, Qwen 2.5 7B): answers questions about a scan using
  `report.json`, always citing evidence ids. It also writes the "rebuild guide"
  that phase 1 deliberately leaves out. It must treat report text as untrusted
  data (the JSON already says `content_trust: untrusted`).
- **Firmware, desktop program and Android APK analysers** using the same
  Target, Scan, Evidence, Finding and Relationship models. `TargetKind` already
  reserves `firmware`, `desktop` and `android_apk`, and `FindingKind.EXPOSURE`
  fits debug symbols and embedded keys.

## Website collector
- Opt-in "show the robots.txt sitemap pages" mode (still passive, still within
  the page limit).
- Capture WebSocket message *structure* (frame field names only).
- Record the TLS certificate issuer and HSTS from the browser's own connection
  (no extra requests), enabling the `certIssuer` fingerprints.
- Hash inline scripts to spot the same bundle across sites.
- Detect GraphQL operation names (not variables) from request bodies.
- Per-page timing and size budget, and a total scan time limit.
- Screenshot of the first page, kept in the report (masked areas for forms).

## Analysis
- Version-to-CVE hints using the fingerprint `cpe` field (an offline,
  read-only lookup; never probing the site).
- Detect API styles: REST resource naming, pagination patterns, error formats.
- Group third parties by purpose (analytics, ads, payments, support) using
  fingerprint categories.
- Cookie banner and consent-mode detection.
- Better feature detection from page structure (pricing tables, checkout steps).

## Reports
- Collapsible JSON shape viewer and a search box (would need a small,
  CSP-approved script).
- Export the architecture diagram as a separate SVG file.
- Markdown report for pasting into tickets.

## Product
- Compare mode (two scans side by side) and change tracking over time.
- Web interface, user accounts, cloud hosting (explicitly not in phase 1).
- Package as a single Windows executable.

## Engineering
- Regular-expression timeouts for fingerprint patterns (run matching in a
  worker with a time limit) as extra protection against slow patterns.
- Database migrations when the schema changes (`meta.schema_version` is
  already stored).
- Scheduled fingerprint updates with a diff of what changed.
