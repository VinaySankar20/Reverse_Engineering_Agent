# Ideas for later

Out of scope so far. Collected here so they are not lost.

## Done
- **Phase 1:** passive website collector with evidence, confidence rules, masking,
  HTML and JSON reports.
- **Phase 2:** local AI agent (`rea ask`, `rea chat`, `rea guide`) with read-only
  tools, citation checking, untrusted-data fencing and confirmed scans from chat.

## Next phases
- **Firmware, desktop program and Android APK analysers** using the same
  Target, Scan, Evidence, Finding and Relationship models. `TargetKind` already
  reserves `firmware`, `desktop` and `android_apk`. `FindingKind.EXPOSURE`
  fits debug symbols and embedded keys. The agent's tools already work on the
  generic models, so it can answer questions about those scans too.

## Agent (learned in phase 2)
- **Completeness check:** the citation checker verifies ids and hedging, not
  whether an answer actually states the asked-for detail (for example, citing the
  endpoints but not writing their paths). A second, cheap check could compare the
  answer with the facts in the cited findings.
- **Over-hedging check:** the model sometimes calls confirmed facts "likely". Flag
  hedge words next to citations of *confirmed* findings.
- **Per-sentence citation check:** require a citation in every factual sentence,
  not just somewhere in the answer.
- **Evaluation set from real scans:** turn reviewed answers about real sites into
  more test questions; track results over time and per model version.
- **Larger context:** the 4B model supports far more than 8k tokens; measure
  speed and memory on the 6 GB GPU before raising `REA_NUM_CTX`.
- **Embeddings** (nomic-embed-text is installed) for very large scans, if the
  lookup tools ever become too coarse.
- **Comparing two scans in one chat** (compare mode, below).
- **Guide export:** a project skeleton (folders, API stubs from the endpoint
  shapes) generated from the guide's fact tables, never from the model alone.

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

## Product
- Compare mode (two scans side by side) and change tracking over time.
- Web interface, user accounts, cloud hosting (still explicitly out of scope).
- Package as a single Windows executable.

## Engineering
- Regular-expression timeouts for fingerprint patterns (run matching in a
  worker with a time limit) as extra protection against slow patterns.
- Scheduled fingerprint updates with a diff of what changed.
- Real database migrations when the table layout changes again (`meta.db_version`
  is stored; version 2 only added tables).
