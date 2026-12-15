# Reverse Engineering Agent (rea), phase 1: website collector

Give `rea` a URL. It loads the site the way a normal visitor's browser would,
records what it sees, and writes an evidence-based report: the technology
stack, the API calls and data flow, the likely architecture, the visible
features, and what it could not determine.

Every finding points to stored evidence and carries a confidence score from a
documented rule. Secrets and personal data are masked before anything is
written to disk.

This is phase 1 of a larger project. Later phases add an AI chat agent and
analysers for firmware, desktop programs and Android apps. They will reuse the
same data format (see [Data model](#data-model)).

---

## Setup (Windows, PowerShell)

You need Python 3.12 or newer.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\rea.exe setup
```

`rea setup` does two things:

1. Installs the Chromium browser that Playwright uses (about 150 MB, once).
2. Downloads the technology fingerprints from
   [enthec/webappanalyzer](https://github.com/enthec/webappanalyzer), pinned to
   one exact commit, into the rea data folder.

Options: `--no-browser`, `--no-fingerprints`, and `--ref <branch-or-commit>`.

### Where rea keeps its data

Everything goes in `%USERPROFILE%\.rea\` (set `REA_HOME` to use another folder):

```
.rea\
  rea.db                      scan data (SQLite, masked)
  logs\rea.log                log (masked)
  scans\<scan-id>\report.html
  scans\<scan-id>\report.json
  fingerprints\<commit>\      downloaded fingerprint data and its LICENSE
```

Nothing from a scan is ever written into this repository.

---

## Use

```powershell
.\.venv\Scripts\rea.exe scan https://example.com
.\.venv\Scripts\rea.exe scan https://example.com --max-pages 3 --delay 2 --timeout 20 --out .\my-report
.\.venv\Scripts\rea.exe list
.\.venv\Scripts\rea.exe report <scan-id>
.\.venv\Scripts\rea.exe report <scan-id> --out .\somewhere
```

| Command | What it does |
|---|---|
| `rea setup` | Install Chromium and download fingerprints |
| `rea scan <url>` | Scan, print the findings, write `report.html` and `report.json` |
| `rea list` | Show past scans |
| `rea report <scan-id>` | Rebuild both reports from saved data (no network needed) |
| `rea version` | Show the version |

`rea scan` options: `--max-pages` (default 5, at most 50), `--delay` in seconds
between pages (default 1, at least 0.5), `--timeout` in seconds per page
(default 30), and `--out` for the report folder.

Exit codes: `0` completed, `1` failed (for example the site is unreachable),
`2` wrong input, `3` blocked by the site.

### Try it on the built-in demo site

```powershell
.\.venv\Scripts\python.exe -m tests.demo_site 8765
```
Then, in a second terminal:
```powershell
.\.venv\Scripts\rea.exe scan http://127.0.0.1:8765/
```

The demo site has a known stack (fake WordPress tag, nginx, Express, jQuery
3.6.0, React 18.2.0, Bootstrap, fake analytics), known API calls and fake
secrets, so you can check what rea reports against the truth.

---

## The report

`report.html` is a single file. It works offline and contains no JavaScript.

| Section | Contents |
|---|---|
| Summary | Counts, headline stack, third parties, confidence totals, pages visited, scan settings |
| Tech stack | Technologies by category, with versions. Click one to see why, the rule used and its evidence. Also linked source maps |
| API calls and data flow | Endpoints with similar URLs merged (`/users/123` → `/users/{id}`), request and response structure (field names and types only), auth scheme, and a per-service table of the fields sent, with sensitive-looking ones flagged |
| Likely architecture | Diagram: **solid green = confirmed, solid amber = likely, dashed grey italic = guess**. Hover for the reason |
| Visible features | Login, search, contact form and so on from forms (confirmed), plus sections suggested by menu, button and heading wording (likely) |
| Evidence | Every stored observation. Each item links back to the findings that cite it |
| Limitations | What could not be determined and why, plus the confidence rules used |

`report.json` holds the same information as structured data (schema
`rea.report/1`): target, scan, findings, evidence, relationships, limitations,
architecture and data flow.

### Confidence

| Label | Score | Meaning |
|---|---|---|
| confirmed | 90–100 | Directly observed |
| likely | 60–89 | Strong indirect evidence |
| guess | 0–59 | Inference without direct evidence |

Scores come only from documented rules: see
[docs/confidence-rules.md](docs/confidence-rules.md). Anything about the hidden
backend (databases, languages, how servers are wired together) is a guess
unless a response shows it directly. A test checks that the rules document
and the code always match.

---

## Safety and limits

**Passive only.** rea:

- loads the start page, then follows same-site links up to the page limit
  (default 5), waiting between pages;
- respects `robots.txt` for every link it follows (including `Crawl-delay`). If
  robots.txt cannot be read, it follows no links;
- never clicks, types, logs in or submits forms. Submission is blocked twice:
  inside the page, and by refusing any non-GET navigation;
- skips links that look like actions (`/logout`, `/cart/add`, `delete`…),
  `rel=nofollow` links and file downloads;
- never guesses URLs and never downloads source maps. It only records that one
  is linked. Fingerprint "active probes" are not run;
- identifies as a normal headless Chrome and never tries to get past bot
  protection. A challenge page, `403` or `429` stops the scan and is reported
  (exit code 3);
- treats all website content as untrusted data. The report escapes it, never
  turns site URLs into links, and has a Content Security Policy that forbids
  scripts. Instructions found on a page are shown as text, nothing more.

**Masking.** Before anything reaches the database, logs or reports, rea masks:
passwords, tokens, API keys (AWS, Google, Stripe, GitHub, Slack and others),
JWTs, `Authorization` values (the scheme, such as `Bearer`, is kept), cookie
values, emails, card numbers, phone numbers, and secret-looking values in URLs,
headers and bodies. Cookie values, form values and JSON body values are never
kept at all. Only names and types are.

**What rea cannot see.** Requests triggered by clicks or logins, pages beyond
the page limit, anything server-side the site does not reveal, DNS or TLS
details, and visible page text (not stored). A secret with neither a telling
name nor a telling shape inside free text cannot be recognised by masking
alone. This is why raw values are dropped at collection time.

---

## Fingerprint data and its licence

Technology fingerprints come from **enthec/webappanalyzer**, licensed
**GPL-3.0**. They are downloaded by `rea setup` into the rea data folder,
together with their LICENSE file, and are never part of this repository.

What that means in practice (not legal advice):

- Using rea yourself creates no obligations.
- If you publish rea's code, its own licence (MIT) is unaffected in practice,
  because the data is not included. Users download it themselves.
- If you ever ship the fingerprint data inside rea (for example in an
  installer), you must ship it under GPL-3.0 with its licence text.

The fingerprint code is a separate module (`src/rea/fingerprints/`). Another
source can replace it by providing the same `FingerprintDB`, `Technology` and
`Pattern` types.

---

## Data model

All analysers, now and in later phases, share generic models
(`src/rea/core/models.py`):

| Model | Purpose |
|---|---|
| `Target` | What is analysed: `kind` (website now; firmware, desktop, android_apk reserved) and `locator` |
| `Scan` | One run: status, settings, analyser versions, stop reason |
| `Evidence` | One stored, masked observation (page, request, header, cookie, script, meta, js_global, dom, robots, sourcemap_ref, content_match …) |
| `Finding` | A conclusion (technology, service, endpoint, feature, architecture, exposure) with a `Confidence` and at least one evidence id |
| `Relationship` | A link between findings (uses, calls, hosted_on, implies, part_of), also with confidence and evidence |
| `Limitation` | Something that could not be determined, and why |

Target-specific details go in each model's `ext` field (and in `data` and
`attributes`), so the core models stay generic.

Integrity is enforced in two places. The models reject a finding with no
evidence, and the SQLite schema refuses a finding whose evidence list is
empty, missing, or from another scan.

---

## How it works

```
rea scan URL
  └─ pipeline (src/rea/core/pipeline.py) runs analysers in stage order
       COLLECT    web.collector      Playwright: pages, network, cookies, DOM, globals
       ANALYSE    web.tech           fingerprint matching, implies/requires/excludes
                  web.api            services by domain, endpoints merged into patterns
                  web.sourcemaps     linked source maps
                  web.features       features from forms and navigation
       SUMMARISE  web.architecture   components and links for the diagram
  └─ storage (src/rea/storage/db.py) masks every write and checks evidence
  └─ report (src/rea/report/)        report.json + report.html
```

Project layout:

```
src/rea/
  cli.py                 command line
  config.py              data folder
  core/                  models, confidence rules, masking, logging, analyser interface, pipeline
  storage/               SQLite storage
  fingerprints/          download, load and parse fingerprint data (replaceable)
  web/                   collector, URL/robots helpers, page guard, website analysers
  report/                report builder, SVG diagram, HTML template
tests/
  demo_site/             local demo website + expected.json (known answers)
  fixtures/fingerprints/ small hand-written fingerprint set used by tests
docs/confidence-rules.md
```

---

## Adding a new analyser

Every analyser implements one interface (`src/rea/core/analyser.py`):

```python
from rea.core.analyser import AnalysisContext, Analyser, AnalyserResult, Stage, register
from rea.core.models import EvidenceKind, FindingKind, TargetKind, confidence


@register
class HstsAnalyser(Analyser):
    name = "web.hsts"                      # unique name, stored with the scan
    version = "0.1.0"
    stage = Stage.ANALYSE                  # COLLECT, ANALYSE or SUMMARISE
    target_kinds = frozenset({TargetKind.WEBSITE})

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        result = AnalyserResult()
        headers = [e for e in ctx.evidence(EvidenceKind.HEADER)
                   if e.data.get("name") == "strict-transport-security"]
        if headers:
            result.findings.append(ctx.make_finding(
                FindingKind.FEATURE, "HTTPS enforced (HSTS)",
                confidence("observed.direct", "The site sends a Strict-Transport-Security header."),
                headers,                   # the evidence: required, never empty
            ))
        else:
            result.limitations.append(ctx.make_limitation(
                "HSTS", "No Strict-Transport-Security header was seen."))
        return result
```

Then add it to the list in `src/rea/web/pipeline.py` (or, for a new target
kind, a list of its own).

Rules for analysers:

1. **Never write to storage directly.** Return an `AnalyserResult`. The pipeline
   stores it, which is where masking and evidence checks happen.
2. **Every finding cites evidence.** Collectors create evidence with
   `ctx.make_evidence(...)`. Analysers cite evidence from `ctx.evidence(...)`.
   A finding whose evidence cannot be verified is dropped and listed as a
   limitation.
3. **Scores come from rules.** Use an existing rule, or register a new one with
   `register_rule(Rule(...))`. List its module in
   `rea.core.confidence.RULE_MODULES` and document it in
   `docs/confidence-rules.md` (a test enforces this).
4. **Do not keep raw values you do not need.** Mask with `rea.core.masking`
   helpers before building evidence.
5. **Say what you could not do**, with `ctx.make_limitation(...)`.

A crashing analyser does not lose the scan. A collector crash marks it
`failed`; any other analyser crash marks it `partial`. Both are listed under
Limitations.

---

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest              # everything (offline, uses the local demo site)
.\.venv\Scripts\python.exe -m pytest -s           # also print the detection score table
.\.venv\Scripts\python.exe -m pytest -m realdata -s   # demo site vs the REAL downloaded fingerprints
.\.venv\Scripts\ruff.exe check src tests
```

The tests never touch live websites. They prove that:

- no fake secret from the demo site appears in the database, logs, HTML or
  JSON reports;
- every finding has evidence, and every evidence link in the report resolves;
- forms are never submitted, the page limit, delay and robots.txt are
  respected, no URL is guessed, and no source map is downloaded;
- detection matches the demo site's known answers (`tests/demo_site/expected.json`),
  reporting both missed and wrong detections;
- website content is escaped in the report and the report cannot run scripts;
- the real command line works end to end in separate processes.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `Chromium is not installed. Run: rea setup` | Run `rea setup` (or `rea setup --no-fingerprints`) |
| "fingerprints not installed" | Run `rea setup --no-browser` |
| Scan ends `blocked` (exit code 3) | The site refuses automated visitors. rea stops by design |
| Scan ends `failed` | The site could not be loaded. See the Limitations in the output |
| Very few findings | Many sites load their content only after clicks or logins, which rea never performs |
