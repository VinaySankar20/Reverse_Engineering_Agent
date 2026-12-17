# Confidence rules

Every finding has a score from 0 to 100, a label and a short reason. The score
always comes from one of the rules below (its `rule_id` is stored with the
finding and shown in the report). Code may lower a rule's score, for example
when a fingerprint pattern says it is only 50% reliable, but never raise it
above the rule's cap.

## Labels

| Label     | Score  | Meaning |
|-----------|--------|---------|
| confirmed | 90–100 | Directly observed in collected data |
| likely    | 60–89  | Strong indirect evidence |
| guess     | 0–59   | Inference without direct evidence |

Claims about the hidden backend (databases, queues, internal services) are
guesses unless a response directly shows them.

## Rules

<!-- Each rule is a level-3 heading with its id in backticks. A test checks this list
     matches the rules registered in code. -->

### `observed.direct`
Default 95, cap 100. The fact is directly visible in collected data, for
example a request that was made, or a header that names a product.

### `inferred.backend`
Default 40, cap 59. A claim about the hidden backend with no direct trace in
collected data. Always a guess.

### `fp.match`
Default 92, cap 95. One or more fingerprint patterns matched collected
evidence (a header, cookie, meta tag, script URL, JS global, DOM element or a
text match in HTML, scripts or CSS).

* Fingerprint confidence 100% (the patterns' own confidences added up, at
  most 100): score **92**.
* 100% and two different kinds of evidence agree (for example a JS global and
  a script URL): score **95**.
* Below 100%: score = 0.9 × fingerprint confidence (so a single 50% pattern
  gives 45, a guess).
* **Server-side technologies** (languages, databases, web servers, frameworks,
  hosting …) need *direct* evidence: the site's own response headers, cookies,
  page URLs or meta tags. If only indirect clues matched (text inside scripts or
  HTML, script URLs, DOM elements, JS globals), the finding uses
  `inferred.backend` instead and stays a guess (at most 59).

### `fp.implied`
Default 65, cap 75. Not seen directly, but implied by a detected technology in
the fingerprint data (for example a jQuery plugin implies jQuery). Score =
the parent's score (at most 75) × the implication's confidence. Cites the
parent's evidence.

### `fp.cookie_name_only`
Default 65, cap 75. Only a cookie name matched, but the fingerprint also
expects a particular cookie value. rea never stores cookie values, so the
value cannot be checked.

### `feature.structure`
Default 90, cap 95. A visible feature read directly from page structure: a
form with a password field (login), a search field, a contact form (email
field and message box), a file upload field, a single-email form (newsletter).

### `feature.heuristic`
Default 70, cap 85. A visible feature suggested by the wording of menu links,
buttons or headings (for example a "Careers" link or an "Add to basket"
button). The section exists, but its content was not examined.

### `arch.component`
Default 90, cap 100. An architecture component (for example "Web server")
built from detected technologies. It takes the score of its strongest member,
so a component made only of guesses is itself a guess.

## Security rules (active security scan)

These come from `rea secscan`, which runs only against local targets.
Confidence here means "how sure are we the weakness is real", which is separate
from the finding's **severity** (how bad it is).

### `sec.config`
Default 92, cap 95. A configuration weakness seen directly in the target's own
response: a missing or weak security header, a cookie without the
Secure/HttpOnly/SameSite flags, a server/version banner, a dangerous HTTP
method, or a form with no anti-CSRF token. The response is direct evidence, so
this is confirmed.

### `sec.demonstrated`
Default 92, cap 95. An injection weakness the scanner demonstrated with a
benign, non-destructive payload: a marker reflected unescaped (XSS), a database
error triggered by an unbalanced quote (SQL injection), or a file-content
marker returned by a traversal path. The response proves it, so confirmed.

### `sec.behavioural`
Default 72, cap 85. An injection weakness inferred from how the application
responded to true and false payloads (for example a boolean SQL test), without
a direct error or echo. Strong but indirect, so capped at "likely".

### `sec.disclosure`
Default 90, cap 95. Information the server disclosed that is a weakness only in
context, such as a verbose error or stack trace in a response body. Confirmed
that it was disclosed; whether it reveals anything sensitive is left to the
reader.

## Which rule each analyser uses

| Finding | Rule |
|---|---|
| Technology seen by fingerprint | `fp.match` or `fp.cookie_name_only` |
| Technology implied, client-side | `fp.implied` |
| Technology implied, server-side category (databases, languages, web servers, frameworks, hosting ...) | `inferred.backend` (always a guess) |
| Service (requests grouped by domain) | `observed.direct` |
| API endpoint (requests grouped by method and URL pattern) | `observed.direct` |
| Linked source map | `observed.direct` |
| Visible feature from forms or structure | `feature.structure` |
| Visible feature from menu, button or heading wording | `feature.heuristic` |
| Architecture component made of detected technologies | `arch.component` |
| Browser, first-party API, third-party components and the browser's links to them | `observed.direct` |
| Unknown application server or data store, and every server-side link between components | `inferred.backend` (always a guess) |

A server-side technology seen *directly* (for example `Server: nginx/1.25.3`)
uses `fp.match` and can be confirmed. Only implied ones are capped as guesses.
