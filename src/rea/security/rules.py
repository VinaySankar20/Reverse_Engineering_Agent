"""Confidence rules for the active security checks. Documented in docs/confidence-rules.md.

Confidence here means "how sure are we the weakness is real", not "how bad is it"
(that is the finding's severity). A configuration weakness we can see directly in
the target's own response is confirmed; a weakness we only infer is a guess.
"""

from rea.core.confidence import Rule, register_rule

SEC_CONFIG = register_rule(
    Rule(
        id="sec.config",
        description="A configuration weakness seen directly in the target's own response, such "
        "as a missing or weak security header, a cookie without the Secure/HttpOnly/SameSite "
        "flags, a server/version banner, directory listing, a dangerous HTTP method, or a form "
        "with no anti-CSRF token. The response is direct evidence, so this is confirmed.",
        score=92,
        max_score=95,
    )
)

SEC_DEMONSTRATED = register_rule(
    Rule(
        id="sec.demonstrated",
        description="An injection weakness the scanner demonstrated with a benign, non-destructive "
        "payload: a marker reflected unescaped (XSS), a database error triggered by an unbalanced "
        "quote (SQL injection), or a file-content marker returned by a traversal path. The "
        "response proves it, so this is confirmed.",
        score=92,
        max_score=95,
    )
)

SEC_BEHAVIOURAL = register_rule(
    Rule(
        id="sec.behavioural",
        description="An injection weakness inferred from how the application responded to true "
        "and false payloads (for example a boolean SQL test), without a direct error or echo. "
        "Strong but indirect, so it is capped at 'likely'.",
        score=72,
        max_score=85,
    )
)

SEC_DISCLOSURE = register_rule(
    Rule(
        id="sec.disclosure",
        description="Information the server disclosed that is a weakness only in context, such "
        "as a verbose error or stack trace in a response body. Confirmed that it was disclosed; "
        "whether it reveals anything sensitive is left to the reader.",
        score=90,
        max_score=95,
    )
)
