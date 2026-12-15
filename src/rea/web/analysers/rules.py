"""Confidence rules used by the website analysers. Documented in docs/confidence-rules.md."""

from rea.core.confidence import Rule, register_rule

FP_MATCH = register_rule(
    Rule(
        id="fp.match",
        description="One or more fingerprint patterns matched collected evidence. "
        "Fingerprint confidence 100% gives 92, or 95 when two different kinds of evidence "
        "agree (for example a header and a script). Below 100% the score is "
        "0.9 x fingerprint confidence.",
        score=92,
        max_score=95,
    )
)
FP_IMPLIED = register_rule(
    Rule(
        id="fp.implied",
        description="Not seen directly, but implied by a detected technology according to the "
        "fingerprint data (for example a jQuery plugin implies jQuery). Score is the parent's "
        "score (at most 75) times the implication's confidence.",
        score=65,
        max_score=75,
    )
)
FP_COOKIE_NAME_ONLY = register_rule(
    Rule(
        id="fp.cookie_name_only",
        description="Only a cookie name matched. The fingerprint also expects a particular "
        "cookie value, which rea cannot check because cookie values are never stored.",
        score=65,
        max_score=75,
    )
)
FEATURE_STRUCTURE = register_rule(
    Rule(
        id="feature.structure",
        description="A visible feature read directly from page structure, such as a form with "
        "a password field (login) or a search field.",
        score=90,
        max_score=95,
    )
)
FEATURE_HEURISTIC = register_rule(
    Rule(
        id="feature.heuristic",
        description="A visible feature suggested by the wording of menu links, buttons or "
        "headings (for example a 'Careers' link or an 'Add to basket' button). The section "
        "exists, but what it contains was not examined.",
        score=70,
        max_score=85,
    )
)
ARCH_COMPONENT = register_rule(
    Rule(
        id="arch.component",
        description="An architecture component (for example 'Web server') built from detected "
        "technologies. It takes the score of its strongest member, so a component made only "
        "of guesses is itself a guess.",
        score=90,
        max_score=100,
    )
)
