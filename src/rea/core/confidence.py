"""Confidence scores, labels and the documented rules that produce them.

Every finding carries a Confidence made by `confidence(rule_id, reason)`.
Scores never come from free-floating numbers: each rule has a documented
default score and an optional cap. The rules are listed in
docs/confidence-rules.md, and a test checks that the document and this
registry stay in step.

Label bands (fixed):
    confirmed  90-100   directly observed
    likely     60-89    strong indirect evidence
    guess       0-59    inference without direct evidence
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from enum import StrEnum


class ConfidenceLabel(StrEnum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    GUESS = "guess"


CONFIRMED_MIN = 90
LIKELY_MIN = 60


def label_for(score: int) -> ConfidenceLabel:
    """Return the label for a score. Raises ValueError outside 0-100."""
    if not 0 <= score <= 100:
        raise ValueError(f"confidence score must be 0-100, got {score}")
    if score >= CONFIRMED_MIN:
        return ConfidenceLabel.CONFIRMED
    if score >= LIKELY_MIN:
        return ConfidenceLabel.LIKELY
    return ConfidenceLabel.GUESS


@dataclass(frozen=True)
class Rule:
    """A documented way of scoring a finding.

    score:     default score when the caller gives none
    max_score: hard cap. A caller may lower the score but never exceed it.
               Backend inference rules use this to stay at "guess".
    """

    id: str
    description: str
    score: int
    max_score: int = 100

    def __post_init__(self) -> None:
        label_for(self.score)
        label_for(self.max_score)
        if self.score > self.max_score:
            raise ValueError(f"rule {self.id}: score above max_score")


RULES: dict[str, Rule] = {}

# Modules that register more rules. They are imported on first lookup, so stored findings
# can always be read back, whichever part of rea is running (scan, report, tests ...).
# A later analyser family (firmware, Android ...) adds its rules module here.
RULE_MODULES = ["rea.web.analysers.rules", "rea.security.rules"]
_loaded = False


def _ensure_loaded() -> None:
    global _loaded
    if not _loaded:
        _loaded = True
        for name in RULE_MODULES:
            importlib.import_module(name)


def all_rules() -> dict[str, Rule]:
    _ensure_loaded()
    return RULES


def register_rule(rule: Rule) -> Rule:
    if rule.id in RULES and RULES[rule.id] != rule:
        raise ValueError(f"confidence rule {rule.id!r} registered twice with different values")
    RULES[rule.id] = rule
    return rule


def get_rule(rule_id: str) -> Rule:
    if rule_id not in RULES:
        _ensure_loaded()
    try:
        return RULES[rule_id]
    except KeyError:
        raise KeyError(f"unknown confidence rule {rule_id!r}") from None


# Generic rules. Website-specific rules are registered by the website analysers.
register_rule(
    Rule(
        id="observed.direct",
        description="The fact is directly visible in collected data (for example a request "
        "that was made, or a header that names a product).",
        score=95,
    )
)
register_rule(
    Rule(
        id="inferred.backend",
        description="A claim about the hidden backend with no direct trace in collected data. "
        "Always a guess.",
        score=40,
        max_score=59,
    )
)
