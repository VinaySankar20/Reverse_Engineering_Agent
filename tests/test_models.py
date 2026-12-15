from __future__ import annotations

import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from rea.core.confidence import ConfidenceLabel, all_rules, label_for
from rea.core.models import Confidence, Finding, FindingKind, confidence


def test_label_bands() -> None:
    assert label_for(100) == ConfidenceLabel.CONFIRMED
    assert label_for(90) == ConfidenceLabel.CONFIRMED
    assert label_for(89) == ConfidenceLabel.LIKELY
    assert label_for(60) == ConfidenceLabel.LIKELY
    assert label_for(59) == ConfidenceLabel.GUESS
    assert label_for(0) == ConfidenceLabel.GUESS
    with pytest.raises(ValueError):
        label_for(101)


def test_confidence_from_rule() -> None:
    c = confidence("observed.direct", "header names the product")
    assert (c.score, c.label) == (95, ConfidenceLabel.CONFIRMED)


def test_backend_rule_is_capped_at_guess() -> None:
    c = confidence("inferred.backend", "no trace", score=95)
    assert c.score == 59
    assert c.label == ConfidenceLabel.GUESS


def test_label_must_match_score() -> None:
    with pytest.raises(ValidationError):
        Confidence(score=95, label=ConfidenceLabel.GUESS, reason="x", rule_id="observed.direct")


def test_reason_required() -> None:
    with pytest.raises(ValidationError):
        confidence("observed.direct", "")


def test_unknown_rule_rejected() -> None:
    with pytest.raises(KeyError):
        confidence("made.up", "because")


def test_finding_without_evidence_rejected() -> None:
    with pytest.raises(ValidationError):
        Finding(
            scan_id="scan_x",
            kind=FindingKind.TECHNOLOGY,
            title="jQuery",
            confidence=confidence("observed.direct", "seen"),
            evidence_ids=[],
        )


def test_finding_evidence_ids_deduplicated() -> None:
    f = Finding(
        scan_id="scan_x",
        kind=FindingKind.TECHNOLOGY,
        title="jQuery",
        confidence=confidence("observed.direct", "seen"),
        evidence_ids=["ev_1", "ev_1", "ev_2"],
    )
    assert f.evidence_ids == ["ev_1", "ev_2"]


def test_extension_field_round_trip() -> None:
    f = Finding(
        scan_id="scan_x",
        kind=FindingKind.ENDPOINT,
        title="GET /api/users/{id}",
        confidence=confidence("observed.direct", "seen"),
        evidence_ids=["ev_1"],
        ext={"website": {"method": "GET", "pattern": "/api/users/{id}"}},
    )
    again = Finding.model_validate_json(f.model_dump_json())
    assert again == f


def test_rules_documented() -> None:
    doc = (Path(__file__).parents[1] / "docs" / "confidence-rules.md").read_text(encoding="utf-8")
    documented = set(re.findall(r"^### `([^`]+)`", doc, flags=re.M))
    assert documented == set(all_rules()), "docs/confidence-rules.md is out of step with the code"
