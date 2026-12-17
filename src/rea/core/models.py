"""Generic data models shared by all analysers.

Target -> Scan -> Evidence -> Finding -> Relationship, plus Limitation.

These models are deliberately not website-specific. Anything that only makes
sense for one kind of target goes in the `ext` field (for websites, see
rea.web.models). Later phases (firmware, desktop, Android) reuse the same
models with their own `ext` contents.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from rea.core.confidence import ConfidenceLabel, get_rule, label_for

SCHEMA_VERSION = "1"


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def utcnow() -> datetime:
    return datetime.now(UTC)


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class TargetKind(StrEnum):
    WEBSITE = "website"
    # Reserved for later phases. No analyser accepts these yet.
    FIRMWARE = "firmware"
    DESKTOP = "desktop"
    ANDROID_APK = "android_apk"


class ScanStatus(StrEnum):
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"  # finished, but at least one analyser failed
    BLOCKED = "blocked"  # the target blocked us; we stopped
    FAILED = "failed"


class EvidenceKind(StrEnum):
    """What a piece of evidence is. Generic names; details go in data/ext."""

    PAGE = "page"  # a loaded document: final URL, status, redirects
    REQUEST = "request"  # one network request and its response metadata
    HEADER = "header"
    COOKIE = "cookie"  # name and attributes only, never the value
    SCRIPT = "script"
    STYLESHEET = "stylesheet"
    META = "meta"
    JS_GLOBAL = "js_global"
    DOM = "dom"  # navigation, forms, page structure
    ROBOTS = "robots"
    SOURCEMAP_REF = "sourcemap_ref"  # a source map is linked; it was NOT downloaded
    CONTENT_MATCH = "content_match"  # a pattern matched page/script text; only an excerpt is kept
    HTTP_EXCHANGE = "http_exchange"  # one request/response the security scanner made (masked)
    FILE = "file"  # reserved for later phases
    OTHER = "other"


class FindingKind(StrEnum):
    TECHNOLOGY = "technology"
    SERVICE = "service"
    ENDPOINT = "endpoint"
    FEATURE = "feature"
    ARCHITECTURE = "architecture"
    EXPOSURE = "exposure"  # something publicly exposed, e.g. a linked source map
    VULNERABILITY = "vulnerability"  # a security weakness (active security scan only)


class Severity(StrEnum):
    """How much a vulnerability finding matters, separate from how sure we are of it.

    Confidence says whether the weakness is real; severity says how bad it is.
    """

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class RelationshipType(StrEnum):
    USES = "uses"
    CALLS = "calls"
    HOSTED_ON = "hosted_on"
    IMPLIES = "implies"
    PART_OF = "part_of"


class Target(_Model):
    id: str = Field(default_factory=lambda: new_id("tgt"))
    kind: TargetKind
    locator: str = Field(min_length=1, description="URL, file path or package name")
    display_name: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    ext: dict[str, Any] = Field(default_factory=dict)


class Scan(_Model):
    id: str = Field(default_factory=lambda: new_id("scan"))
    target_id: str
    status: ScanStatus = ScanStatus.RUNNING
    started_at: datetime = Field(default_factory=utcnow)
    finished_at: datetime | None = None
    settings: dict[str, Any] = Field(default_factory=dict)
    analyser_versions: dict[str, str] = Field(default_factory=dict)
    stop_reason: str | None = None
    schema_version: str = SCHEMA_VERSION
    ext: dict[str, Any] = Field(default_factory=dict)


class Evidence(_Model):
    """One stored, already-masked observation. Findings point at these."""

    id: str = Field(default_factory=lambda: new_id("ev"))
    scan_id: str
    kind: EvidenceKind
    source: str = Field(min_length=1, description="Where it was seen, e.g. a masked URL")
    summary: str = Field(min_length=1, description="One readable line")
    data: dict[str, Any] = Field(default_factory=dict)
    analyser: str = "unknown"
    content_hash: str | None = None  # set by storage after masking
    created_at: datetime = Field(default_factory=utcnow)
    ext: dict[str, Any] = Field(default_factory=dict)


class Confidence(_Model):
    score: int = Field(ge=0, le=100)
    label: ConfidenceLabel
    reason: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)

    @model_validator(mode="after")
    def _check_consistent(self) -> Confidence:
        expected = label_for(self.score)
        if self.label != expected:
            raise ValueError(
                f"label {self.label.value!r} does not match score {self.score} "
                f"(expected {expected.value!r})"
            )
        rule = get_rule(self.rule_id)
        if self.score > rule.max_score:
            raise ValueError(
                f"score {self.score} exceeds the cap {rule.max_score} of rule {self.rule_id!r}"
            )
        return self


def confidence(rule_id: str, reason: str, score: int | None = None) -> Confidence:
    """Build a Confidence from a documented rule. This is the only intended constructor."""
    rule = get_rule(rule_id)
    value = rule.score if score is None else score
    value = max(0, min(value, rule.max_score))
    return Confidence(score=value, label=label_for(value), reason=reason, rule_id=rule_id)


def _non_empty_unique(ids: list[str]) -> list[str]:
    if not ids:
        raise ValueError("a finding must cite at least one piece of evidence")
    if any(not i for i in ids):
        raise ValueError("evidence ids must not be empty strings")
    return list(dict.fromkeys(ids))


class Finding(_Model):
    id: str = Field(default_factory=lambda: new_id("fnd"))
    scan_id: str
    kind: FindingKind
    title: str = Field(min_length=1)
    confidence: Confidence
    evidence_ids: list[str] = Field(min_length=1)
    attributes: dict[str, Any] = Field(default_factory=dict)
    analyser: str = "unknown"
    ext: dict[str, Any] = Field(default_factory=dict)

    @field_validator("evidence_ids")
    @classmethod
    def _check_evidence(cls, v: list[str]) -> list[str]:
        return _non_empty_unique(v)


class Relationship(_Model):
    id: str = Field(default_factory=lambda: new_id("rel"))
    scan_id: str
    source_id: str  # finding id
    target_id: str  # finding id
    type: RelationshipType
    confidence: Confidence
    evidence_ids: list[str] = Field(min_length=1)
    analyser: str = "unknown"
    ext: dict[str, Any] = Field(default_factory=dict)

    @field_validator("evidence_ids")
    @classmethod
    def _check_evidence(cls, v: list[str]) -> list[str]:
        return _non_empty_unique(v)


class Limitation(_Model):
    """Something that could not be determined, and why. Shown in the report."""

    id: str = Field(default_factory=lambda: new_id("lim"))
    scan_id: str
    topic: str = Field(min_length=1)
    detail: str = Field(min_length=1)
    analyser: str = "unknown"


class Conversation(_Model):
    """A chat with the agent about one scan (phase 2)."""

    id: str = Field(default_factory=lambda: new_id("conv"))
    scan_id: str
    model: str
    title: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    summary: str | None = None  # condensed earlier turns, when the chat grows long
    ext: dict[str, Any] = Field(default_factory=dict)


class ConversationMessage(_Model):
    """One stored message. Masked before storage like everything else.

    The model's private reasoning ("thinking") is never stored.
    """

    id: str = Field(default_factory=lambda: new_id("msg"))
    conversation_id: str
    seq: int = 0
    role: str  # system | user | assistant | tool
    content: str = ""
    tool_name: str | None = None
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    scan_id: str | None = None  # the scan this turn was about (changes after a new scan)
    created_at: datetime = Field(default_factory=utcnow)
    ext: dict[str, Any] = Field(default_factory=dict)
