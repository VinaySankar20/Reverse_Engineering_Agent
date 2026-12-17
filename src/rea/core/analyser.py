"""The one interface every analyser implements, now and in later phases.

An analyser:
  * says which target kinds it accepts,
  * runs in a stage: COLLECT (gathers evidence from the target) or
    ANALYSE (reads stored evidence and produces findings),
  * returns an AnalyserResult. It never writes to the database itself; the
    pipeline stores results, which is where masking and evidence checks happen.

Adding an analyser: subclass Analyser, set name/version/stage/target_kinds,
implement run(), and register it with @register.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, ClassVar

from rea.core.models import (
    Confidence,
    Evidence,
    EvidenceKind,
    Finding,
    FindingKind,
    Limitation,
    Relationship,
    RelationshipType,
    Scan,
    Target,
    TargetKind,
)
from rea.storage import Store


class Stage(IntEnum):
    COLLECT = 10
    ANALYSE = 20
    SUMMARISE = 30  # analysers that read other analysers' findings (e.g. architecture)
    SECURITY = 40  # active security checks, run last and only by `rea secscan` (local targets)


@dataclass
class AnalyserResult:
    evidence: list[Evidence] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    relationships: list[Relationship] = field(default_factory=list)
    limitations: list[Limitation] = field(default_factory=list)
    # Summary facts about the run (e.g. pages visited), saved under scan.ext[analyser name].
    scan_ext: dict[str, Any] = field(default_factory=dict)


class StopScanError(Exception):
    """Raised by a collector when the target blocks us. Partial results are kept."""

    def __init__(
        self, reason: str, result: AnalyserResult | None = None, failed: bool = False
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.result = result or AnalyserResult()
        self.failed = failed  # True: nothing usable collected (e.g. site unreachable)


class AnalysisContext:
    """What an analyser may see and use. Read access only, plus helpers to build models."""

    def __init__(
        self, store: Store, scan: Scan, target: Target, settings: dict[str, Any], analyser: str
    ) -> None:
        self._store = store
        self.scan = scan
        self.target = target
        self.settings = settings
        self.analyser = analyser

    # -- reading stored data ------------------------------------------------
    def evidence(self, kind: EvidenceKind | None = None) -> list[Evidence]:
        return self._store.get_evidence(self.scan.id, kind)

    def findings(self, kind: FindingKind | None = None) -> list[Finding]:
        found = self._store.get_findings(self.scan.id)
        return [f for f in found if kind is None or f.kind == kind]

    # -- building models (scan id and analyser name filled in) -------------
    def make_evidence(
        self,
        kind: EvidenceKind,
        source: str,
        summary: str,
        data: dict[str, Any] | None = None,
        ext: dict[str, Any] | None = None,
    ) -> Evidence:
        return Evidence(
            scan_id=self.scan.id,
            kind=kind,
            source=source,
            summary=summary,
            data=data or {},
            ext=ext or {},
            analyser=self.analyser,
        )

    def make_finding(
        self,
        kind: FindingKind,
        title: str,
        conf: Confidence,
        evidence: list[Evidence] | list[str],
        attributes: dict[str, Any] | None = None,
        ext: dict[str, Any] | None = None,
    ) -> Finding:
        ids = [e if isinstance(e, str) else e.id for e in evidence]
        return Finding(
            scan_id=self.scan.id,
            kind=kind,
            title=title,
            confidence=conf,
            evidence_ids=ids,
            attributes=attributes or {},
            ext=ext or {},
            analyser=self.analyser,
        )

    def make_relationship(
        self,
        source: Finding,
        target: Finding,
        rel_type: RelationshipType,
        conf: Confidence,
        evidence: list[Evidence] | list[str],
    ) -> Relationship:
        ids = [e if isinstance(e, str) else e.id for e in evidence]
        return Relationship(
            scan_id=self.scan.id,
            source_id=source.id,
            target_id=target.id,
            type=rel_type,
            confidence=conf,
            evidence_ids=ids,
            analyser=self.analyser,
        )

    def make_limitation(self, topic: str, detail: str) -> Limitation:
        return Limitation(scan_id=self.scan.id, topic=topic, detail=detail, analyser=self.analyser)


class Analyser(ABC):
    name: ClassVar[str]
    version: ClassVar[str] = "0.1.0"
    stage: ClassVar[Stage] = Stage.ANALYSE
    target_kinds: ClassVar[frozenset[TargetKind]] = frozenset()

    def accepts(self, target: Target) -> bool:
        return target.kind in self.target_kinds

    @abstractmethod
    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        """Do the work and return results. Must not write to storage directly."""


# -- registry ---------------------------------------------------------------

_REGISTRY: dict[str, Callable[[], Analyser]] = {}


def register[T: type[Analyser]](cls: T) -> T:
    if not getattr(cls, "name", None):
        raise ValueError(f"{cls.__name__} must set a name")
    _REGISTRY[cls.name] = cls
    return cls


def registered_analysers() -> list[Analyser]:
    return [factory() for factory in _REGISTRY.values()]
