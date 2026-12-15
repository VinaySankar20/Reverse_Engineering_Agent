"""The standard set of website analysers, in the order they run."""

from __future__ import annotations

from dataclasses import dataclass

from rea.core.analyser import Analyser
from rea.fingerprints import FingerprintDB
from rea.web.analysers.api import ApiAnalyser, SourceMapAnalyser
from rea.web.analysers.architecture import ArchitectureAnalyser
from rea.web.analysers.features import FeaturesAnalyser
from rea.web.analysers.tech import TechAnalyser
from rea.web.collector import WebCollector
from rea.web.probes import DEFAULT_JS_GLOBALS, TextProbe


@dataclass
class CombinedProbes:
    """Fingerprint probes plus the built-in list of common JS globals."""

    db: FingerprintDB | None

    def js_globals(self) -> list[str]:
        extra = self.db.js_globals() if self.db else []
        return list(dict.fromkeys(DEFAULT_JS_GLOBALS + extra))

    def dom_selectors(self) -> list[str]:
        return self.db.dom_selectors() if self.db else []

    def dom_properties(self) -> dict[str, list[str]]:
        return self.db.dom_properties() if self.db else {}

    def text_probes(self) -> list[TextProbe]:
        return self.db.text_probes() if self.db else []


def website_analysers(db: FingerprintDB | None) -> list[Analyser]:
    return [
        WebCollector(CombinedProbes(db)),
        TechAnalyser(db),
        ApiAnalyser(),
        SourceMapAnalyser(),
        FeaturesAnalyser(),
        ArchitectureAnalyser(),
    ]
