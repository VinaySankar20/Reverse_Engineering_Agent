"""Parse webappanalyzer-format fingerprint files into Python objects.

Format notes (see the project's README):
* Patterns are JavaScript regular expressions, matched case-insensitively.
* Tags follow the pattern after "\\;": "version:\\1" and "confidence:50".
* An empty pattern means "present" (for example a header that exists).

The files are downloaded data, so they are treated as untrusted: they are only
parsed as JSON, and patterns that do not compile in Python are skipped and
counted (they are reported as a limitation).
"""

from __future__ import annotations

import contextlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rea.web.probes import TextProbe

TEXT_FIELDS = ("html", "scripts", "css")
LIST_FIELDS = ("scriptSrc", "url", "xhr", "robots", *TEXT_FIELDS)
DICT_FIELDS = ("headers", "cookies", "meta", "js")
# Fields we do not use: they need DNS/TLS lookups or active requests (not passive),
# or the page's visible text, which we do not keep.
UNSUPPORTED_FIELDS = ("dns", "certIssuer", "probe", "text")

_NAMED_GROUP = re.compile(r"\(\?<(?![=!])")


@dataclass(frozen=True)
class Pattern:
    raw: str
    regex: re.Pattern[str]
    version: str | None = None
    confidence: int = 100

    @property
    def is_presence(self) -> bool:
        return self.regex.pattern == ""


@dataclass(frozen=True)
class DomCheck:
    selector: str
    exists: Pattern | None = None
    text: Pattern | None = None
    attributes: dict[str, Pattern] = field(default_factory=dict)
    properties: dict[str, Pattern] = field(default_factory=dict)  # JS properties on the element

    @property
    def has_properties(self) -> bool:
        return bool(self.properties)


@dataclass
class Technology:
    name: str
    cats: list[int]
    categories: list[str]
    website: str | None = None
    description: str | None = None
    cpe: str | None = None
    implies: list[tuple[str, int]] = field(default_factory=list)
    requires: list[str] = field(default_factory=list)
    requires_category: list[int] = field(default_factory=list)
    excludes: list[str] = field(default_factory=list)
    headers: dict[str, list[Pattern]] = field(default_factory=dict)
    cookies: dict[str, list[Pattern]] = field(default_factory=dict)
    meta: dict[str, list[Pattern]] = field(default_factory=dict)
    js: dict[str, list[Pattern]] = field(default_factory=dict)
    dom: list[DomCheck] = field(default_factory=list)
    scriptSrc: list[Pattern] = field(default_factory=list)
    url: list[Pattern] = field(default_factory=list)
    xhr: list[Pattern] = field(default_factory=list)
    robots: list[Pattern] = field(default_factory=list)
    html: list[Pattern] = field(default_factory=list)
    scripts: list[Pattern] = field(default_factory=list)
    css: list[Pattern] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)


@dataclass
class FingerprintDB:
    technologies: dict[str, Technology]
    categories: dict[int, str]
    manifest: dict[str, Any] = field(default_factory=dict)
    patterns_total: int = 0
    patterns_failed: int = 0
    failed_examples: list[str] = field(default_factory=list)

    # -- probes for the collector (implements rea.web.probes.ProbeSet) -----
    def js_globals(self) -> list[str]:
        names = {name for t in self.technologies.values() for name in t.js}
        return sorted(n for n in names if re.fullmatch(r"[\w$.\[\]'\"-]{1,120}", n))

    def dom_selectors(self) -> list[str]:
        return sorted({d.selector for t in self.technologies.values() for d in t.dom})

    def dom_properties(self) -> dict[str, list[str]]:
        out: dict[str, set[str]] = {}
        for t in self.technologies.values():
            for d in t.dom:
                if d.properties:
                    out.setdefault(d.selector, set()).update(d.properties)
        return {k: sorted(v) for k, v in out.items()}

    def text_probes(self) -> list[TextProbe]:
        probes = []
        for t in self.technologies.values():
            for fname in TEXT_FIELDS:
                for i, p in enumerate(getattr(t, fname)):
                    if not p.is_presence:
                        source = "css" if fname == "css" else fname
                        probes.append(TextProbe(f"{t.name}|{fname}|{i}", source, p.regex))
        return probes

    def text_pattern(self, probe_id: str) -> tuple[Technology, Pattern] | None:
        try:
            name, fname, index = probe_id.rsplit("|", 2)
            tech = self.technologies[name]
            return tech, getattr(tech, fname)[int(index)]
        except (KeyError, ValueError, IndexError, AttributeError):
            return None


def resolve_version(template: str | None, group: Callable[[int], str]) -> str | None:
    """Apply a webappanalyzer version template ("\\1", "\\1?a:b", "v\\1") to match groups."""
    if not template:
        return None
    ternary = re.fullmatch(r"\\(\d+)\?([^:]*):(.*)", template)
    if ternary:
        value = ternary[2] if group(int(ternary[1])) else ternary[3]
    else:
        value = re.sub(r"\\(\d+)", lambda m: group(int(m[1])), template)
    value = value.strip()
    if not value or "MASKED" in value or len(value) > 30 or not re.search(r"\d", value):
        return None
    return value


class _Parser:
    def __init__(self) -> None:
        self.total = 0
        self.failed = 0
        self.failed_examples: list[str] = []

    def pattern(self, raw: Any) -> Pattern | None:
        if not isinstance(raw, str):
            return None
        self.total += 1
        expr, *tags = raw.split("\\;")
        version, confidence = None, 100
        for tag in tags:
            key, _, value = tag.partition(":")
            if key == "version":
                version = value
            elif key == "confidence":
                with contextlib.suppress(ValueError):
                    confidence = max(0, min(100, int(value)))
        try:
            regex = re.compile(_NAMED_GROUP.sub("(?P<", expr), re.IGNORECASE)
        except (re.error, OverflowError, RecursionError):
            self.failed += 1
            if len(self.failed_examples) < 20:
                self.failed_examples.append(expr[:80])
            return None
        return Pattern(raw, regex, version, confidence)

    def patterns(self, value: Any) -> list[Pattern]:
        items = value if isinstance(value, list) else [value]
        return [p for p in (self.pattern(v) for v in items) if p is not None]

    def named(self, value: Any, lower: bool) -> dict[str, list[Pattern]]:
        if not isinstance(value, dict):
            return {}
        out: dict[str, list[Pattern]] = {}
        for name, pats in value.items():
            key = name.lower() if lower else name
            parsed = self.patterns(pats)
            if parsed:
                out[key] = parsed
        return out

    def dom(self, value: Any) -> list[DomCheck]:
        if isinstance(value, str):
            value = [value]
        if isinstance(value, list):
            return [DomCheck(s) for s in value if isinstance(s, str) and s.strip()]
        if not isinstance(value, dict):
            return []
        checks = []
        for selector, spec in value.items():
            if not isinstance(spec, dict):
                checks.append(DomCheck(selector))
                continue
            attrs = {}
            for k, v in (spec.get("attributes") or {}).items():
                p = self.pattern(v)
                if p:
                    attrs[k.lower()] = p
            checks.append(
                DomCheck(
                    selector,
                    exists=self.pattern(spec["exists"]) if "exists" in spec else None,
                    text=self.pattern(spec["text"]) if "text" in spec else None,
                    attributes=attrs,
                    properties={
                        k: p
                        for k, v in (spec.get("properties") or {}).items()
                        if (p := self.pattern(v)) is not None
                    },
                )
            )
        return checks

    def implies(self, value: Any) -> list[tuple[str, int]]:
        items = value if isinstance(value, list) else [value] if value else []
        out = []
        for item in items:
            if not isinstance(item, str):
                continue
            name, *tags = item.split("\\;")
            conf = 100
            for tag in tags:
                if tag.startswith("confidence:"):
                    with contextlib.suppress(ValueError):
                        conf = int(tag.split(":", 1)[1])
            out.append((name.strip(), max(0, min(100, conf))))
        return out


def _str_list(value: Any) -> list[str]:
    items = value if isinstance(value, list) else [value] if value else []
    return [str(v).split("\\;")[0] for v in items if isinstance(v, str | int)]


def parse_technologies(
    raw_techs: dict[str, Any], categories: dict[int, str], parser: _Parser
) -> dict[str, Technology]:
    techs: dict[str, Technology] = {}
    for name, spec in raw_techs.items():
        if not isinstance(spec, dict):
            continue
        cats = [int(c) for c in spec.get("cats", []) if str(c).isdigit()]
        tech = Technology(
            name=name,
            cats=cats,
            categories=[categories.get(c, f"Category {c}") for c in cats],
            website=spec.get("website"),
            description=spec.get("description"),
            cpe=spec.get("cpe"),
            implies=parser.implies(spec.get("implies")),
            requires=_str_list(spec.get("requires")),
            requires_category=[
                int(c) for c in _str_list(spec.get("requiresCategory")) if str(c).isdigit()
            ],
            excludes=_str_list(spec.get("excludes")),
            dom=parser.dom(spec.get("dom")),
            unsupported=[f for f in UNSUPPORTED_FIELDS if f in spec],
        )
        for fname in DICT_FIELDS:
            setattr(tech, fname, parser.named(spec.get(fname), lower=fname != "js"))
        for fname in LIST_FIELDS:
            if fname in spec:
                setattr(tech, fname, parser.patterns(spec[fname]))
        techs[name] = tech
    return techs


def load_dir(path: Path) -> FingerprintDB:
    """Load a fingerprint folder: technologies/*.json, categories.json, manifest.json."""
    path = Path(path)
    raw_cats = json.loads((path / "categories.json").read_text(encoding="utf-8"))
    categories = {
        int(k): (v.get("name") if isinstance(v, dict) else str(v)) or f"Category {k}"
        for k, v in raw_cats.items()
        if str(k).isdigit()
    }
    raw: dict[str, Any] = {}
    for file in sorted((path / "technologies").glob("*.json")):
        data = json.loads(file.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            raw.update(data)
    parser = _Parser()
    techs = parse_technologies(raw, categories, parser)
    manifest_file = path / "manifest.json"
    manifest = (
        json.loads(manifest_file.read_text(encoding="utf-8")) if manifest_file.exists() else {}
    )
    return FingerprintDB(
        technologies=techs,
        categories=categories,
        manifest=manifest,
        patterns_total=parser.total,
        patterns_failed=parser.failed,
        failed_examples=parser.failed_examples,
    )
