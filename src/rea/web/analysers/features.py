"""Visible features, read from navigation, forms and page structure.

Form-based features (login, search, contact ...) come straight from the page
structure and score "confirmed". Features suggested by wording (a "Careers"
menu link, an "Add to basket" button, an "All products" heading) only show that
a section exists, so they score "likely".
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from rea.core.analyser import Analyser, AnalyserResult, AnalysisContext, Stage, register
from rea.core.models import Evidence, EvidenceKind, FindingKind, TargetKind, confidence
from rea.web.analysers.rules import FEATURE_HEURISTIC, FEATURE_STRUCTURE
from rea.web.urls import host_of, site_of

# (feature name, pattern matched against link text and URL path)
LINK_FEATURES: list[tuple[str, re.Pattern[str]]] = [
    (name, re.compile(rx, re.IGNORECASE))
    for name, rx in [
        ("Blog or news", r"\b(blog|news|articles?|press|stories)\b"),
        ("Product catalogue", r"\b(products?|shop|store|catalog(ue)?|collections?)\b"),
        ("Shopping cart", r"\b(cart|basket|checkout)\b"),
        (
            "User accounts",
            r"\b(log ?in|sign ?in|log ?out|sign ?out|my account|register|sign ?up)\b",
        ),
        ("Careers", r"\b(careers?|jobs|hiring|vacancies)\b"),
        ("Help and support", r"\b(help|support|faq|docs|documentation|knowledge ?base)\b"),
        ("Pricing", r"\b(pricing|plans)\b"),
        ("Contact page", r"\bcontact\b"),
        ("About page", r"\babout\b"),
        ("Legal pages", r"\b(terms|privacy|cookie policy|imprint|legal)\b"),
    ]
]


@dataclass
class _Acc:
    evidence: list[Evidence] = field(default_factory=list)
    detail: set[str] = field(default_factory=set)
    pages: set[str] = field(default_factory=set)

    def add(self, ev: Evidence, detail: str) -> None:
        if ev not in self.evidence:
            self.evidence.append(ev)
        self.detail.add(detail)
        if ev.data.get("page"):
            self.pages.add(ev.data["page"])


def classify_form(d: dict[str, Any]) -> list[tuple[str, str]]:
    """Return (feature, why) pairs for one form."""
    fields = d.get("fields") or []
    types = [(f.get("type") or f.get("tag") or "").lower() for f in fields]
    names = [(f.get("name") or "").lower() for f in fields]
    passwords = types.count("password")
    visible = [t for t in types if t not in ("hidden", "submit", "button", "")]
    out: list[tuple[str, str]] = []
    if passwords >= 2 or (passwords and any(re.search(r"confirm|repeat|new", n) for n in names)):
        out.append(("Sign-up form", "form with two password fields"))
    elif passwords:
        out.append(("Login form", "form with a password field"))
    if d.get("has_search"):
        out.append(("Search", "search field"))
    if d.get("has_file_upload"):
        out.append(("File upload", "file upload field"))
    if "textarea" in types and ("email" in types or any("mail" in n for n in names)):
        out.append(("Contact form", "form with an email field and a message box"))
    elif not passwords and visible == ["email"]:
        out.append(("Newsletter sign-up", "form with a single email field"))
    return out


@register
class FeaturesAnalyser(Analyser):
    name = "web.features"
    version = "0.2.0"  # behaviour changed after the first public-site scan
    stage = Stage.ANALYSE
    target_kinds = frozenset({TargetKind.WEBSITE})

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        result = AnalyserResult()
        structural: dict[str, _Acc] = defaultdict(_Acc)
        heuristic: dict[str, _Acc] = defaultdict(_Acc)
        home_site = site_of(host_of(ctx.target.locator))

        for ev in ctx.evidence(EvidenceKind.DOM):
            d = ev.data
            element = d.get("element")
            if element == "form":
                for feature, why in classify_form(d):
                    structural[feature].add(ev, why)
            elif element == "navigation":
                for link in d.get("links", []):
                    text = link.get("text") or ""
                    path = urlsplit(link.get("href") or "").path.replace("-", " ").replace("/", " ")
                    for feature, rx in LINK_FEATURES:
                        if rx.search(text) or rx.search(path):
                            heuristic[feature].add(ev, f"menu link {text or path!r}")
            elif element == "structure":
                # Button labels and main headings carry the same wording as menus
                # ("Add to basket", "All products").
                labelled = [("button", b) for b in d.get("buttons", [])] + [
                    ("heading", h.get("text") or "") for h in d.get("headings", [])
                ]
                for where, text in labelled:
                    for feature, rx in LINK_FEATURES:
                        if text and rx.search(text):
                            heuristic[feature].add(ev, f"{where} {text!r}")
                for url in d.get("iframes", []):
                    site = site_of(host_of(url))
                    if site and site != home_site:
                        heuristic[f"Embedded content from {site}"].add(ev, "iframe")

        for feature, acc in sorted(structural.items()):
            heuristic.pop(feature, None)
            result.findings.append(
                ctx.make_finding(
                    FindingKind.FEATURE,
                    feature,
                    confidence(
                        FEATURE_STRUCTURE.id,
                        f"Page structure shows a {', '.join(sorted(acc.detail))}.",
                    ),
                    acc.evidence[:20],
                    attributes={
                        "source": "page structure",
                        "pages": sorted(acc.pages),
                        "signals": sorted(acc.detail),
                    },
                )
            )
        for feature, acc in sorted(heuristic.items()):
            if feature == "User accounts" and "Login form" in structural:
                continue  # the login form already proves this, with stronger evidence
            result.findings.append(
                ctx.make_finding(
                    FindingKind.FEATURE,
                    feature,
                    confidence(
                        FEATURE_HEURISTIC.id,
                        f"Suggested by {', '.join(sorted(acc.detail)[:4])}; the section's "
                        "content was not examined.",
                    ),
                    acc.evidence[:20],
                    attributes={
                        "source": "navigation",
                        "pages": sorted(acc.pages),
                        "signals": sorted(acc.detail),
                    },
                )
            )
        result.limitations.append(
            ctx.make_limitation(
                "Visible features",
                "Features are read from navigation, forms and page structure on the pages visited. "
                "Features behind logins, clicks or pages beyond the page limit are not seen.",
            )
        )
        return result
