"""What the collector looks for inside a loaded page, beyond the network.

The collector does not store raw HTML or script source (they can contain
personal data). Instead it runs probes while the page is open and stores only
what matched: a JS global's type/short value, or a short masked excerpt of a
text match.

Milestone 3 adds probes from the fingerprint data. Anything implementing
ProbeSet can be passed to the collector.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal, Protocol

TextSource = Literal["html", "scripts", "css", "headers"]


@dataclass(frozen=True)
class TextProbe:
    id: str  # e.g. "fp:jQuery:scripts:0"
    source: TextSource
    pattern: re.Pattern[str]


class ProbeSet(Protocol):
    def js_globals(self) -> list[str]: ...
    def dom_selectors(self) -> list[str]: ...
    def text_probes(self) -> list[TextProbe]: ...


# Globals worth recording even without fingerprints: common frameworks and services.
DEFAULT_JS_GLOBALS = [
    "jQuery.fn.jquery",
    "React.version",
    "ReactDOM.version",
    "Vue.version",
    "angular.version.full",
    "ng.coreTokens",
    "Ember.VERSION",
    "Backbone.VERSION",
    "_.VERSION",
    "Alpine.version",
    "Svelte",
    "__NEXT_DATA__.buildId",
    "__NUXT__",
    "Shopify.shop",
    "wp",
    "Drupal",
    "dataLayer",
    "gtag",
    "ga",
    "fbq",
    "Sentry.SDK_VERSION",
    "Stripe.version",
    "Intercom",
    "hj",
    "mixpanel",
    "amplitude",
    "posthog",
    "Cookiebot",
    "OneTrust",
    "grecaptcha",
    "google.maps.version",
    "Webflow",
    "Wix",
    "Squarespace",
    "htmx.version",
    "Turbo",
    "Stimulus",
    "Livewire",
    "__remixContext",
    "__APOLLO_STATE__",
    "__INITIAL_STATE__",
]

SOURCEMAP_COMMENT = re.compile(r"[#@]\s*sourceMappingURL\s*=\s*(\S+)\s*(?:\*/)?\s*$")


@dataclass
class DefaultProbes:
    extra_globals: list[str] = field(default_factory=list)

    def js_globals(self) -> list[str]:
        return list(dict.fromkeys(DEFAULT_JS_GLOBALS + self.extra_globals))

    def dom_selectors(self) -> list[str]:
        return []

    def dom_properties(self) -> dict[str, list[str]]:
        return {}

    def text_probes(self) -> list[TextProbe]:
        return []
