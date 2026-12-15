"""URL helpers: same-site checks and link filtering for the crawler."""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from urllib.parse import urldefrag, urlsplit, urlunsplit

import tldextract

# Offline extractor: uses the public-suffix snapshot bundled with tldextract,
# never downloads during a scan.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# File types we never load as pages.
_SKIP_EXTENSIONS = re.compile(
    r"\.(?:pdf|zip|gz|tgz|rar|7z|exe|msi|dmg|apk|iso|bin|img|jpg|jpeg|png|gif|webp|svg|ico"
    r"|mp3|mp4|mov|avi|webm|wav|ogg|woff2?|ttf|eot|css|js|map|json|xml|rss|txt|csv|docx?"
    r"|xlsx?|pptx?)$",
    re.IGNORECASE,
)
# Links that look like actions rather than pages. A GET can still change state,
# so the crawler does not follow these.
_ACTION_WORDS = re.compile(
    r"(?:^|[/_\-.?=&])(?:log-?out|sign-?out|log-?off|delete|remove|unsubscribe|cancel"
    r"|add-?to-?cart|cart/add|checkout|purchase|buy|vote|like|subscribe|confirm|approve)"
    r"(?:$|[/_\-.?=&])",
    re.IGNORECASE,
)


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


@lru_cache(maxsize=4096)
def site_of(host: str) -> str:
    """Registrable domain ("eTLD+1"): shop.example.co.uk -> example.co.uk.

    IP addresses and single-label hosts (localhost) are their own site.
    """
    host = host.lower().strip(".")
    if not host:
        return ""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host
    except ValueError:
        pass
    parts = _EXTRACT(host)
    if parts.domain and parts.suffix:
        return f"{parts.domain}.{parts.suffix}"
    # Unknown suffix (e.g. ".test", ".local"): use the last two labels.
    labels = host.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def same_site(a: str, b: str) -> bool:
    return site_of(host_of(a)) == site_of(host_of(b))


def normalise_page_url(url: str) -> str:
    """Drop the fragment and default ports so the crawler does not load a page twice."""
    url, _ = urldefrag(url)
    p = urlsplit(url)
    netloc = p.hostname or ""
    if p.port and not (
        (p.scheme == "http" and p.port == 80) or (p.scheme == "https" and p.port == 443)
    ):
        netloc = f"{netloc}:{p.port}"
    path = p.path or "/"
    return urlunsplit((p.scheme.lower(), netloc.lower(), path, p.query, ""))


_INDEX_PAGE = re.compile(r"/(?:index|default)\.(?:html?|php|aspx?)$", re.IGNORECASE)


def page_key(url: str) -> str:
    """Key used to avoid loading the same page twice: /dir/index.html counts as /dir/."""
    p = urlsplit(normalise_page_url(url))
    path = _INDEX_PAGE.sub("/", p.path)
    return urlunsplit((p.scheme, p.netloc, path, p.query, ""))


def skip_reason(url: str, start_url: str) -> str | None:
    """Why a link is not followed, or None if it may be followed."""
    p = urlsplit(url)
    if p.scheme not in ("http", "https"):
        return "not http(s)"
    if not same_site(url, start_url):
        return "other site"
    if _SKIP_EXTENSIONS.search(p.path):
        return "not a page (file type)"
    if _ACTION_WORDS.search(f"{p.path}?{p.query}"):
        return "looks like an action, not a page"
    return None


def origin_of(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "", "", ""))
