"""Playwright collector: loads pages like a normal visitor and records evidence.

Safety rules enforced here:
* Only pages the site links to, on the same site, up to max_pages, with a
  delay between pages and robots.txt respected for every followed link.
* Nothing is clicked, typed or submitted. Form submission is blocked in the
  page (guard.FORM_GUARD_JS) and at the network level (non-GET navigations
  are aborted). Source maps are never downloaded.
* Bot protection is never bypassed: a challenge or block stops the scan.
* Raw page HTML, script source, cookie values, form values and JSON body
  values are never stored. Only masked metadata and structure are kept.
"""

from __future__ import annotations

import contextlib
import json
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from playwright.sync_api import BrowserContext, Page, Request, Route, sync_playwright
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import TimeoutError as PlaywrightTimeout

from rea.core.analyser import (
    Analyser,
    AnalyserResult,
    AnalysisContext,
    Stage,
    StopScanError,
    register,
)
from rea.core.logs import get_logger
from rea.core.masking import is_sensitive_name, mask, mask_headers, mask_text, mask_url
from rea.core.models import Evidence, EvidenceKind, TargetKind
from rea.web.guard import EXTRACT_JS, FORM_GUARD_JS, JS_GLOBALS_JS, detect_block
from rea.web.probes import SOURCEMAP_COMMENT, DefaultProbes, ProbeSet, TextProbe
from rea.web.robots import MAX_CRAWL_DELAY, RobotsRules, parse_robots
from rea.web.shapes import form_fields_shape, json_shape
from rea.web.urls import normalise_page_url, origin_of, skip_reason

log = get_logger("web.collector")

DEFAULTS: dict[str, Any] = {
    "max_pages": 5,
    "timeout": 30.0,  # seconds per page load
    "delay": 1.0,  # seconds between page loads
    "max_requests": 1000,  # stored request records per scan
    "max_body_bytes": 1_000_000,  # largest JSON/script body inspected (in memory only)
    "idle_wait": 3.0,  # extra seconds to let background requests finish
}

MAX_PROBE_TEXT = 500_000

# For each [selector, [property names]]: count, first element's text and attributes, and
# which of the named JS properties exist on any of the first 50 matching elements.
# Only the property *names* found are returned, never their values.
DOM_PROBE_JS = r"""
(items) => items.map(([sel, props]) => {
  try {
    const all = document.querySelectorAll(sel);
    if (!all.length) return [sel, 0, null, null, []];
    const el = all[0];
    const attrs = {};
    for (const a of [...el.attributes].slice(0, 20)) attrs[a.name] = (a.value || '').slice(0, 200);
    const found = [];
    const sample = [...all].slice(0, 50);
    for (const p of props || []) {
      try { if (sample.some((e) => e[p] !== undefined)) found.push(p); } catch (e) {}
    }
    return [sel, all.length, (el.textContent || '').trim().slice(0, 120), attrs, found];
  } catch (e) { return [sel, -1, null, null, []]; }
})
"""


class BrowserMissingError(RuntimeError):
    pass


def _header_dict(pairs: list[dict[str, str]]) -> dict[str, str]:
    """Header list -> dict with lower-case names (HTTP names are case-insensitive).

    Repeated headers (e.g. Set-Cookie) are joined by newlines."""
    out: dict[str, str] = {}
    for item in pairs:
        key = item["name"].lower()
        out[key] = f"{out[key]}\n{item['value']}" if key in out else item["value"]
    return out


def _excerpt(text: str, limit: int = 120) -> str:
    return mask_text(text[:limit])


@dataclass
class _PageOutcome:
    url: str
    links: list[dict[str, Any]] = field(default_factory=list)
    block_reason: str | None = None
    loaded: bool = False


class _CrawlSession:
    def __init__(self, ctx: AnalysisContext, settings: dict[str, Any], probes: ProbeSet) -> None:
        self.ctx = ctx
        self.s = settings
        self.probes = probes
        self.text_probes: list[TextProbe] = probes.text_probes()
        self.result = AnalyserResult()
        self.robots: dict[str, RobotsRules] = {}
        self.requests_stored = 0
        self.requests_dropped = 0
        self.blocked_navigations: list[str] = []
        self.blocked_sourcemaps = 0
        self.skipped: Counter[str] = Counter()
        self.pages: list[str] = []
        self.page_times: list[float] = []
        self.loaded_any = False

    # -- helpers -----------------------------------------------------------

    def _ev(self, kind: EvidenceKind, source: str, summary: str, data: dict[str, Any]) -> Evidence:
        ev = self.ctx.make_evidence(kind, source, summary, data)
        self.result.evidence.append(ev)
        return ev

    def _limit(self, topic: str, detail: str) -> None:
        self.result.limitations.append(self.ctx.make_limitation(topic, detail))

    # -- network guard -----------------------------------------------------

    def _route(self, route: Route, request: Request) -> None:
        url_path = urlsplit(request.url).path.lower()
        if request.is_navigation_request() and request.method not in ("GET", "HEAD"):
            self.blocked_navigations.append(mask_url(request.url))
            route.abort("blockedbyclient")
            return
        if url_path.endswith(".map"):
            self.blocked_sourcemaps += 1
            route.abort("blockedbyclient")
            return
        route.continue_()

    # -- robots ------------------------------------------------------------

    def _rules_for(self, context: BrowserContext, url: str) -> RobotsRules:
        origin = origin_of(url)
        if origin in self.robots:
            return self.robots[origin]
        robots_url = f"{origin}/robots.txt"
        try:
            resp = context.request.get(
                robots_url, timeout=self.s["timeout"] * 1000, max_redirects=5
            )
            text = resp.text() if resp.ok else None
            rules = parse_robots(robots_url, resp.status, text)
            resp.dispose()
        except PlaywrightError as exc:
            rules = parse_robots(robots_url, None, None, error=str(exc).splitlines()[0])
        self.robots[origin] = rules
        summary = (
            f"robots.txt found ({len(rules.disallow_lines)} disallow rules)"
            if rules.found
            else f"robots.txt not used ({rules.error or f'HTTP {rules.status}'})"
        )
        self._ev(
            EvidenceKind.ROBOTS,
            robots_url,
            summary,
            {
                "url": robots_url,
                "found": rules.found,
                "status": rules.status,
                "disallow": rules.disallow_lines,
                "sitemaps": [mask_url(u) for u in rules.sitemaps],
                "crawl_delay": rules.crawl_delay(),
                "error": rules.error,
            },
        )
        return rules

    # -- crawl -------------------------------------------------------------

    def run(self) -> AnalyserResult:
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch(headless=True)
            except PlaywrightError as exc:
                if "Executable doesn't exist" in str(exc) or "playwright install" in str(exc):
                    raise BrowserMissingError("Chromium is not installed. Run: rea setup") from None
                raise
            context = browser.new_context(
                service_workers="block",  # so every request is visible to us
                accept_downloads=False,
                locale="en-US",
            )
            context.add_init_script(FORM_GUARD_JS)
            context.route("**/*", self._route)
            try:
                self._crawl(context)
            finally:
                context.close()
                browser.close()
        return self.result

    def _crawl(self, context: BrowserContext) -> None:
        start = normalise_page_url(self.ctx.target.locator)
        rules = self._rules_for(context, start)
        delay = float(self.s["delay"])
        follow_links = True
        crawl_delay = rules.crawl_delay()
        if crawl_delay:
            if crawl_delay > MAX_CRAWL_DELAY:
                follow_links = False
                self._limit(
                    "Crawl-delay",
                    f"robots.txt asks for {crawl_delay:g}s between requests; only the start "
                    "page was loaded.",
                )
            delay = max(delay, crawl_delay)
        if rules.error:
            self._limit(
                "robots.txt",
                f"robots.txt could not be read ({rules.error}). As the robots.txt standard "
                "advises, no links were followed. The start page was still tried once "
                "because you asked for it directly.",
            )
        elif not rules.allowed(start):
            self._limit(
                "robots.txt",
                "robots.txt disallows the start URL. It was loaded once because you asked for "
                "it directly, but no disallowed links were followed.",
            )

        queue: deque[str] = deque([start])
        seen = {start}
        stop_reason: str | None = None
        while queue and len(self.pages) < int(self.s["max_pages"]):
            url = queue.popleft()
            if self.pages:
                time.sleep(delay)
            outcome = self._load_page(context, url, index=len(self.pages))
            if outcome.block_reason:
                stop_reason = outcome.block_reason
                break
            if not follow_links:
                continue
            for link in outcome.links:
                href = link.get("href")
                if not href:
                    continue
                target = normalise_page_url(href)
                if target in seen:
                    continue
                seen.add(target)
                reason = skip_reason(target, start)
                if reason is None and "nofollow" in (link.get("rel") or "").lower():
                    reason = "rel=nofollow"
                if reason is None and not self._rules_for(context, target).allowed(target):
                    reason = "disallowed by robots.txt"
                if reason:
                    self.skipped[reason] += 1
                    continue
                queue.append(target)

        if queue and not stop_reason:
            self._limit(
                "Page limit",
                f"Stopped at {self.s['max_pages']} pages; {len(queue)} more same-site links "
                "were found but not visited.",
            )
        self._finish(stop_reason)

    def _finish(self, stop_reason: str | None) -> None:
        if self.requests_dropped:
            self._limit(
                "Request limit",
                f"{self.requests_dropped} network requests were not recorded "
                f"(limit {self.s['max_requests']}).",
            )
        if self.blocked_navigations:
            self._limit(
                "Form submission blocked",
                f"The page tried to submit a form or navigate with POST "
                f"{len(self.blocked_navigations)} time(s); rea blocked it.",
            )
        self.result.scan_ext = {
            "pages_visited": [mask_url(p) for p in self.pages],
            "page_times": self.page_times,
            "links_skipped": dict(self.skipped),
            "requests_recorded": self.requests_stored,
            "requests_not_recorded": self.requests_dropped,
            "blocked_post_navigations": self.blocked_navigations,
            "blocked_sourcemap_requests": self.blocked_sourcemaps,
            "settings": {k: self.s[k] for k in DEFAULTS},
        }
        if stop_reason:
            raise StopScanError(stop_reason, self.result)
        if not self.loaded_any:
            raise StopScanError(
                "No page could be loaded (site unreachable or every load failed)",
                self.result,
                failed=True,
            )

    # -- one page ----------------------------------------------------------

    def _load_page(self, context: BrowserContext, url: str, index: int) -> _PageOutcome:
        outcome = _PageOutcome(url=url)
        page = context.new_page()
        records: list[Request] = []
        page.on("request", records.append)
        page.on("dialog", lambda d: d.dismiss())
        page.on("popup", lambda p: p.close())
        timeout_ms = float(self.s["timeout"]) * 1000
        self.page_times.append(time.time())
        self.pages.append(url)
        response = None
        try:
            try:
                response = page.goto(url, wait_until="load", timeout=timeout_ms)
            except PlaywrightTimeout:
                self._limit("Page timeout", f"{mask_url(url)} did not finish loading in time.")
            except PlaywrightError as exc:
                self._limit(
                    "Page failed", f"{mask_url(url)}: {mask_text(str(exc).splitlines()[0])}"
                )
                return outcome
            # Long-polling or analytics pings may never go idle; keep what we have.
            with contextlib.suppress(PlaywrightTimeout):
                page.wait_for_load_state(
                    "networkidle", timeout=min(timeout_ms, self.s["idle_wait"] * 1000)
                )
            outcome.loaded = True
            self.loaded_any = True
            self._record_page(page, response, url, index, outcome)
            self._record_requests(records, url)
            self._record_cookies(context)
        finally:
            page.close()
        return outcome

    def _record_page(
        self, page: Page, response: Any, url: str, index: int, outcome: _PageOutcome
    ) -> None:
        try:
            dom = page.evaluate(EXTRACT_JS)
        except PlaywrightError as exc:
            self._limit("Page structure", f"Could not read {mask_url(url)}: {exc}")
            dom = {}
        final_url = page.url
        status = response.status if response else None
        headers = _header_dict(response.headers_array()) if response else {}

        block = detect_block(status, headers, dom.get("title", ""), dom.get("html", ""))
        if block:
            outcome.block_reason = f"{block.reason} at {mask_url(final_url)}"

        redirects = []
        if response is not None:
            req = response.request.redirected_from
            while req is not None:
                prev = req.response()
                redirects.append(
                    {"url": mask_url(req.url), "status": prev.status if prev else None}
                )
                req = req.redirected_from
            redirects.reverse()

        self._ev(
            EvidenceKind.PAGE,
            final_url,
            f"Page {index + 1}: {mask_url(final_url)} -> HTTP {status}",
            {
                "requested_url": mask_url(url),
                "final_url": mask_url(final_url),
                "status": status,
                "redirects": redirects,
                "title": mask_text(dom.get("title", "")),
                "lang": dom.get("lang"),
                "page_index": index,
                "blocked_submits": dom.get("blocked_submits", 0),
                "blocked": outcome.block_reason,
            },
        )

        for name, value in headers.items():
            self._ev(
                EvidenceKind.HEADER,
                final_url,
                f"Response header {name}",
                {
                    "name": name,
                    "value": mask_headers({name: value})[name],
                    "page": mask_url(final_url),
                },
            )
        if outcome.block_reason:
            return  # do not dig into a challenge page

        for m in dom.get("meta", []):
            key = m.get("name") or m.get("property") or m.get("http_equiv")
            if not key and not m.get("charset"):
                continue
            content = m.get("content") or ""
            safe = mask("value") if key and is_sensitive_name(key) else mask_text(content)
            self._ev(
                EvidenceKind.META,
                final_url,
                f"meta {key or 'charset'}",
                {
                    "name": m.get("name"),
                    "property": m.get("property"),
                    "http_equiv": m.get("http_equiv"),
                    "charset": m.get("charset"),
                    "content": safe,
                    "page": mask_url(final_url),
                },
            )

        inline_texts: list[str] = []
        for s in dom.get("scripts", []):
            if s.get("src"):
                self._ev(
                    EvidenceKind.SCRIPT,
                    s["src"],
                    f"script {mask_url(s['src'])}",
                    {
                        k: s[k]
                        for k in ("src", "type", "async", "defer", "has_integrity", "crossorigin")
                    }
                    | {"page": mask_url(final_url)},
                )
            elif s.get("inline_text"):
                inline_texts.append(s["inline_text"])
                match = SOURCEMAP_COMMENT.search(s["inline_text"][-500:])
                if match:
                    self._sourcemap(final_url, match.group(1), "inline script comment")
        if inline_texts:
            self._ev(
                EvidenceKind.SCRIPT,
                final_url,
                f"{len(inline_texts)} inline script(s) on page",
                {
                    "inline": True,
                    "count": len(inline_texts),
                    "total_length": sum(len(t) for t in inline_texts),
                    "page": mask_url(final_url),
                },
            )

        for css in dom.get("stylesheets", []):
            if css.get("href"):
                self._ev(
                    EvidenceKind.STYLESHEET,
                    css["href"],
                    f"stylesheet {mask_url(css['href'])}",
                    {"href": css["href"], "media": css.get("media"), "page": mask_url(final_url)},
                )

        self._record_dom(dom, final_url)
        self._record_globals(page, final_url)
        self._record_dom_probes(page, final_url)
        self._run_text_probes("html", dom.get("html", ""), final_url)
        for text in inline_texts:
            self._run_text_probes("scripts", text, final_url)
        for name, value in headers.items():
            self._run_text_probes("headers", f"{name}: {value}", final_url)
        outcome.links = dom.get("links", [])

    def _record_dom(self, dom: dict[str, Any], page_url: str) -> None:
        nav = [
            {"text": mask_text(link["text"]), "href": mask_url(link["href"])}
            for link in dom.get("links", [])
            if link.get("in_nav") and link.get("href")
        ][:60]
        if nav:
            self._ev(
                EvidenceKind.DOM,
                page_url,
                f"Navigation: {len(nav)} links",
                {"element": "navigation", "links": nav, "page": mask_url(page_url)},
            )
        for i, form in enumerate(dom.get("forms", [])):
            fields = [
                {
                    "tag": f["tag"],
                    "type": f["type"],
                    "name": mask_text(f["name"]) if f.get("name") else None,
                    "autocomplete": f.get("autocomplete"),
                    "required": f["required"],
                }
                for f in form.get("fields", [])
            ]
            types = {f["type"] for f in fields}
            self._ev(
                EvidenceKind.DOM,
                page_url,
                f"Form {i + 1}: {form['method'].upper()} {mask_url(form['action'] or '')}",
                {
                    "element": "form",
                    "action": mask_url(form["action"] or ""),
                    "method": form["method"],
                    "form_id": form.get("id"),
                    "fields": fields,
                    "has_password": "password" in types,
                    "has_file_upload": "file" in types,
                    "has_search": "search" in types
                    or any(
                        (f["name"] or "").lower() in ("q", "query", "search", "s") for f in fields
                    ),
                    "submitted": False,
                    "page": mask_url(page_url),
                },
            )
        external_links = sorted(
            {mask_url(link["href"]) for link in dom.get("links", []) if link.get("href")}
        )
        self._ev(
            EvidenceKind.DOM,
            page_url,
            f"Page structure of {mask_url(page_url)}",
            {
                "element": "structure",
                "title": mask_text(dom.get("title", "")),
                "headings": [
                    {"level": h["level"], "text": mask_text(h["text"])}
                    for h in dom.get("headings", [])
                ],
                "landmarks": dom.get("landmarks", {}),
                "buttons": [mask_text(b) for b in dom.get("buttons", []) if b][:30],
                "iframes": [mask_url(u) for u in dom.get("iframes", []) if u],
                "counts": dom.get("counts", {}),
                "link_count": len(external_links),
                "links": external_links[:200],
                "page": mask_url(page_url),
            },
        )

    def _record_globals(self, page: Page, page_url: str) -> None:
        names = self.probes.js_globals()
        if not names:
            return
        try:
            found = page.evaluate(JS_GLOBALS_JS, names)
        except PlaywrightError:
            return
        for name, kind, value in found:
            if kind in ("undefined", "error"):
                continue
            self._ev(
                EvidenceKind.JS_GLOBAL,
                page_url,
                f"window.{name} ({kind})" + (f" = {mask_text(value)}" if value else ""),
                {
                    "name": name,
                    "type": kind,
                    "value": mask_text(value) if value else None,
                    "page": mask_url(page_url),
                },
            )

    def _record_dom_probes(self, page: Page, page_url: str) -> None:
        selectors = self.probes.dom_selectors()
        if not selectors:
            return
        wanted = getattr(self.probes, "dom_properties", dict)()
        try:
            found = page.evaluate(DOM_PROBE_JS, [[s, wanted.get(s, [])] for s in selectors])
        except PlaywrightError:
            return
        for sel, count, text, attrs, props in found:
            if count and count > 0:
                self._ev(
                    EvidenceKind.DOM,
                    page_url,
                    f"{count} element(s) match {sel}",
                    {
                        "element": "selector",
                        "selector": sel,
                        "count": count,
                        "text": mask_text(text or ""),
                        "attributes": {k: mask_text(v) for k, v in (attrs or {}).items()},
                        "properties": list(props or []),
                        "page": mask_url(page_url),
                    },
                )

    def _run_text_probes(self, source: str, text: str, where: str) -> None:
        if not text:
            return
        text = text[:MAX_PROBE_TEXT]  # bounds regex work on very large pages or bundles
        for probe in self.text_probes:
            if probe.source != source:
                continue
            m = probe.pattern.search(text)
            if not m:
                continue
            self._ev(
                EvidenceKind.CONTENT_MATCH,
                where,
                f"{probe.id} matched in {source}",
                {
                    "probe": probe.id,
                    "source": source,
                    "excerpt": _excerpt(m.group(0)),
                    "groups": [_excerpt(g or "", 60) for g in m.groups()],
                    "page": mask_url(where),
                },
            )

    def _sourcemap(self, script_url: str, ref: str, via: str) -> None:
        if ref.startswith("data:"):
            map_url = "data: URI (inline source map, not stored)"
        else:
            map_url = mask_url(urljoin(script_url, ref))
        self._ev(
            EvidenceKind.SOURCEMAP_REF,
            script_url,
            f"Source map linked from {mask_url(script_url)} (not downloaded)",
            {"script": mask_url(script_url), "map_url": map_url, "via": via, "downloaded": False},
        )

    # -- network records ---------------------------------------------------

    def _record_requests(self, records: list[Request], page_url: str) -> None:
        for req in records:
            if self.requests_stored >= int(self.s["max_requests"]):
                self.requests_dropped += 1
                continue
            try:
                self._record_request(req, page_url)
                self.requests_stored += 1
            except PlaywrightError as exc:
                log.debug("could not read request %s: %s", req.url, exc)

    def _record_request(self, req: Request, page_url: str) -> None:
        resp = req.response()
        timing = req.timing or {}
        duration = timing.get("responseEnd", -1)
        req_headers = _header_dict(req.headers_array())
        resp_headers = _header_dict(resp.headers_array()) if resp else {}
        content_type = next(
            (v for k, v in resp_headers.items() if k.lower() == "content-type"), ""
        ).lower()

        data: dict[str, Any] = {
            "method": req.method,
            "url": mask_url(req.url),
            "host": urlsplit(req.url).hostname,
            "resource_type": req.resource_type,
            "is_navigation": req.is_navigation_request(),
            "status": resp.status if resp else None,
            "mime": content_type.split(";")[0].strip() or None,
            "duration_ms": round(duration, 1) if duration and duration >= 0 else None,
            "failure": req.failure,
            "request_headers": mask_headers(req_headers),
            "response_headers": mask_headers(resp_headers),
            "page": mask_url(page_url),
        }

        post = req.post_data
        if post:
            req_ct = next(
                (v for k, v in req_headers.items() if k.lower() == "content-type"), ""
            ).lower()
            data["request_body_shape"] = self._body_shape(post, req_ct)

        if resp is not None and 200 <= resp.status < 300:
            if "json" in content_type:
                body = self._body_text(resp)
                if body is not None:
                    data["response_body_shape"] = self._body_shape(body, content_type)
            elif req.resource_type in ("script", "stylesheet"):
                body = self._body_text(resp)
                if body:
                    match = SOURCEMAP_COMMENT.search(body[-500:])
                    if match:
                        self._sourcemap(req.url, match.group(1), "comment at end of file")
                    self._run_text_probes(
                        "scripts" if req.resource_type == "script" else "css", body, req.url
                    )
            header_map = next(
                (v for k, v in resp_headers.items() if k.lower() in ("sourcemap", "x-sourcemap")),
                None,
            )
            if header_map:
                self._sourcemap(req.url, header_map, "SourceMap response header")

        status = data["status"] if data["status"] is not None else (req.failure or "no response")
        self._ev(
            EvidenceKind.REQUEST,
            req.url,
            f"{req.method} {mask_url(req.url)} -> {status}",
            data,
        )

    def _body_text(self, resp: Any) -> str | None:
        try:
            raw = resp.body()
        except PlaywrightError:
            return None
        if len(raw) > int(self.s["max_body_bytes"]):
            return None
        return raw.decode("utf-8", errors="replace")

    @staticmethod
    def _body_shape(body: str, content_type: str) -> dict[str, Any]:
        """Structure only. The body itself is discarded here."""
        if "json" in content_type or body.lstrip()[:1] in ("{", "["):
            try:
                return {"format": "json", "shape": json_shape(json.loads(body))}
            except ValueError:
                pass
        if "x-www-form-urlencoded" in content_type:
            return {"format": "form", "shape": form_fields_shape(body)}
        return {"format": "other", "bytes": len(body)}

    def _record_cookies(self, context: BrowserContext) -> None:
        for c in context.cookies():
            expires = c.get("expires", -1)
            self._ev(
                EvidenceKind.COOKIE,
                c.get("domain", "") or "unknown",
                f"Cookie {c['name']} on {c.get('domain')}",
                {
                    "name": mask_text(c["name"]),
                    "domain": c.get("domain"),
                    "path": c.get("path"),
                    "http_only": c.get("httpOnly"),
                    "secure": c.get("secure"),
                    "same_site": c.get("sameSite"),
                    "session": expires is None or expires < 0,
                    "expires_in_days": (
                        round((expires - time.time()) / 86400, 2)
                        if expires and expires > 0
                        else None
                    ),
                    # The cookie value is intentionally never read into evidence.
                },
            )


@register
class WebCollector(Analyser):
    name = "web.collector"
    version = "0.1.0"
    stage = Stage.COLLECT
    target_kinds = frozenset({TargetKind.WEBSITE})

    def __init__(self, probes: ProbeSet | None = None) -> None:
        self.probes = probes or DefaultProbes()

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        settings = {**DEFAULTS, **{k: v for k, v in ctx.settings.items() if k in DEFAULTS}}
        return _CrawlSession(ctx, settings, self.probes).run()
