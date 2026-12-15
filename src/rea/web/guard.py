"""Safety guards that run inside the browser, plus blocking detection.

Form submission is stopped twice:
1. FORM_GUARD_JS runs before any page script and neutralises submit events,
   form.submit() and form.requestSubmit().
2. The collector's network route aborts any navigation that is not a GET
   (a form post always arrives as a POST navigation).

The page's own background requests (fetch/XHR) are allowed, because a normal
visitor's browser makes them too. We never click, type or fill anything.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

FORM_GUARD_JS = r"""
(() => {
  const count = () => {
    try { window.__reaBlockedSubmits = (window.__reaBlockedSubmits || 0) + 1; } catch (e) {}
  };
  window.addEventListener('submit', (e) => {
    e.preventDefault(); e.stopImmediatePropagation(); count();
  }, true);
  const proto = HTMLFormElement.prototype;
  Object.defineProperty(proto, 'submit', { value: function () { count(); }, configurable: false });
  Object.defineProperty(proto, 'requestSubmit', {
    value: function () { count(); }, configurable: false,
  });
})();
"""

# Reads one dotted path per name from window, without calling functions.
JS_GLOBALS_JS = r"""
(paths) => paths.map((p) => {
  try {
    let v = window;
    for (const k of p.split('.')) {
      if (v === null || v === undefined) return [p, 'undefined', null];
      const d = Object.getOwnPropertyDescriptor(v, k);
      v = (d && 'value' in d) ? d.value : v[k];
    }
    if (v === undefined) return [p, 'undefined', null];
    if (v === null) return [p, 'null', null];
    const t = typeof v;
    const val = (t === 'string' || t === 'number' || t === 'boolean') ? String(v).slice(0, 120) : null;
    return [p, t, val];
  } catch (e) { return [p, 'error', null]; }
})
"""

# Collects page structure. Values typed into or preset in form fields are never read.
EXTRACT_JS = r"""
() => {
  const txt = (el, n) => (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, n);
  const abs = (u) => { try { return new URL(u, document.baseURI).href; } catch (e) { return null; } };
  const inNav = (el) => !!el.closest('nav, header, [role=navigation]');
  const out = {
    title: (document.title || '').slice(0, 200),
    lang: document.documentElement.getAttribute('lang'),
    meta: [...document.querySelectorAll('meta')].slice(0, 100).map((m) => ({
      name: m.getAttribute('name'), property: m.getAttribute('property'),
      http_equiv: m.getAttribute('http-equiv'), charset: m.getAttribute('charset'),
      content: (m.getAttribute('content') || '').slice(0, 300),
    })),
    scripts: [...document.scripts].slice(0, 300).map((s) => ({
      src: s.src ? abs(s.getAttribute('src')) : null, type: s.type || null,
      async: s.async, defer: s.defer, has_integrity: !!s.integrity,
      crossorigin: s.crossOrigin || null, inline_length: s.src ? 0 : (s.text || '').length,
      inline_text: s.src ? null : (s.text || '').slice(0, 200000),
    })),
    stylesheets: [...document.querySelectorAll('link[rel~=stylesheet]')].slice(0, 100).map((l) => ({
      href: abs(l.getAttribute('href')), media: l.media || null,
    })),
    links: [...document.querySelectorAll('a[href]')].slice(0, 500).map((a) => ({
      href: abs(a.getAttribute('href')), text: txt(a, 80), rel: a.getAttribute('rel'),
      in_nav: inNav(a),
    })),
    forms: [...document.forms].slice(0, 30).map((f) => ({
      action: abs(f.getAttribute('action') || document.location.href),
      method: (f.getAttribute('method') || 'get').toLowerCase(),
      id: f.id || null, name: f.getAttribute('name'),
      fields: [...f.elements].slice(0, 60).map((e) => ({
        tag: e.tagName.toLowerCase(), type: (e.getAttribute('type') || '').toLowerCase() || null,
        name: e.getAttribute('name'), autocomplete: e.getAttribute('autocomplete'),
        required: !!e.required,
      })),
    })),
    headings: [...document.querySelectorAll('h1, h2')].slice(0, 40).map((h) => ({
      level: Number(h.tagName[1]), text: txt(h, 120),
    })),
    landmarks: Object.fromEntries(['nav', 'header', 'footer', 'main', 'aside', 'search']
      .map((t) => [t, document.querySelectorAll(t).length])),
    buttons: [...document.querySelectorAll('button, input[type=submit], input[type=button]')]
      .slice(0, 50).map((b) => txt(b, 60) || b.getAttribute('aria-label') || b.getAttribute('value') && '(value)' || ''),
    iframes: [...document.querySelectorAll('iframe[src]')].slice(0, 30).map((f) => abs(f.getAttribute('src'))),
    counts: {
      elements: document.getElementsByTagName('*').length,
      images: document.images.length,
      inputs: document.querySelectorAll('input, textarea, select').length,
    },
    blocked_submits: window.__reaBlockedSubmits || 0,
    html: document.documentElement.outerHTML.slice(0, 2000000),
  };
  return out;
}
"""


@dataclass(frozen=True)
class BlockSignal:
    reason: str


_CHALLENGE_TITLES = re.compile(
    r"just a moment|attention required|access denied|are you a robot|verify you are human"
    r"|security check|request blocked|captcha|pardon our interruption|bot detection",
    re.IGNORECASE,
)
_CHALLENGE_MARKERS = re.compile(
    r"cf-chl-|challenge-platform|g-recaptcha|h-captcha|hcaptcha\.com|cf-turnstile|px-captcha"
    r"|captcha-delivery\.com|_incapsula_resource|/_Incapsula_|perimeterx",
    re.IGNORECASE,
)


def detect_block(
    status: int | None, headers: dict[str, str], title: str, html: str
) -> BlockSignal | None:
    """Recognise a site refusing automated visitors. We stop instead of trying to get past it."""
    h = {k.lower(): v for k, v in headers.items()}
    if h.get("cf-mitigated", "").lower() == "challenge":
        return BlockSignal("Cloudflare challenge page (cf-mitigated: challenge)")
    if status == 429:
        return BlockSignal("HTTP 429 Too Many Requests: the site is rate-limiting us")
    challenge_title = bool(_CHALLENGE_TITLES.search(title or ""))
    marker = _CHALLENGE_MARKERS.search(html[:200000] if html else "")
    if status in (403, 503) and (challenge_title or marker):
        return BlockSignal(f"HTTP {status} with a bot-protection or challenge page")
    if status == 403:
        return BlockSignal("HTTP 403 Forbidden on a page load")
    if challenge_title and marker:
        return BlockSignal("Bot-protection challenge page (CAPTCHA or interstitial)")
    return None
