"""Secret and personal-data masking.

Everything that reaches disk, logs or reports goes through this module first.
Storage calls `mask_data` on every write, the log formatter calls `mask_text`
on every line, and collectors call the specific helpers (`mask_url`,
`mask_headers`, `mask_set_cookie`) before they build evidence.

Two kinds of protection:
1. By name: values of headers, query parameters, cookies and JSON keys whose
   name suggests a secret (password, token, api_key, session ...) are replaced.
2. By shape: values that look like secrets wherever they appear (JWTs, bearer
   tokens, known API-key formats, private keys, emails, card numbers, phone
   numbers, long random-looking strings in URLs).

Masked values become "[MASKED:<kind>]". Masking is idempotent.

Known gap: a secret with no telling name and no telling shape inside free
text (for example a short password in a sentence) cannot be recognised.
Collectors therefore never keep raw values they do not need: cookie values,
form values and JSON body values are dropped before evidence is built.
"""

from __future__ import annotations

import logging
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlsplit, urlunsplit

MASK_PREFIX = "[MASKED:"


def mask(kind: str) -> str:
    return f"{MASK_PREFIX}{kind}]"


def is_masked(value: str) -> bool:
    return value.startswith(MASK_PREFIX)


# Values produced by JSON shape extraction. They describe a type, never content.
TYPE_VOCAB = frozenset(
    {"string", "integer", "number", "boolean", "null", "object", "array", "unknown", "empty"}
)

# ---------------------------------------------------------------------------
# Names
# ---------------------------------------------------------------------------

# Matched anywhere in a lower-cased name.
_STRONG_NAME = re.compile(
    r"pass(word|wd|phrase)|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key"
    r"|auth(?!or)|session|sessid|csrf|xsrf|jwt|credential|signature|cookie|bearer"
)
# Matched against whole name parts (split on _ - . space and camelCase).
_WEAK_PARTS = frozenset(
    {
        "pass",
        "pwd",
        "pw",
        "key",
        "sig",
        "sid",
        "pin",
        "otp",
        "code",
        "ssn",
        "cvv",
        "cvc",
        "card",
        "iban",
        "email",
        "mail",
        "phone",
        "mobile",
        "tel",
        "salt",
        "nonce",
        "hash",
        "ticket",
        "sso",
    }
)
_SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-amz-security-token",
        "x-goog-api-key",
        "x-forwarded-for",
        "x-real-ip",
        "cf-connecting-ip",
        "true-client-ip",
        "x-client-ip",
        "forwarded",
        "x-amzn-trace-id",
        "x-request-id",
    }
)
# Narrow list used by the generic storage layer, which also sees our own field names.
_GENERIC_SECRET_KEY = re.compile(
    r"pass(word|wd)|secret|token|api[_-]?key|apikey|authorization|credential|jwt|private[_-]?key"
)

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _name_parts(name: str) -> list[str]:
    return [p for p in re.split(r"[_\-.\s\[\]]+", _CAMEL.sub("_", name).lower()) if p]


def is_sensitive_name(name: str) -> bool:
    """True if a header, parameter, cookie or field with this name may hold a secret."""
    low = name.lower()
    if low in _SENSITIVE_HEADERS or _STRONG_NAME.search(low):
        return True
    return any(part in _WEAK_PARTS for part in _name_parts(name))


# ---------------------------------------------------------------------------
# Shapes
# ---------------------------------------------------------------------------

_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.DOTALL
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_AUTH_SCHEME = re.compile(r"(?i)\b(bearer|basic|digest|token)(\s+)([A-Za-z0-9._~+/=-]{8,})")
_KNOWN_KEYS = re.compile(
    r"\b(?:"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}"  # AWS access key id
    r"|AIza[0-9A-Za-z_-]{35}"  # Google API key
    r"|(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{10,}"  # Stripe
    r"|gh[pousr]_[A-Za-z0-9]{20,}"  # GitHub
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"  # GitLab
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"  # Slack
    r"|sq0[a-z]{3}-[A-Za-z0-9_-]{20,}"  # Square
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"  # SendGrid
    r")"
)
_EMAIL = re.compile(
    r"(?<![\w.%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"
)
_CARD = re.compile(r"(?<!\d)[2-6](?:[ -]?\d){12,18}(?!\d)")
_PHONE = re.compile(r"(?<![\w+])\+\d{1,3}(?:[ .-]?\(?\d{1,4}\)?){2,5}(?!\w)")
_KEY_VALUE = re.compile(
    r"(?i)(?P<key>[\w-]*(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key"
    r"|auth(?!or)|session|sessid|csrf|xsrf|jwt|credential|signature)[\w-]*)"
    r"(?P<sep>[\"']?\s*[=:]\s*[\"']?)"
    r"(?P<value>[^\s\"'&;,<>]+)"
)
_URL = re.compile(r"\bhttps?://[^\s\"'<>`]+")
_TOKEN_CHARS = re.compile(r"[A-Za-z0-9_-]+")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def is_slug(value: str) -> bool:
    """Readable words joined by - or _, optionally with numbers: 'historical-fiction_4'.

    Every part is all letters or all digits, and at least two parts are words of three or
    more letters. Random tokens mix letters and digits inside one part, so they fail this.
    """
    parts = [p for p in re.split(r"[-_]", value) if p]
    if not parts or not all(p.isalpha() or p.isdigit() for p in parts):
        return False
    return sum(1 for p in parts if p.isalpha() and len(p) >= 3) >= 2


def looks_like_token(value: str, min_len: int = 20) -> bool:
    """A long, random-looking string of letters and digits (likely an id or secret)."""
    if len(value) < min_len or not _TOKEN_CHARS.fullmatch(value) or is_slug(value):
        return False
    if not (re.search(r"[A-Za-z]", value) and re.search(r"\d", value)):
        return False
    return shannon_entropy(value) >= 3.5


def _sub_card(m: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", m.group(0))
    if 13 <= len(digits) <= 19 and _luhn_ok(digits):
        return mask("card")
    return m.group(0)


def _sub_phone(m: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", m.group(0))
    return mask("phone") if 8 <= len(digits) <= 15 else m.group(0)


def _sub_key_value(m: re.Match[str]) -> str:
    value = m.group("value")
    if value.startswith("["):
        return m.group(0)
    return f"{m.group('key')}{m.group('sep')}{mask('value')}"


def mask_text(text: str, _depth: int = 0) -> str:
    """Mask secret-looking content anywhere in free text."""
    if not text or not isinstance(text, str):
        return text
    out = _PRIVATE_KEY.sub(mask("private_key"), text)
    if _depth < 3:
        out = _URL.sub(lambda m: mask_url(m.group(0), _depth + 1), out)
    out = _JWT.sub(mask("jwt"), out)
    out = _AUTH_SCHEME.sub(lambda m: f"{m.group(1)}{m.group(2)}{mask('token')}", out)
    out = _KNOWN_KEYS.sub(mask("api_key"), out)
    out = _EMAIL.sub(mask("email"), out)
    out = _CARD.sub(_sub_card, out)
    out = _PHONE.sub(_sub_phone, out)
    out = _KEY_VALUE.sub(_sub_key_value, out)
    return out


# ---------------------------------------------------------------------------
# URLs
# ---------------------------------------------------------------------------


def _mask_path_segment(segment: str) -> str:
    raw = unquote(segment)
    if is_masked(raw):
        return segment
    if _UUID.fullmatch(raw):
        return mask("uuid")
    if looks_like_token(raw):
        return mask("token")
    masked = mask_text(raw, _depth=3)
    return segment if masked == raw else masked


def _mask_query(query: str, depth: int) -> str:
    if not query:
        return query
    pairs = parse_qsl(query, keep_blank_values=True)
    if not pairs:
        return mask_text(query, depth)
    out: list[tuple[str, str]] = []
    for name, value in pairs:
        safe_name = mask_text(name, 3)
        if not value or is_masked(value):
            out.append((safe_name, value))
        elif is_sensitive_name(name):
            out.append((safe_name, mask("value")))
        elif looks_like_token(value, min_len=16):
            out.append((safe_name, mask("token")))
        else:
            out.append((safe_name, mask_text(value, depth)))
    return "&".join(f"{quote(k, safe='[]:')}={quote(v, safe='[]:/')}" for k, v in out)


def mask_url(url: str, _depth: int = 0) -> str:
    """Mask credentials, sensitive query values, tokens in the path and fragment."""
    if not url or not isinstance(url, str):
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return mask_text(url, max(_depth, 3))
    netloc = parts.netloc
    if "@" in netloc:
        netloc = f"{mask('credentials')}@{netloc.rsplit('@', 1)[1]}"
    path = "/".join(_mask_path_segment(s) if s else s for s in parts.path.split("/"))
    query = _mask_query(parts.query, _depth + 1)
    fragment = parts.fragment
    if fragment:
        fragment = _mask_query(fragment, _depth + 1) if "=" in fragment else mask_text(fragment, 3)
    return urlunsplit((parts.scheme, netloc, path, query, fragment))


# ---------------------------------------------------------------------------
# Headers and cookies
# ---------------------------------------------------------------------------

_URL_HEADERS = frozenset({"location", "referer", "origin", "content-location", "refresh"})


def mask_cookie_header(value: str) -> str:
    """'a=1; b=2' -> 'a=[MASKED:cookie]; b=[MASKED:cookie]' (names kept)."""
    parts = []
    for item in value.split(";"):
        item = item.strip()
        if not item:
            continue
        name = item.split("=", 1)[0].strip()
        parts.append(f"{mask_text(name, 3)}={mask('cookie')}")
    return "; ".join(parts)


def mask_set_cookie(value: str) -> str:
    """Mask the value of each Set-Cookie line, keep the name and attributes."""
    lines = []
    for line in value.splitlines():
        line = line.strip()
        if not line:
            continue
        first, *attrs = line.split(";")
        name = first.split("=", 1)[0].strip()
        kept = [f"{mask_text(name, 3)}={mask('cookie')}"]
        kept += [mask_text(a.strip(), 3) for a in attrs if a.strip()]
        lines.append("; ".join(kept))
    return "\n".join(lines)


def mask_header_value(name: str, value: str) -> str:
    low = name.lower()
    if low == "cookie":
        return mask_cookie_header(value)
    if low == "set-cookie":
        return mask_set_cookie(value)
    if low in ("authorization", "proxy-authorization"):
        # Keep the scheme (Bearer, Basic ...): it shows how the API authenticates.
        scheme = value.strip().split(" ", 1)[0]
        if " " in value.strip() and re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{1,20}", scheme):
            return f"{scheme} {mask('token')}"
        return mask("header")
    if low in _URL_HEADERS:
        return mask_text(mask_url(value) if value.startswith(("http", "/")) else value)
    if is_sensitive_name(low):
        return mask("header")
    return mask_text(value)


def mask_headers(headers: dict[str, Any]) -> dict[str, Any]:
    return {mask_text(str(k), 3): mask_header_value(str(k), str(v)) for k, v in headers.items()}


# ---------------------------------------------------------------------------
# Structured data
# ---------------------------------------------------------------------------

_HEADER_KEYS = frozenset({"headers", "request_headers", "response_headers"})


def mask_json_body(obj: Any) -> Any:
    """Mask a parsed JSON body by key name and value shape (keys kept)."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            key = mask_text(str(k), 3)
            if (
                is_sensitive_name(str(k))
                and not isinstance(v, dict | list | bool)
                and v is not None
            ):
                out[key] = mask("value")
            else:
                out[key] = mask_json_body(v)
        return out
    if isinstance(obj, list):
        return [mask_json_body(v) for v in obj]
    if isinstance(obj, str):
        return mask_text(obj)
    return obj


def _mask_scalar_string(value: str) -> str:
    if value in TYPE_VOCAB or is_masked(value):
        return value
    if value.startswith(("http://", "https://")) and " " not in value:
        return mask_url(value)
    return mask_text(value)


def mask_data(obj: Any, _key: str | None = None) -> Any:
    """Generic last line of defence, applied by storage to every stored structure."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            key = mask_text(str(k), 3)
            if str(k).lower() in _HEADER_KEYS and isinstance(v, dict):
                out[key] = mask_headers(v)
            elif (
                _GENERIC_SECRET_KEY.search(str(k).lower())
                and isinstance(v, str | int | float)
                and not isinstance(v, bool)
                and v not in TYPE_VOCAB
                and not (isinstance(v, str) and is_masked(v))
            ):
                out[key] = mask("value")
            else:
                out[key] = mask_data(v, str(k))
        return out
    if isinstance(obj, list | tuple):
        return [mask_data(v, _key) for v in obj]
    if isinstance(obj, str):
        return _mask_scalar_string(obj)
    if isinstance(obj, int) and not isinstance(obj, bool):
        return obj if mask_text(str(obj)) == str(obj) else mask("value")
    return obj


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------


class MaskingFormatter(logging.Formatter):
    """Masks every formatted log line, including exception tracebacks."""

    def format(self, record: logging.LogRecord) -> str:
        return mask_text(super().format(record))
