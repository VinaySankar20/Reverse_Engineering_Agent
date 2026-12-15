from __future__ import annotations

import logging

import pytest

from fake_secrets import (
    ALL_SECRETS,
    FAKE_API_PARAM,
    FAKE_AWS_KEY,
    FAKE_BEARER,
    FAKE_CARD,
    FAKE_COOKIE_VALUE,
    FAKE_EMAIL,
    FAKE_GOOGLE_KEY,
    FAKE_JWT,
    FAKE_PASSWORD,
    FAKE_PHONE,
    FAKE_STRIPE_KEY,
    leaked_secrets,
)
from rea.core.masking import (
    MaskingFormatter,
    is_sensitive_name,
    mask_data,
    mask_headers,
    mask_json_body,
    mask_set_cookie,
    mask_text,
    mask_url,
)


@pytest.mark.parametrize(
    "secret",
    [FAKE_JWT, FAKE_STRIPE_KEY, FAKE_AWS_KEY, FAKE_GOOGLE_KEY, FAKE_EMAIL, FAKE_CARD, FAKE_PHONE],
)
def test_shapes_masked_in_free_text(secret: str) -> None:
    out = mask_text(f"something before {secret} and after")
    assert secret not in out
    assert "[MASKED:" in out
    assert out.startswith("something before ")


def test_bearer_and_key_value_masked() -> None:
    out = mask_text(f"Authorization: Bearer {FAKE_BEARER}; password={FAKE_PASSWORD}")
    assert not leaked_secrets(out)
    out = mask_text(f'{{"password": "{FAKE_PASSWORD}", "user": "bob"}}')
    assert FAKE_PASSWORD not in out
    assert '"user": "bob"' in out


def test_private_key_block() -> None:
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEFAKE\nabc\n-----END RSA PRIVATE KEY-----"
    assert "MIIEFAKE" not in mask_text(f"key: {pem}")


def test_ordinary_text_untouched() -> None:
    for text in [
        "jQuery v3.6.0 loaded from /static/js/jquery-3.6.0.min.js",
        "https://unpkg.com/react@18.2.0/umd/react.production.min.js",
        "Content-Type: application/json; charset=utf-8",
        "Built at 1700000000000",
        "Version 2024.1.15",
    ]:
        assert mask_text(text) == text, text


def test_masking_is_idempotent() -> None:
    text = f"Bearer {FAKE_BEARER} {FAKE_EMAIL} https://x.test/?token={FAKE_API_PARAM}"
    once = mask_text(text)
    assert mask_text(once) == once


def test_url_query_and_credentials() -> None:
    url = (
        f"https://user:{FAKE_PASSWORD}@api.example.test/v1/items?api_key={FAKE_API_PARAM}"
        f"&page=2&email={FAKE_EMAIL}&q=shoes"
    )
    out = mask_url(url)
    assert not leaked_secrets(out)
    assert "page=2" in out and "q=shoes" in out
    assert "api.example.test/v1/items" in out


def test_url_path_tokens_and_fragment() -> None:
    out = mask_url(f"https://x.test/reset/{FAKE_JWT}/confirm#access_token={FAKE_BEARER}&x=1")
    assert not leaked_secrets(out)
    assert "/reset/" in out and "/confirm" in out
    out = mask_url("https://x.test/users/550e8400-e29b-41d4-a716-446655440000/orders/42")
    assert out == "https://x.test/users/[MASKED:uuid]/orders/42"


def test_url_keeps_static_asset_paths() -> None:
    for url in [
        "https://cdn.example.test/js/jquery-3.6.0.min.js?v=3.6.0",
        "https://x.test/static/js/main.4f2a9c1b.chunk.js",
        "https://x.test/api/users/123",
    ]:
        assert mask_url(url) == url, url


def test_headers() -> None:
    headers = {
        "Authorization": f"Bearer {FAKE_BEARER}",
        "Cookie": f"sid={FAKE_COOKIE_VALUE}; theme=dark",
        "X-Api-Key": FAKE_API_PARAM,
        "Content-Type": "application/json",
        "Server": "nginx/1.25.3",
        "Referer": f"https://x.test/?token={FAKE_API_PARAM}",
        "Access-Control-Allow-Origin": "*",
    }
    out = mask_headers(headers)
    assert not leaked_secrets(str(out))
    assert out["Cookie"] == "sid=[MASKED:cookie]; theme=[MASKED:cookie]"
    assert out["Authorization"] == "Bearer [MASKED:token]"
    assert mask_headers({"Authorization": FAKE_BEARER})["Authorization"] == "[MASKED:header]"
    assert out["Server"] == "nginx/1.25.3"
    assert out["Content-Type"] == "application/json"
    assert out["Access-Control-Allow-Origin"] == "*"


def test_set_cookie_keeps_name_and_attributes() -> None:
    raw = (
        f"session_id={FAKE_COOKIE_VALUE}; Path=/; HttpOnly; Secure; SameSite=Lax\n"
        "theme=dark; Max-Age=3600"
    )
    out = mask_set_cookie(raw)
    assert FAKE_COOKIE_VALUE not in out
    assert (
        out.splitlines()[0] == "session_id=[MASKED:cookie]; Path=/; HttpOnly; Secure; SameSite=Lax"
    )
    assert "dark" not in out


def test_sensitive_names() -> None:
    for name in [
        "password",
        "userPassword",
        "api_key",
        "X-Auth-Token",
        "sessionid",
        "PHPSESSID",
        "csrf_token",
        "email",
        "card_number",
        "otp",
    ]:
        assert is_sensitive_name(name), name
    for name in ["page", "q", "lang", "monkey", "content-type", "id", "limit", "author"]:
        assert not is_sensitive_name(name), name


def test_json_body() -> None:
    body = {
        "user": {"email": FAKE_EMAIL, "name": "Bob", "password": FAKE_PASSWORD},
        "items": [{"id": 1, "note": f"call {FAKE_PHONE}"}],
        "token": FAKE_JWT,
        "active": True,
    }
    out = mask_json_body(body)
    assert not leaked_secrets(str(out))
    assert out["user"]["name"] == "Bob"
    assert out["items"][0]["id"] == 1
    assert out["active"] is True


def test_mask_data_keeps_json_shapes() -> None:
    shape = {"password": "string", "token": "string", "count": "integer", "tags": ["string"]}
    assert mask_data(shape) == shape


def test_mask_data_generic() -> None:
    data = {
        "url": f"https://x.test/cb?code=abc&state={FAKE_API_PARAM}",
        "headers": {"authorization": f"Basic {FAKE_BEARER}"},
        "client_secret": FAKE_PASSWORD,
        "notes": [f"mail me at {FAKE_EMAIL}"],
        "card": int(FAKE_CARD.replace(" ", "")),
        "cookie_name": "sid",
        "http_only": True,
    }
    out = mask_data(data)
    assert not leaked_secrets(str(out))
    assert out["cookie_name"] == "sid"
    assert out["http_only"] is True


def test_logging_formatter_masks() -> None:
    fmt = MaskingFormatter("%(message)s")
    record = logging.LogRecord(
        "rea",
        logging.INFO,
        __file__,
        1,
        "request to %s with %s",
        (f"https://x.test/?api_key={FAKE_API_PARAM}", f"Bearer {FAKE_BEARER}"),
        None,
    )
    assert not leaked_secrets(fmt.format(record))


def test_every_fake_secret_has_a_test_path() -> None:
    # Guard: if someone adds a fake secret, it must be masked by at least one helper.
    contexts = [
        lambda s: mask_text(s),
        lambda s: mask_url(f"https://x.test/?password={s}"),
        lambda s: mask_headers({"Cookie": f"a={s}"})["Cookie"],
    ]
    for name, secret in ALL_SECRETS.items():
        assert any(secret not in ctx(secret) for ctx in contexts), name


def test_readable_slugs_are_not_tokens() -> None:
    """Regression (books.toscrape.com): category slugs were masked as tokens."""
    from rea.core.masking import looks_like_token

    for slug in ["historical-fiction_4", "sequential-art_5", "womens-fiction_9-2024"]:
        assert not looks_like_token(slug), slug
        url = f"https://x.test/catalogue/category/books/{slug}/index.html"
        assert mask_url(url) == url
    for token in ["aB3dE6gH9jK2mN5pQ8xY7z", "f9c2e81b77d04a6aa3c5e1b2", "x7Kq-9vLm_2Rt8Wp4Zs6Ya"]:
        assert looks_like_token(token), token
