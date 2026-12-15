"""Web helpers that need no browser."""

from __future__ import annotations

from rea.web.guard import detect_block
from rea.web.robots import parse_robots
from rea.web.shapes import form_fields_shape, json_shape
from rea.web.urls import normalise_page_url, same_site, site_of, skip_reason


def test_site_of() -> None:
    assert site_of("www.example.com") == "example.com"
    assert site_of("shop.example.co.uk") == "example.co.uk"
    assert site_of("127.0.0.1") == "127.0.0.1"
    assert site_of("localhost") == "localhost"
    assert site_of("demo.test") == "demo.test"


def test_same_site() -> None:
    assert same_site("https://www.example.com/a", "https://api.example.com/b")
    assert not same_site("https://example.com/", "https://example.org/")
    assert not same_site("http://127.0.0.1:8000/", "http://localhost:8000/")


def test_normalise_page_url() -> None:
    assert normalise_page_url("HTTP://Example.com:80/a#frag") == "http://example.com/a"
    assert normalise_page_url("https://example.com") == "https://example.com/"
    assert normalise_page_url("http://127.0.0.1:8765/x?b=2") == "http://127.0.0.1:8765/x?b=2"


def test_skip_reason() -> None:
    start = "https://example.com/"
    assert skip_reason("https://example.com/about", start) is None
    assert skip_reason("https://www.example.com/blog", start) is None
    assert skip_reason("mailto:a@example.com", start) == "not http(s)"
    assert skip_reason("https://other.org/", start) == "other site"
    assert skip_reason("https://example.com/files/report.pdf", start) == "not a page (file type)"
    for action in [
        "/logout",
        "/account/sign-out",
        "/cart/add?id=1",
        "/item/5/delete",
        "/newsletter/unsubscribe?u=1",
    ]:
        assert skip_reason(f"https://example.com{action}", start), action
    for page in ["/products", "/blog/deleted-scenes-review", "/likely-story"]:
        # Words inside other words are not actions.
        assert skip_reason(f"https://example.com{page}", start) is None, page


def test_robots_rules() -> None:
    rules = parse_robots(
        "https://x.test/robots.txt", 200, "User-agent: *\nDisallow: /private/\nCrawl-delay: 2\n"
    )
    assert rules.allowed("https://x.test/about")
    assert not rules.allowed("https://x.test/private/admin")
    assert rules.crawl_delay() == 2.0

    specific = parse_robots(
        "https://x.test/robots.txt",
        200,
        "User-agent: rea\nDisallow: /\n\nUser-agent: *\nAllow: /\n",
    )
    assert not specific.allowed("https://x.test/about")


def test_robots_missing_or_broken() -> None:
    assert parse_robots("u", 404, None).allowed("https://x.test/anything")
    assert not parse_robots("u", 503, None).allowed("https://x.test/anything")
    assert not parse_robots("u", None, None, error="DNS failure").allowed("https://x.test/")


def test_detect_block() -> None:
    assert detect_block(200, {}, "Home", "<html></html>") is None
    assert detect_block(404, {}, "Not found", "") is None
    assert detect_block(403, {"cf-mitigated": "challenge"}, "Just a moment...", "")
    assert detect_block(429, {}, "", "")
    assert detect_block(503, {}, "Just a moment...", "")
    assert detect_block(200, {}, "Verify you are human", '<div class="g-recaptcha">')
    # A page that merely embeds reCAPTCHA in a form is not a block.
    assert detect_block(200, {}, "Contact", '<div class="g-recaptcha">') is None


def test_json_shape() -> None:
    body = {
        "id": 1,
        "price": 9.5,
        "ok": True,
        "note": None,
        "user": {"email": "a@b.example", "tags": ["x", "y"]},
        "items": [{"id": 1, "v": 1}, {"id": 2, "v": 2.5, "extra": "z"}],
        "empty": [],
    }
    assert json_shape(body) == {
        "id": "integer",
        "price": "number",
        "ok": "boolean",
        "note": "null",
        "user": {"email": "string", "tags": ["string"]},
        "items": [{"id": "integer", "v": "number", "extra": "string"}],
        "empty": [],
    }


def test_json_shape_masks_keys_that_are_personal_data() -> None:
    shape = json_shape({"jane.doe.fake@example.com": {"score": 1}})
    assert list(shape) == ["[MASKED:email]"]


def test_form_fields_shape() -> None:
    assert form_fields_shape("user=bob&password=hunter2") == {
        "user": "string",
        "password": "string",
    }


def test_page_key_treats_index_pages_as_their_folder() -> None:
    """Regression (books.toscrape.com): / and /index.html were both loaded."""
    from rea.web.urls import page_key

    assert page_key("https://x.test/") == page_key("https://x.test/index.html")
    assert page_key("https://x.test/a/") == page_key("https://x.test/a/INDEX.HTM")
    assert page_key("https://x.test/a/") == page_key("https://x.test/a/index.php")
    assert page_key("https://x.test/a/index.html?page=2") != page_key("https://x.test/a/")
    assert page_key("https://x.test/indexes.html") != page_key("https://x.test/")
