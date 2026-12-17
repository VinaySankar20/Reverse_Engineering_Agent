"""Fake secrets used across tests and (from milestone 2) the demo site.

None of these are real. Tests prove that none of them ever appears in the
database, logs or reports.
"""

FAKE_PASSWORD = "Hunter2-FAKE-pw-9931"
FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlLXVzZXIifQ.ZmFrZXNpZ25hdHVyZTEyMzQ1Ng"
# Built from pieces so secret scanners (e.g. GitHub push protection) do not flag them.
FAKE_STRIPE_KEY = "sk_" + "test_" + "FAKE51HxYz0000000000abcd"
FAKE_AWS_KEY = "AKIA" + "FAKEFAKEFAKE1234"
FAKE_GOOGLE_KEY = "AIza" + "FAKE" * 8 + "abc"
FAKE_BEARER = "FAKEbearerTOKEN1234567890abcdef"
FAKE_COOKIE_VALUE = "sessval-FAKE-7f3a9c"
FAKE_EMAIL = "jane.doe.fake@example.com"
FAKE_CARD = "4111 1111 1111 1111"
FAKE_PHONE = "+44 20 7946 0958"
FAKE_API_PARAM = "q9Zr7Lm2Xc8Vb4Nk"  # a value only identifiable by its parameter name

ALL_SECRETS = {
    "password": FAKE_PASSWORD,
    "jwt": FAKE_JWT,
    "stripe": FAKE_STRIPE_KEY,
    "aws": FAKE_AWS_KEY,
    "google": FAKE_GOOGLE_KEY,
    "bearer": FAKE_BEARER,
    "cookie": FAKE_COOKIE_VALUE,
    "email": FAKE_EMAIL,
    "card": FAKE_CARD,
    "card_digits": FAKE_CARD.replace(" ", ""),
    "phone": FAKE_PHONE,
    "api_param": FAKE_API_PARAM,
}


def leaked_secrets(blob: bytes | str) -> list[str]:
    """Names of fake secrets found in the blob (raw or URL-encoded)."""
    from urllib.parse import quote, quote_plus

    text = blob.decode("utf-8", errors="replace") if isinstance(blob, bytes) else blob
    found = []
    for name, value in ALL_SECRETS.items():
        variants = {value, quote(value, safe=""), quote_plus(value)}
        if any(v in text for v in variants):
            found.append(name)
    return found
