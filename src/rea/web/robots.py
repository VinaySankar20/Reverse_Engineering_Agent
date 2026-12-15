"""robots.txt handling. Fetched once per origin, through the same browser."""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.robotparser import RobotFileParser

ROBOTS_AGENT = "rea"  # we match rules for "rea", falling back to "*"
MAX_CRAWL_DELAY = 30.0


@dataclass
class RobotsRules:
    url: str
    found: bool
    status: int | None
    parser: RobotFileParser | None = None
    disallow_lines: list[str] = field(default_factory=list)
    sitemaps: list[str] = field(default_factory=list)
    error: str | None = None

    def allowed(self, url: str) -> bool:
        if self.parser is None:
            return True  # no robots.txt (or unreadable): everything allowed
        return self.parser.can_fetch(ROBOTS_AGENT, url)

    def crawl_delay(self) -> float | None:
        if self.parser is None:
            return None
        value = self.parser.crawl_delay(ROBOTS_AGENT)
        return float(value) if value is not None else None


def parse_robots(url: str, status: int | None, text: str | None, error: str | None = None):
    """Build rules from a fetched robots.txt.

    As in RFC 9309: 4xx means "no rules" (allowed); 5xx or a network error
    means "assume everything is disallowed".
    """
    if error is not None or status is None or status >= 500:
        parser = RobotFileParser()
        parser.parse(["User-agent: *", "Disallow: /"])
        return RobotsRules(
            url,
            False,
            status,
            parser,
            ["Disallow: / (robots.txt unreachable)"],
            error=error or f"HTTP {status}",
        )
    if status >= 400 or text is None:
        return RobotsRules(url, False, status)
    parser = RobotFileParser()
    lines = text.splitlines()
    parser.parse(lines)
    disallow = [ln.strip() for ln in lines if ln.strip().lower().startswith("disallow")]
    sitemaps = list(parser.site_maps() or [])
    return RobotsRules(url, True, status, parser, disallow[:200], sitemaps[:50])
