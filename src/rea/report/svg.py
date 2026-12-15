"""Architecture diagram as inline SVG. No scripts; every piece of text is escaped.

Layout (left to right):  third-party services | visitor's browser | first-party side

Styles by confidence label, so confirmed and guessed parts never look alike:
  confirmed  solid green border and arrow
  likely     solid amber border and arrow
  guess      dashed grey border and arrow, and the word "(guess)" in the box
"""

from __future__ import annotations

from dataclasses import dataclass
from html import escape
from typing import Any

STYLE = {
    "confirmed": {"stroke": "#1f7a4a", "fill": "#e9f6ee", "dash": "", "width": 2.2},
    "likely": {"stroke": "#a26b00", "fill": "#fdf4e2", "dash": "", "width": 1.8},
    "guess": {"stroke": "#7a7a7a", "fill": "#f3f3f3", "dash": "7 5", "width": 1.6},
}
MARK = {"confirmed": "✓", "likely": "~", "guess": "?"}

COL_X = {"third_party": 20, "browser": 340, "first_party": 660}
COL_W = {"third_party": 250, "browser": 250, "first_party": 290}
FIRST_PARTY_ORDER = ["api", "edge", "server", "app", "runtime", "data", "hosting"]
LINE_H = 17
HEADER_H = 40
GAP = 34
TOP = 50
MAX_MEMBERS = 7


@dataclass
class Box:
    id: str
    x: float
    y: float
    w: float
    h: float
    label: str

    @property
    def left(self) -> tuple[float, float]:
        return self.x, self.y + self.h / 2

    @property
    def right(self) -> tuple[float, float]:
        return self.x + self.w, self.y + self.h / 2

    @property
    def top(self) -> tuple[float, float]:
        return self.x + self.w / 2, self.y

    @property
    def bottom(self) -> tuple[float, float]:
        return self.x + self.w / 2, self.y + self.h


def _t(value: Any, limit: int = 38) -> str:
    text = str(value)
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return escape(text, quote=True)


def _member_lines(node: dict[str, Any]) -> list[str]:
    members = node.get("members") or []
    lines = []
    for m in members[:MAX_MEMBERS]:
        version = f" {m['version']}" if m.get("version") else ""
        lines.append(f"{MARK.get(m['label'], '?')} {m['title']}{version}")
    if len(members) > MAX_MEMBERS:
        lines.append(f"… and {len(members) - MAX_MEMBERS} more")
    if not members and node.get("layer") == "browser":
        lines.append("(no client-side libraries detected)")
    return lines


def _column(node: dict[str, Any]) -> str:
    layer = node.get("layer")
    if layer == "browser":
        return "browser"
    if layer == "third_party":
        return "third_party"
    return "first_party"


def render_architecture(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> str:
    """nodes: architecture findings (id, title, label, score, layer, members, finding_id).
    edges: {source, target, label, reason}. Returns an <svg> string."""
    if not nodes:
        return ""
    columns: dict[str, list[dict[str, Any]]] = {"third_party": [], "browser": [], "first_party": []}
    for n in nodes:
        columns[_column(n)].append(n)
    columns["first_party"].sort(
        key=lambda n: FIRST_PARTY_ORDER.index(n["layer"]) if n["layer"] in FIRST_PARTY_ORDER else 99
    )

    boxes: dict[str, Box] = {}
    heights = {}
    for col, items in columns.items():
        y = TOP
        for n in items:
            h = HEADER_H + LINE_H * max(1, len(_member_lines(n))) + 8
            boxes[n["id"]] = Box(n["id"], COL_X[col], y, COL_W[col], h, n["label"])
            y += h + GAP
        heights[col] = y
    height = max(heights.values()) + 80
    width = COL_X["first_party"] + COL_W["first_party"] + 70

    out: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="100%" role="img" aria-label="Likely architecture diagram" '
        f'font-family="Segoe UI, Arial, sans-serif" font-size="13">',
        "<defs>",
    ]
    for label, st in STYLE.items():
        out.append(
            f'<marker id="arrow-{label}" viewBox="0 0 10 10" refX="9" refY="5" '
            f'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            f'<path d="M0,0 L10,5 L0,10 z" fill="{st["stroke"]}"/></marker>'
        )
    out.append("</defs>")
    for col, title in (
        ("third_party", "Third-party services"),
        ("browser", "Visitor's browser"),
        ("first_party", "The site's own servers"),
    ):
        out.append(
            f'<text x="{COL_X[col]}" y="28" font-weight="700" font-size="14" fill="#333">'
            f"{_t(title)}</text>"
        )

    # Edges first, so boxes are drawn on top.
    for e in edges:
        a, b = boxes.get(e["source"]), boxes.get(e["target"])
        if not a or not b:
            continue
        st = STYLE.get(e["label"], STYLE["guess"])
        if a.x < b.x:
            (x1, y1), (x2, y2) = a.right, b.left
            d = f"M{x1},{y1} C{x1 + 50},{y1} {x2 - 50},{y2} {x2},{y2}"
        elif a.x > b.x:
            (x1, y1), (x2, y2) = a.left, b.right
            d = f"M{x1},{y1} C{x1 - 50},{y1} {x2 + 50},{y2} {x2},{y2}"
        elif b.y > a.y + a.h and _adjacent(a, b, boxes):
            (x1, y1), (x2, y2) = a.bottom, b.top
            d = f"M{x1},{y1} L{x2},{y2}"
        else:  # same column, not adjacent: route around the right side
            (x1, y1), (x2, y2) = a.right, b.right
            bulge = max(x1, x2) + 45
            d = f"M{x1},{y1} C{bulge},{y1} {bulge},{y2} {x2},{y2}"
        dash = f' stroke-dasharray="{st["dash"]}"' if st["dash"] else ""
        out.append(
            f'<path d="{d}" fill="none" stroke="{st["stroke"]}" stroke-width="{st["width"]}"'
            f'{dash} marker-end="url(#arrow-{_t(e["label"], 12)})">'
            f"<title>{_t(e.get('reason', ''), 300)}</title></path>"
        )

    for n in nodes:
        b = boxes[n["id"]]
        st = STYLE.get(n["label"], STYLE["guess"])
        dash = f' stroke-dasharray="{st["dash"]}"' if st["dash"] else ""
        italic = ' font-style="italic"' if n["label"] == "guess" else ""
        out.append(f'<g id="arch-{_t(n["id"], 60)}">')
        out.append(
            f'<rect x="{b.x}" y="{b.y}" width="{b.w}" height="{b.h}" rx="8" fill="{st["fill"]}" '
            f'stroke="{st["stroke"]}" stroke-width="{st["width"]}"{dash}>'
            f"<title>{_t(n.get('reason', ''), 300)}</title></rect>"
        )
        tag = f"{n['label']} {n['score']}"
        out.append(
            f'<text x="{b.x + 10}" y="{b.y + 18}" font-weight="700" fill="#222"{italic}>'
            f"{_t(n['title'], 34)}</text>"
        )
        out.append(
            f'<text x="{b.x + 10}" y="{b.y + 33}" font-size="11" fill="{st["stroke"]}"{italic}>'
            f"{_t('(' + tag + ')', 40)}</text>"
        )
        for i, line in enumerate(_member_lines(n)):
            out.append(
                f'<text x="{b.x + 14}" y="{b.y + HEADER_H + 10 + i * LINE_H}" fill="#333">'
                f"{_t(line, 40)}</text>"
            )
        out.append("</g>")

    ly = height - 50
    x = 20
    for label in ("confirmed", "likely", "guess"):
        st = STYLE[label]
        dash = f' stroke-dasharray="{st["dash"]}"' if st["dash"] else ""
        out.append(
            f'<line x1="{x}" y1="{ly}" x2="{x + 40}" y2="{ly}" stroke="{st["stroke"]}" '
            f'stroke-width="{st["width"] + 0.6}"{dash}/>'
            f'<text x="{x + 48}" y="{ly + 4}" fill="#333">{MARK[label]} {label}</text>'
        )
        x += 170
    out.append(
        f'<text x="20" y="{ly + 26}" fill="#555" font-size="12">'
        "Hover a box or arrow to see why. Server-side wiring is never visible from outside, "
        "so it is always a guess.</text>"
    )
    out.append("</svg>")
    return "\n".join(out)


def _adjacent(a: Box, b: Box, boxes: dict[str, Box]) -> bool:
    """True if no other box in the same column sits between a and b."""
    return not any(
        o.x == a.x and a.y + a.h <= o.y < b.y and o.id not in (a.id, b.id) for o in boxes.values()
    )
