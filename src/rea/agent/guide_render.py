"""Write the rebuild guide as Markdown, HTML and JSON.

All text in the guide is treated as untrusted (it comes from the website or from the
model). HTML: everything is escaped first; only then are simple lists, **bold** and
citation links added. Markdown: angle brackets and table pipes are escaped, so a
Markdown viewer cannot be made to render HTML. Citation ids link to report.html in
the same folder.
"""

from __future__ import annotations

import json
import re
from html import escape
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup

from rea.agent.guide import Block, Guide
from rea.agent.tools import ID_PATTERN

TEMPLATES = Path(__file__).resolve().parents[1] / "report" / "templates"
_CITATION = re.compile(r"\[((?:fnd|ev)_[0-9a-f]{16})\]")
_BOLD = re.compile(r"\*\*([^*\n]{1,200})\*\*")


# -- Markdown --------------------------------------------------------------------------


def md_text(text: Any) -> str:
    return str(text).replace("<", "&lt;").replace(">", "&gt;")


def md_cell(text: Any) -> str:
    return md_text(text).replace("|", "\\|").replace("\n", " ")


def _md_block(b: Block) -> list[str]:
    out: list[str] = []
    if b.title:
        out.append(f"**{md_text(b.title)}**" + (" *(AI-written)*" if b.ai else ""))
        out.append("")
    if b.ai:
        tag = "Suggestion, not a finding (AI-written)" if b.suggestion else "AI-written"
        if not b.title:
            out += [f"*{tag}*", ""]
        elif b.suggestion:
            out += ["*Suggestion, not a finding.*", ""]
    if b.kind == "table":
        cols, rows = b.content["columns"], b.content["rows"]
        out.append("| " + " | ".join(md_cell(c) for c in cols) + " |")
        out.append("|" + "---|" * len(cols))
        out += ["| " + " | ".join(md_cell(c) for c in r) + " |" for r in rows]
    elif b.kind == "list":
        out += [f"- {md_text(i)}" for i in b.content]
    elif b.kind == "note":
        out.append(f"> {md_text(b.content)}")
    elif b.kind == "warning":
        out.append(f"> **Warning:** {md_text(b.content)}")
    else:
        out.append(md_text(b.content))
    out.append("")
    return out


def to_markdown(g: Guide) -> str:
    lines = [
        f"# Rebuild guide: {md_text(g.target)}",
        "",
        f"Scan `{g.scan_id}` · {g.generator} · model {g.model or 'none (facts only)'} · "
        f"{g.generated_at[:19].replace('T', ' ')} UTC",
        "",
        f"> {md_text(g.notice)}",
        "",
    ]
    if g.stats.get("ai_passages"):
        s = g.stats
        lines += [
            f"AI passages: {s['ai_passages']}, passed the evidence check: {s['passed']}, "
            f"rewritten once: {s['retried']}, flagged: {s['failed']}.",
            "",
        ]
    for sec in g.sections:
        lines += [f"## {md_text(sec.title)}", "", f"*{md_text(sec.intro)}*", ""]
        for b in sec.blocks:
            lines += _md_block(b)
    return "\n".join(lines).rstrip() + "\n"


# -- HTML ------------------------------------------------------------------------------


def html_text(text: Any) -> Markup:
    """Escape, then add only safe formatting: lists, bold and citation links."""
    safe = escape(str(text), quote=True)
    safe = _BOLD.sub(r"<strong>\1</strong>", safe)
    safe = _CITATION.sub(
        lambda m: (
            f'<a class="cite" href="report.html#{"f" if m[1].startswith("fnd_") else "ev"}'
            f'-{m[1]}">[{m[1]}]</a>'
        ),
        safe,
    )
    out, items = [], []
    for line in safe.split("\n"):
        stripped = line.strip()
        if re.match(r"^(?:[-*•]|\d+[.)])\s+", stripped):
            items.append(re.sub(r"^(?:[-*•]|\d+[.)])\s+", "", stripped))
            continue
        if items:
            out.append("<ul>" + "".join(f"<li>{i}</li>" for i in items) + "</ul>")
            items = []
        if stripped:
            out.append(f"<p>{stripped}</p>")
    if items:
        out.append("<ul>" + "".join(f"<li>{i}</li>" for i in items) + "</ul>")
    if len(out) == 1 and out[0].startswith("<p>"):
        out = [out[0][3:-4]]  # a single line (table cell, list item) needs no paragraph
    return Markup("".join(out))


def to_html(g: Guide) -> str:
    env = Environment(
        loader=FileSystemLoader(TEMPLATES),
        autoescape=select_autoescape(["html", "j2"], default=True),
    )
    env.filters["rich"] = html_text
    return env.get_template("guide.html.j2").render(g=g)


# -- files -----------------------------------------------------------------------------


def write_guide(g: Guide, out_dir: Path) -> dict[str, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "markdown": out_dir / "rebuild-guide.md",
        "html": out_dir / "rebuild-guide.html",
        "json": out_dir / "rebuild-guide.json",
    }
    paths["markdown"].write_text(to_markdown(g), encoding="utf-8")
    paths["html"].write_text(to_html(g), encoding="utf-8")
    paths["json"].write_text(
        json.dumps(g.as_dict(), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return paths


def cited_ids(g: Guide) -> set[str]:
    blob = json.dumps(g.as_dict(), ensure_ascii=False)
    return set(ID_PATTERN.findall(blob))
