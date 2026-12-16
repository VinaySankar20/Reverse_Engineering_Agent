"""Check the agent's answer against what its tools actually returned.

Checks, from most to least serious:
* invented:    an id that does not exist in this scan at all
* not_looked_up: an id that exists but no tool showed it in this conversation
* uncited:     a factual-sounding answer with no citations
* unhedged_guess: a sentence citing a "guess" finding without saying it is uncertain

The checker can only catch wrong *ids* and missing hedges. It cannot prove each
sentence is true; that is measured separately by the live evaluation.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from rea.agent.tools import ID_PATTERN

HEDGES = re.compile(
    r"\b(guess(?:ed|es)?|likely|probabl[ey]|possibl[ey]|perhaps|may|might|could|seems?|"
    r"appears?|suggests?|unconfirmed|not confirmed|inferred|uncertain|unclear|assum\w*|"
    r"not (?:directly )?(?:seen|observed|visible)|no direct evidence)\b",
    re.IGNORECASE,
)
NO_ANSWER = re.compile(
    r"\b(i (?:do not|don't) know|not (?:in|part of) (?:the|this) scan|no (?:evidence|data|"
    r"information)|could not (?:find|determine)|cannot (?:tell|determine|see)|"
    r"was not (?:seen|found|collected)|unknown)\b",
    re.IGNORECASE,
)
# A sentence that says something was NOT found does not assert the guesses it cites.
NEGATIVE = re.compile(
    r"\b(?:did not|didn't|does not|doesn't|no|not|none|without)\b"
    r"[^.]{0,40}\b(?:find|found|see|seen|show|use|uses|evidence|findings?)\b",
    re.IGNORECASE,
)
_SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")
# Something in square brackets that looks like a citation but is not a real id:
# "[0]", "[1, 2]", "[googleapis.com]", "[source]". Bracketed phrases with spaces are prose.
_BRACKETED = re.compile(r"\[([^\[\]\n]{1,60})\]")
_CITATION_LIKE = re.compile(r"^(?:\d+(?:\s*,\s*\d+)*|\S+)$")
SHORT_ANSWER = 140  # "I don't know" answers this short need no citation


@dataclass
class CitationReport:
    cited: list[str] = field(default_factory=list)
    valid: list[str] = field(default_factory=list)
    invented: list[str] = field(default_factory=list)
    not_looked_up: list[str] = field(default_factory=list)
    unhedged_guesses: list[str] = field(default_factory=list)  # sentences
    malformed: list[str] = field(default_factory=list)  # e.g. "[0]", "[googleapis.com]"
    uncited: bool = False

    @property
    def ok(self) -> bool:
        return not (
            self.invented
            or self.not_looked_up
            or self.unhedged_guesses
            or self.uncited
            or self.malformed
        )

    def problems(self) -> list[str]:
        out = []
        if self.invented:
            out.append(f"These ids do not exist in this scan: {', '.join(self.invented)}.")
        if self.not_looked_up:
            out.append(
                f"These ids were not returned by any tool in this conversation: "
                f"{', '.join(self.not_looked_up)}. Look them up before citing them."
            )
        if self.malformed:
            out.append(
                f"These are not real citations: {', '.join(self.malformed)}. Cite only ids "
                "exactly as tools returned them (fnd_... or ev_...), or nothing."
            )
        if self.uncited:
            out.append("The answer states facts but cites no finding or evidence ids.")
        for s in self.unhedged_guesses:
            out.append(f"This sentence presents a guess as fact: {s!r}. Say it is a guess.")
        return out

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "cited": self.cited,
            "invented": self.invented,
            "not_looked_up": self.not_looked_up,
            "uncited": self.uncited,
            "malformed": self.malformed,
            "unhedged_guesses": self.unhedged_guesses,
        }


def check_answer(
    answer: str,
    seen_ids: set[str],
    exists: Callable[[str], bool],
    label_of: Callable[[str], str | None],
    title_of: Callable[[str], str | None] | None = None,
) -> CitationReport:
    """exists(id): is the id in this scan. label_of(id): confidence label of a finding id.
    title_of(id), if given, lets a following sentence hedge a guess by name."""
    report = CitationReport()
    report.cited = list(dict.fromkeys(ID_PATTERN.findall(answer)))
    for cid in report.cited:
        if not exists(cid):
            report.invented.append(cid)
        elif cid not in seen_ids:
            report.not_looked_up.append(cid)
        else:
            report.valid.append(cid)

    text = answer.strip()
    for m in _BRACKETED.finditer(text):
        inner = m.group(1).strip()
        if text[m.end() : m.end() + 1] == "(":
            continue  # Markdown link text, e.g. "[confirmed](fnd_...)": the id is in the link
        if not ID_PATTERN.fullmatch(inner) and _CITATION_LIKE.match(inner):
            report.malformed.append(m.group(0))
    report.malformed = list(dict.fromkeys(report.malformed))
    honest_short = bool(NO_ANSWER.search(text)) and len(text) <= SHORT_ANSWER
    if not report.cited and len(text) > 60 and not honest_short:
        report.uncited = True

    sentences = [s for s in _SENTENCE.split(text) if s.strip()]
    for i, sentence in enumerate(sentences):
        guess_ids = [
            g
            for g in ID_PATTERN.findall(sentence)
            if g.startswith("fnd_") and label_of(g) == "guess"
        ]
        if not guess_ids:
            continue
        hedged = bool(
            HEDGES.search(sentence) or NO_ANSWER.search(sentence) or NEGATIVE.search(sentence)
        )
        # A citation placed after the full stop belongs to the sentence before it.
        if not hedged and sentence.lstrip().startswith("[") and i > 0:
            hedged = bool(HEDGES.search(sentences[i - 1]))
        # "...and PHP [fnd_x]. The PHP detection is a guess." hedges it in the next sentence.
        if not hedged and title_of and i + 1 < len(sentences):
            nxt = sentences[i + 1]
            hedged = bool(HEDGES.search(nxt)) and all(
                (t := title_of(g)) and t.lower() in nxt.lower() for g in guess_ids
            )
        if not hedged:
            report.unhedged_guesses.append(sentence.strip()[:200])
    return report


def correction_message(report: CitationReport) -> str:
    """What the agent is told when its answer fails the check (it may retry once)."""
    lines = ["Your answer did not pass the evidence check:"]
    lines += [f"- {p}" for p in report.problems()]
    lines.append(
        "Rewrite the answer. Cite only ids that tools returned in this conversation, "
        "keep each finding's confidence label, and say 'I don't know' where the scan has "
        "no evidence."
    )
    return "\n".join(lines)
