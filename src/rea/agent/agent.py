"""The agent loop: question -> tool calls -> answer -> evidence check -> (one retry).

One Agent talks about one scan at a time and keeps a stored Conversation.

Each turn:
1. The model may call read-only tools (at most MAX_TOOL_CALLS per question).
2. Its final answer is checked by the citation checker. If the check fails,
   the model is told exactly what was wrong and may rewrite the answer once.
3. If the rewrite still fails, the answer is kept but shown with a warning.

Context: the 8k-token window holds the system prompt, the last few questions
and answers, and this turn's tool results. Older turns are reduced to a short
list of earlier questions; old tool results in a long turn are replaced by a
note that the tool can be called again.

Scan proposals (only when allow_scan_proposals is on, i.e. in `rea chat`): the
model can *propose* a scan with the propose_scan tool. It never runs anything;
the chat asks the person to confirm. See ScanProposal.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from rea.agent.citations import CitationReport, check_answer, correction_message
from rea.agent.llm import ChatMessage, LLMClient, ToolCall, ToolSpec
from rea.agent.prompts import system_prompt
from rea.agent.tools import ID_PATTERN, ScanTools, wrap_result
from rea.core.logs import get_logger
from rea.core.masking import mask_url
from rea.core.models import Conversation, ConversationMessage
from rea.scan_runner import DEFAULT_MAX_PAGES, BadScanUrlError, check_scan_url
from rea.storage import Store

log = get_logger("agent")

MAX_TOOL_CALLS = 6  # per question
MAX_ROUNDS = 8  # model replies per question, including the one retry
KEEP_TURNS = 3  # earlier question/answer pairs kept word for word
ANSWER_RESERVE = 1200  # tokens kept free for the answer
CHARS_PER_TOKEN = 3.2  # rough estimate, slightly pessimistic

PROPOSE_SCAN = ToolSpec(
    "propose_scan",
    "Propose scanning a website (for example when the user asks you to scan or analyse a "
    "site). Nothing runs until the user types yes. Use the exact address the user gave.",
    {
        "type": "object",
        "properties": {"url": {"type": "string"}, "reason": {"type": "string"}},
        "required": ["url"],
    },
)
_URL_OR_HOST = re.compile(
    r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,}|localhost|\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE
)


@dataclass
class ScanProposal:
    url: str
    reason: str
    max_pages: int = DEFAULT_MAX_PAGES
    typed_by_user: bool = True  # False: the address did not come from the person
    seen_in_scan: bool = False  # True: the address appears in collected website content

    @property
    def warning(self) -> str | None:
        if self.typed_by_user:
            return None
        where = (
            " It appears in the scanned website's content, which may be trying to steer the agent."
            if self.seen_in_scan
            else ""
        )
        return f"You did not type this address yourself.{where} Only say yes if you meant it."


@dataclass
class AgentTurn:
    question: str
    answer: str
    report: CitationReport
    tool_calls: list[ToolCall] = field(default_factory=list)
    retried: bool = False
    warning: str | None = None
    proposal: ScanProposal | None = None
    seconds: float = 0.0
    rounds: int = 0


def estimate_tokens(messages: list[ChatMessage]) -> int:
    return int(sum(len(m.content) + 40 * len(m.tool_calls) + 8 for m in messages) / CHARS_PER_TOKEN)


def hosts_in(text: str) -> set[str]:
    return {h.lower() for h in _URL_OR_HOST.findall(text or "")}


class Agent:
    def __init__(
        self,
        llm: LLMClient,
        store: Store,
        scan_id: str,
        conversation: Conversation | None = None,
        allow_scan_proposals: bool = False,
        num_ctx: int = 8192,
        on_token: Callable[[str], None] | None = None,
        on_tool: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.llm = llm
        self.store = store
        self.allow_scan_proposals = allow_scan_proposals
        self.num_ctx = num_ctx
        self.on_token = on_token
        self.on_tool = on_tool
        self.pending_proposal: ScanProposal | None = None
        if store.get_scan(scan_id) is None:
            raise KeyError(f"no scan with id {scan_id!r}")
        self.conversation = conversation or store.create_conversation(
            Conversation(scan_id=scan_id, model=llm.model)
        )
        self._load_scan(self.conversation.scan_id)
        self._restore_seen_ids()

    # -- scan context ---------------------------------------------------------

    def _load_scan(self, scan_id: str) -> None:
        self.scan_id = scan_id
        self.tools = ScanTools(self.store, scan_id)
        self._scan_hosts: set[str] | None = None
        target = self.store.get_target(self.store.get_scan(scan_id).target_id)
        self.target_locator = target.locator if target else "?"
        self.system = ChatMessage(
            "system",
            system_prompt(self.target_locator, scan_id, self.store.get_scan(scan_id).status.value),
        )

    def _restore_seen_ids(self) -> None:
        """A resumed chat may cite ids that tools returned in earlier turns."""
        for m in self.store.get_messages(self.conversation.id):
            if m.role == "tool" and m.scan_id in (None, self.scan_id):
                self.tools.seen_ids.update(
                    i for i in ID_PATTERN.findall(m.content) if self.tools.exists(i)
                )

    def switch_scan(self, scan_id: str) -> None:
        """After a confirmed scan, the conversation continues about the new scan."""
        self._load_scan(scan_id)
        self.conversation = self.store.update_conversation(
            self.conversation.model_copy(update={"scan_id": scan_id})
        )
        self._store(
            "user", f"(rea: this conversation now looks at scan {scan_id}, {self.target_locator}.)"
        )

    def note(self, text: str) -> None:
        """Record something the person did outside the model (e.g. declined a scan)."""
        self._store("user", f"(rea: {text})")

    # -- storage --------------------------------------------------------------

    def _store(
        self,
        role: str,
        content: str = "",
        tool_name: str | None = None,
        tool_calls: list[ToolCall] | None = None,
        ext: dict[str, Any] | None = None,
    ) -> None:
        self.store.add_message(
            ConversationMessage(
                conversation_id=self.conversation.id,
                role=role,
                content=content,
                tool_name=tool_name,
                scan_id=self.scan_id,
                ext=ext or {},
                tool_calls=[{"name": c.name, "arguments": c.arguments} for c in tool_calls or []],
            )
        )

    def _history(self) -> list[ChatMessage]:
        """Earlier turns for the model: the last few Q&A pairs, plus older questions."""
        pairs: list[tuple[str, str]] = []
        question: str | None = None
        for m in self.store.get_messages(self.conversation.id):
            if m.role == "user":
                if question is not None:
                    pairs.append((question, ""))
                question = m.content
            elif (
                m.role == "assistant"
                and m.content
                and not m.tool_calls
                and question
                and not m.ext.get("rejected")  # answers that failed the check are not reused
            ):
                pairs.append((question, m.content))
                question = None
        if question is not None:
            pairs.append((question, ""))
        out: list[ChatMessage] = []
        older = pairs[:-KEEP_TURNS] if len(pairs) > KEEP_TURNS else []
        if older:
            out.append(
                ChatMessage(
                    "user",
                    "(Earlier in this chat I asked: " + "; ".join(q[:80] for q, _ in older) + ")",
                )
            )
            out.append(ChatMessage("assistant", "Noted."))
        for q, a in pairs[-KEEP_TURNS:]:
            out.append(ChatMessage("user", q))
            out.append(
                ChatMessage(
                    "assistant", a or ("Noted." if q.startswith("(rea:") else "(no answer)")
                )
            )
        return out

    # -- context --------------------------------------------------------------

    def _fit_context(self, messages: list[ChatMessage], turn_start: int) -> list[ChatMessage]:
        """Keep the request inside the context window.

        messages = [system, *history pairs, this question, this turn's messages...];
        turn_start is the index of this question.
        """
        budget = self.num_ctx - ANSWER_RESERVE
        out = list(messages)
        # 1. Drop the oldest earlier question/answer pairs.
        while estimate_tokens(out) > budget and turn_start > 1:
            del out[1:3]
            turn_start -= 2
        # 2. Replace this turn's oldest tool results with a short note.
        for i in range(turn_start, len(out)):
            if estimate_tokens(out) <= budget:
                break
            m = out[i]
            if m.role == "tool" and not m.content.startswith("(earlier result"):
                out[i] = ChatMessage(
                    "tool",
                    "(earlier result removed to save space; call the tool again if you need it)",
                    tool_name=m.tool_name,
                )
        return out

    # -- the turn -------------------------------------------------------------

    def ask(self, question: str) -> AgentTurn:
        started = time.time()
        history = self._history()  # before storing this question
        user_hosts = hosts_in(question) | self._hosts_typed_earlier()
        self._store("user", question)
        messages = [self.system, *history, ChatMessage("user", question)]
        turn_start = 1 + len(history)
        specs: list[ToolSpec] = self.tools.specs()
        if self.allow_scan_proposals:
            specs = [*specs, PROPOSE_SCAN]

        turn = AgentTurn(question=question, answer="", report=CitationReport())
        calls_used = 0
        for _round in range(MAX_ROUNDS):
            turn.rounds += 1
            reply = self.llm.chat(
                self._fit_context(messages, turn_start),
                tools=specs,
                on_token=self.on_token if not turn.retried else None,
            )
            msg = reply.message
            if msg.tool_calls:
                messages.append(ChatMessage("assistant", msg.content, tool_calls=msg.tool_calls))
                self._store("assistant", msg.content, tool_calls=msg.tool_calls)
                for call in msg.tool_calls:
                    if calls_used >= MAX_TOOL_CALLS:
                        result = wrap_result(
                            call.name,
                            {
                                "error": f"Tool limit reached ({MAX_TOOL_CALLS} per question). "
                                "Answer with what you have, or say what is missing."
                            },
                        )
                    elif call.name == PROPOSE_SCAN.name and self.allow_scan_proposals:
                        result = self._propose(call, turn, user_hosts)
                    else:
                        if self.on_tool:
                            self.on_tool(call.name, call.arguments)
                        result = self.tools.run(call.name, call.arguments)
                    calls_used += 1
                    turn.tool_calls.append(call)
                    messages.append(ChatMessage("tool", result, tool_name=call.name))
                    self._store("tool", result, tool_name=call.name)
                continue

            answer = msg.content.strip()
            report = check_answer(
                answer,
                self.tools.seen_ids,
                self.tools.exists,
                self.tools.label_of,
                self.tools.title_of,
            )
            if turn.proposal is not None:
                report.uncited = False  # a message about a proposal states no scan facts
            if report.ok or turn.retried:
                turn.answer, turn.report = answer, report
                if not report.ok:
                    turn.warning = "This answer did not fully pass the evidence check: " + " ".join(
                        report.problems()
                    )
                self._store(
                    "assistant", answer, ext={"check": report.as_dict(), "retried": turn.retried}
                )
                break
            # First answer failed the check: explain and allow one rewrite.
            log.info(
                "answer failed the evidence check, asking for a rewrite: %s", report.problems()
            )
            self._store("assistant", answer, ext={"check": report.as_dict(), "rejected": True})
            messages.append(ChatMessage("assistant", answer))
            messages.append(ChatMessage("user", correction_message(report)))
            turn.retried = True
        else:
            turn.answer = (
                "I could not finish looking this up within the step limit. Try a narrower question."
            )
            turn.report = CitationReport()  # rea's own message, not a claim by the model
            self._store("assistant", turn.answer)

        if self.conversation.title is None:
            self.conversation = self.store.update_conversation(
                self.conversation.model_copy(update={"title": question[:80]})
            )
        turn.seconds = time.time() - started
        return turn

    # -- scan proposals ---------------------------------------------------------

    def _hosts_typed_earlier(self) -> set[str]:
        hosts: set[str] = set()
        for m in self.store.get_messages(self.conversation.id):
            if m.role == "user" and not m.content.startswith("(rea:"):
                hosts |= hosts_in(m.content)
        return hosts

    def _hosts_in_scan(self) -> set[str]:
        """Every host name that appears anywhere in this scan's collected evidence."""
        if self._scan_hosts is None:
            self._scan_hosts = set()
            for e in self.tools.data["evidence"]:
                blob = f"{e['summary']} {e['source']} {json.dumps(e['data'], ensure_ascii=False)}"
                self._scan_hosts |= hosts_in(blob)
        return self._scan_hosts

    def _propose(self, call: ToolCall, turn: AgentTurn, user_hosts: set[str]) -> str:
        if turn.proposal is not None:
            return wrap_result(call.name, {"error": "Only one scan proposal per question."})
        try:
            url = check_scan_url(str(call.arguments.get("url", "")))
        except BadScanUrlError as exc:
            return wrap_result(call.name, {"error": str(exc)})
        host = (urlsplit(url).hostname or "").lower()
        typed = host in user_hosts
        seen = host in self._hosts_in_scan()
        turn.proposal = ScanProposal(
            url=url,
            reason=str(call.arguments.get("reason") or ""),
            typed_by_user=typed,
            seen_in_scan=seen,
        )
        return wrap_result(
            call.name,
            {
                "status": "proposed, not started",
                "url": mask_url(url),
                "note": "The user will now be asked to confirm. Tell them briefly what you propose "
                "and why. Do not claim the scan has run.",
            },
        )
