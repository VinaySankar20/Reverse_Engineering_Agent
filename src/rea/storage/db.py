"""SQLite storage for scans.

Two guarantees live here, not in the analysers:

* Masking at the boundary: every write passes through rea.core.masking first,
  so nothing unmasked can reach the database file.
* Evidence integrity: the schema itself refuses a finding or relationship
  with an empty evidence list, with evidence that does not exist, or with
  evidence from a different scan.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from rea.core.masking import mask_data, mask_text, mask_url
from rea.core.models import (
    SCHEMA_VERSION,
    Confidence,
    Conversation,
    ConversationMessage,
    Evidence,
    EvidenceKind,
    Finding,
    Limitation,
    Relationship,
    Scan,
    ScanStatus,
    Target,
    utcnow,
)

# Version of the table layout. 1: phase 1 scans. 2: adds conversations and messages.
DB_VERSION = 2

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS targets (
    id           TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    locator      TEXT NOT NULL,
    display_name TEXT,
    created_at   TEXT NOT NULL,
    ext          TEXT NOT NULL DEFAULT '{}',
    UNIQUE (kind, locator)
);
CREATE TABLE IF NOT EXISTS scans (
    id                TEXT PRIMARY KEY,
    target_id         TEXT NOT NULL REFERENCES targets(id),
    status            TEXT NOT NULL,
    started_at        TEXT NOT NULL,
    finished_at       TEXT,
    settings          TEXT NOT NULL DEFAULT '{}',
    analyser_versions TEXT NOT NULL DEFAULT '{}',
    stop_reason       TEXT,
    schema_version    TEXT NOT NULL,
    ext               TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS evidence (
    id           TEXT PRIMARY KEY,
    scan_id      TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL,
    source       TEXT NOT NULL,
    summary      TEXT NOT NULL,
    data         TEXT NOT NULL,
    analyser     TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    ext          TEXT NOT NULL DEFAULT '{}',
    UNIQUE (scan_id, content_hash)
);
CREATE TABLE IF NOT EXISTS findings (
    id           TEXT PRIMARY KEY,
    scan_id      TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL,
    title        TEXT NOT NULL,
    score        INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
    label        TEXT NOT NULL CHECK (label IN ('confirmed', 'likely', 'guess')),
    reason       TEXT NOT NULL CHECK (length(reason) > 0),
    rule_id      TEXT NOT NULL CHECK (length(rule_id) > 0),
    evidence_ids TEXT NOT NULL
        CHECK (json_valid(evidence_ids) AND json_array_length(evidence_ids) > 0),
    attributes   TEXT NOT NULL DEFAULT '{}',
    analyser     TEXT NOT NULL,
    ext          TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS finding_evidence (
    finding_id  TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    evidence_id TEXT NOT NULL REFERENCES evidence(id),
    PRIMARY KEY (finding_id, evidence_id)
);
CREATE TABLE IF NOT EXISTS relationships (
    id           TEXT PRIMARY KEY,
    scan_id      TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    source_id    TEXT NOT NULL REFERENCES findings(id),
    target_id    TEXT NOT NULL REFERENCES findings(id),
    type         TEXT NOT NULL,
    score        INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
    label        TEXT NOT NULL CHECK (label IN ('confirmed', 'likely', 'guess')),
    reason       TEXT NOT NULL CHECK (length(reason) > 0),
    rule_id      TEXT NOT NULL,
    evidence_ids TEXT NOT NULL
        CHECK (json_valid(evidence_ids) AND json_array_length(evidence_ids) > 0),
    analyser     TEXT NOT NULL,
    ext          TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS relationship_evidence (
    relationship_id TEXT NOT NULL REFERENCES relationships(id) ON DELETE CASCADE,
    evidence_id     TEXT NOT NULL REFERENCES evidence(id),
    PRIMARY KEY (relationship_id, evidence_id)
);
CREATE TABLE IF NOT EXISTS limitations (
    id       TEXT PRIMARY KEY,
    scan_id  TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    topic    TEXT NOT NULL,
    detail   TEXT NOT NULL,
    analyser TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_evidence_scan ON evidence(scan_id, kind);
CREATE INDEX IF NOT EXISTS ix_findings_scan ON findings(scan_id, kind);

-- Phase 2: conversations with the agent. Added with CREATE IF NOT EXISTS, so an
-- existing phase 1 database gains these tables the first time it is opened.
CREATE TABLE IF NOT EXISTS conversations (
    id         TEXT PRIMARY KEY,
    scan_id    TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    model      TEXT NOT NULL,
    title      TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    summary    TEXT,
    ext        TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS messages (
    id              TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    seq             INTEGER NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('system', 'user', 'assistant', 'tool')),
    content         TEXT NOT NULL,
    tool_name       TEXT,
    tool_calls      TEXT NOT NULL DEFAULT '[]',
    scan_id         TEXT,
    created_at      TEXT NOT NULL,
    ext             TEXT NOT NULL DEFAULT '{}',
    UNIQUE (conversation_id, seq)
);
CREATE INDEX IF NOT EXISTS ix_conversations_scan ON conversations(scan_id, updated_at);

-- Evidence must come from the same scan as the finding that cites it.
CREATE TRIGGER IF NOT EXISTS trg_finding_evidence_same_scan
BEFORE INSERT ON finding_evidence
WHEN (SELECT scan_id FROM evidence WHERE id = NEW.evidence_id)
     IS NOT (SELECT scan_id FROM findings WHERE id = NEW.finding_id)
BEGIN
    SELECT RAISE(ABORT, 'evidence belongs to a different scan or does not exist');
END;
CREATE TRIGGER IF NOT EXISTS trg_relationship_evidence_same_scan
BEFORE INSERT ON relationship_evidence
WHEN (SELECT scan_id FROM evidence WHERE id = NEW.evidence_id)
     IS NOT (SELECT scan_id FROM relationships WHERE id = NEW.relationship_id)
BEGIN
    SELECT RAISE(ABORT, 'evidence belongs to a different scan or does not exist');
END;
"""


class FindingRejectedError(ValueError):
    """A finding or relationship failed an evidence check and was not stored."""


def _dump(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def _ts(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def evidence_hash(kind: str, source: str, data: dict[str, Any]) -> str:
    return hashlib.sha256(
        _dump({"kind": kind, "source": source, "data": data}).encode()
    ).hexdigest()


class Store:
    """All database access. Use as a context manager or call close()."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Default rollback journal (no WAL), so the whole database is one file.
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(_SCHEMA)
        self.conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)", (SCHEMA_VERSION,)
        )
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES ('db_version', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(DB_VERSION),),
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        try:
            yield self.conn
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise

    # -- targets and scans -------------------------------------------------

    def upsert_target(self, target: Target) -> Target:
        locator = mask_url(target.locator) if "://" in target.locator else mask_text(target.locator)
        row = self.conn.execute(
            "SELECT * FROM targets WHERE kind = ? AND locator = ?", (target.kind.value, locator)
        ).fetchone()
        if row:
            return self._target(row)
        safe = target.model_copy(
            update={
                "locator": locator,
                "display_name": mask_text(target.display_name) if target.display_name else None,
                "ext": mask_data(target.ext),
            }
        )
        with self._tx() as c:
            c.execute(
                "INSERT INTO targets VALUES (?, ?, ?, ?, ?, ?)",
                (
                    safe.id,
                    safe.kind.value,
                    safe.locator,
                    safe.display_name,
                    _ts(safe.created_at),
                    _dump(safe.ext),
                ),
            )
        return safe

    def get_target(self, target_id: str) -> Target | None:
        row = self.conn.execute("SELECT * FROM targets WHERE id = ?", (target_id,)).fetchone()
        return self._target(row) if row else None

    def create_scan(self, scan: Scan) -> Scan:
        safe = self._safe_scan(scan)
        with self._tx() as c:
            c.execute(
                "INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    safe.id,
                    safe.target_id,
                    safe.status.value,
                    _ts(safe.started_at),
                    _ts(safe.finished_at),
                    _dump(safe.settings),
                    _dump(safe.analyser_versions),
                    safe.stop_reason,
                    safe.schema_version,
                    _dump(safe.ext),
                ),
            )
        return safe

    def update_scan(self, scan: Scan) -> Scan:
        safe = self._safe_scan(scan)
        with self._tx() as c:
            c.execute(
                "UPDATE scans SET status = ?, finished_at = ?, settings = ?, analyser_versions = ?,"
                " stop_reason = ?, ext = ? WHERE id = ?",
                (
                    safe.status.value,
                    _ts(safe.finished_at),
                    _dump(safe.settings),
                    _dump(safe.analyser_versions),
                    safe.stop_reason,
                    _dump(safe.ext),
                    safe.id,
                ),
            )
        return safe

    def get_scan(self, scan_id: str) -> Scan | None:
        row = self.conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return self._scan(row) if row else None

    def mark_stale_running_scans(self, older_than_minutes: int = 30) -> int:
        """Mark scans still 'running' after more than `older_than_minutes` as failed.

        A scan is only 'running' while its process is alive. If that process ended
        (crash, closed terminal, stopped UI) the row is stuck. We use a time
        threshold so a scan genuinely in progress in another process is never
        touched. Returns how many were fixed.
        """
        cutoff = _ts(utcnow() - timedelta(minutes=older_than_minutes))
        with self._tx() as c:
            cur = c.execute(
                "UPDATE scans SET status = ?, finished_at = ?, "
                "stop_reason = ? WHERE status = ? AND started_at < ?",
                (
                    ScanStatus.FAILED.value,
                    _ts(utcnow()),
                    "interrupted: the scan process ended before it finished",
                    ScanStatus.RUNNING.value,
                    cutoff,
                ),
            )
            return cur.rowcount

    def list_scans(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT s.id, s.status, s.started_at, s.finished_at, s.stop_reason,
                   t.kind AS target_kind, t.locator,
                   (SELECT COUNT(*) FROM evidence e WHERE e.scan_id = s.id) AS evidence_count,
                   (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id) AS finding_count
            FROM scans s JOIN targets t ON t.id = s.target_id
            ORDER BY s.started_at DESC
            """
        ).fetchall()
        return [dict(r) for r in rows]

    # -- evidence ----------------------------------------------------------

    def add_evidence(self, evidence: Evidence) -> Evidence:
        """Mask and store evidence. Identical evidence in one scan is stored once;
        the existing record is returned in that case."""
        data = mask_data(evidence.data)
        source = (
            mask_url(evidence.source) if "://" in evidence.source else mask_text(evidence.source)
        )
        digest = evidence_hash(evidence.kind.value, source, data)
        existing = self.conn.execute(
            "SELECT * FROM evidence WHERE scan_id = ? AND content_hash = ?",
            (evidence.scan_id, digest),
        ).fetchone()
        if existing:
            return self._evidence(existing)
        safe = evidence.model_copy(
            update={
                "data": data,
                "source": source,
                "summary": mask_text(evidence.summary),
                "ext": mask_data(evidence.ext),
                "content_hash": digest,
            }
        )
        with self._tx() as c:
            c.execute(
                "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    safe.id,
                    safe.scan_id,
                    safe.kind.value,
                    safe.source,
                    safe.summary,
                    _dump(safe.data),
                    safe.analyser,
                    digest,
                    _ts(safe.created_at),
                    _dump(safe.ext),
                ),
            )
        return safe

    def get_evidence(
        self, scan_id: str, kind: EvidenceKind | None = None, ids: list[str] | None = None
    ) -> list[Evidence]:
        sql = "SELECT * FROM evidence WHERE scan_id = ?"
        args: list[Any] = [scan_id]
        if kind is not None:
            sql += " AND kind = ?"
            args.append(kind.value)
        if ids is not None:
            sql += f" AND id IN ({','.join('?' * len(ids))})"
            args.extend(ids)
        sql += " ORDER BY created_at, id"
        return [self._evidence(r) for r in self.conn.execute(sql, args).fetchall()]

    # -- findings and relationships ---------------------------------------

    def add_finding(self, finding: Finding) -> Finding:
        safe = finding.model_copy(
            update={
                "title": mask_text(finding.title),
                "attributes": mask_data(finding.attributes),
                "ext": mask_data(finding.ext),
                "confidence": self._safe_confidence(finding.confidence),
            }
        )
        c = safe.confidence
        try:
            with self._tx() as conn:
                conn.execute(
                    "INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        safe.id,
                        safe.scan_id,
                        safe.kind.value,
                        safe.title,
                        c.score,
                        c.label.value,
                        c.reason,
                        c.rule_id,
                        _dump(safe.evidence_ids),
                        _dump(safe.attributes),
                        safe.analyser,
                        _dump(safe.ext),
                    ),
                )
                conn.executemany(
                    "INSERT INTO finding_evidence VALUES (?, ?)",
                    [(safe.id, ev) for ev in safe.evidence_ids],
                )
        except sqlite3.IntegrityError as exc:
            raise FindingRejectedError(f"finding {safe.title!r} rejected: {exc}") from exc
        return safe

    def add_relationship(self, rel: Relationship) -> Relationship:
        safe = rel.model_copy(
            update={"ext": mask_data(rel.ext), "confidence": self._safe_confidence(rel.confidence)}
        )
        c = safe.confidence
        try:
            with self._tx() as conn:
                conn.execute(
                    "INSERT INTO relationships VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        safe.id,
                        safe.scan_id,
                        safe.source_id,
                        safe.target_id,
                        safe.type.value,
                        c.score,
                        c.label.value,
                        c.reason,
                        c.rule_id,
                        _dump(safe.evidence_ids),
                        safe.analyser,
                        _dump(safe.ext),
                    ),
                )
                conn.executemany(
                    "INSERT INTO relationship_evidence VALUES (?, ?)",
                    [(safe.id, ev) for ev in safe.evidence_ids],
                )
        except sqlite3.IntegrityError as exc:
            raise FindingRejectedError(f"relationship {safe.id} rejected: {exc}") from exc
        return safe

    def get_findings(self, scan_id: str) -> list[Finding]:
        rows = self.conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY kind, score DESC, title", (scan_id,)
        ).fetchall()
        return [self._finding(r) for r in rows]

    def get_relationships(self, scan_id: str) -> list[Relationship]:
        rows = self.conn.execute(
            "SELECT * FROM relationships WHERE scan_id = ? ORDER BY id", (scan_id,)
        ).fetchall()
        return [self._relationship(r) for r in rows]

    # -- limitations -------------------------------------------------------

    def add_limitation(self, lim: Limitation) -> Limitation:
        safe = lim.model_copy(
            update={"topic": mask_text(lim.topic), "detail": mask_text(lim.detail)}
        )
        with self._tx() as c:
            c.execute(
                "INSERT INTO limitations VALUES (?, ?, ?, ?, ?)",
                (safe.id, safe.scan_id, safe.topic, safe.detail, safe.analyser),
            )
        return safe

    def get_limitations(self, scan_id: str) -> list[Limitation]:
        rows = self.conn.execute(
            "SELECT * FROM limitations WHERE scan_id = ? ORDER BY rowid", (scan_id,)
        ).fetchall()
        return [Limitation(**dict(r)) for r in rows]

    # -- conversations (phase 2) -------------------------------------------

    def create_conversation(self, conv: Conversation) -> Conversation:
        safe = conv.model_copy(
            update={
                "title": mask_text(conv.title) if conv.title else None,
                "summary": mask_text(conv.summary) if conv.summary else None,
                "ext": mask_data(conv.ext),
            }
        )
        with self._tx() as c:
            c.execute(
                "INSERT INTO conversations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    safe.id,
                    safe.scan_id,
                    safe.model,
                    safe.title,
                    _ts(safe.created_at),
                    _ts(safe.updated_at),
                    safe.summary,
                    _dump(safe.ext),
                ),
            )
        return safe

    def update_conversation(self, conv: Conversation) -> Conversation:
        safe = conv.model_copy(
            update={
                "title": mask_text(conv.title) if conv.title else None,
                "summary": mask_text(conv.summary) if conv.summary else None,
                "ext": mask_data(conv.ext),
            }
        )
        with self._tx() as c:
            c.execute(
                "UPDATE conversations SET scan_id = ?, model = ?, title = ?, updated_at = ?,"
                " summary = ?, ext = ? WHERE id = ?",
                (
                    safe.scan_id,
                    safe.model,
                    safe.title,
                    _ts(safe.updated_at),
                    safe.summary,
                    _dump(safe.ext),
                    safe.id,
                ),
            )
        return safe

    def get_conversation(self, conversation_id: str) -> Conversation | None:
        row = self.conn.execute(
            "SELECT * FROM conversations WHERE id = ?", (conversation_id,)
        ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["ext"] = json.loads(d["ext"])
        return Conversation(**d)

    def list_conversations(self, scan_id: str | None = None) -> list[Conversation]:
        sql = "SELECT * FROM conversations"
        args: list[Any] = []
        if scan_id:
            sql += " WHERE scan_id = ?"
            args.append(scan_id)
        rows = self.conn.execute(sql + " ORDER BY updated_at DESC", args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["ext"] = json.loads(d["ext"])
            out.append(Conversation(**d))
        return out

    def add_message(self, msg: ConversationMessage) -> ConversationMessage:
        """Store one message, masked, with the next sequence number."""
        with self._tx() as c:
            seq = c.execute(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM messages WHERE conversation_id = ?",
                (msg.conversation_id,),
            ).fetchone()[0]
            safe = msg.model_copy(
                update={
                    "seq": seq,
                    "content": mask_text(msg.content),
                    "tool_calls": mask_data(msg.tool_calls),
                    "ext": mask_data(msg.ext),
                }
            )
            c.execute(
                "INSERT INTO messages VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    safe.id,
                    safe.conversation_id,
                    safe.seq,
                    safe.role,
                    safe.content,
                    safe.tool_name,
                    _dump(safe.tool_calls),
                    safe.scan_id,
                    _ts(safe.created_at),
                    _dump(safe.ext),
                ),
            )
            c.execute(
                "UPDATE conversations SET updated_at = ? WHERE id = ?",
                (_ts(safe.created_at), safe.conversation_id),
            )
        return safe

    def get_messages(self, conversation_id: str) -> list[ConversationMessage]:
        rows = self.conn.execute(
            "SELECT * FROM messages WHERE conversation_id = ? ORDER BY seq", (conversation_id,)
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["tool_calls"] = json.loads(d["tool_calls"])
            d["ext"] = json.loads(d["ext"])
            out.append(ConversationMessage(**d))
        return out

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _safe_confidence(conf: Confidence) -> Confidence:
        return conf.model_copy(update={"reason": mask_text(conf.reason)})

    @staticmethod
    def _safe_scan(scan: Scan) -> Scan:
        return scan.model_copy(
            update={
                "settings": mask_data(scan.settings),
                "stop_reason": mask_text(scan.stop_reason) if scan.stop_reason else None,
                "ext": mask_data(scan.ext),
            }
        )

    @staticmethod
    def _target(row: sqlite3.Row) -> Target:
        d = dict(row)
        d["ext"] = json.loads(d["ext"])
        return Target(**d)

    @staticmethod
    def _scan(row: sqlite3.Row) -> Scan:
        d = dict(row)
        for key in ("settings", "analyser_versions", "ext"):
            d[key] = json.loads(d[key])
        return Scan(**d)

    @staticmethod
    def _evidence(row: sqlite3.Row) -> Evidence:
        d = dict(row)
        d["data"] = json.loads(d["data"])
        d["ext"] = json.loads(d["ext"])
        return Evidence(**d)

    @staticmethod
    def _confidence(d: dict[str, Any]) -> Confidence:
        return Confidence(
            score=d.pop("score"),
            label=d.pop("label"),
            reason=d.pop("reason"),
            rule_id=d.pop("rule_id"),
        )

    def _finding(self, row: sqlite3.Row) -> Finding:
        d = dict(row)
        conf = self._confidence(d)
        d["evidence_ids"] = json.loads(d["evidence_ids"])
        d["attributes"] = json.loads(d["attributes"])
        d["ext"] = json.loads(d["ext"])
        return Finding(confidence=conf, **d)

    def _relationship(self, row: sqlite3.Row) -> Relationship:
        d = dict(row)
        conf = self._confidence(d)
        d["evidence_ids"] = json.loads(d["evidence_ids"])
        d["ext"] = json.loads(d["ext"])
        return Relationship(confidence=conf, **d)
