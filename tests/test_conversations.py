"""Conversation storage: round trip, masking, and upgrading a phase 1 database."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from fake_secrets import FAKE_BEARER, FAKE_EMAIL, FAKE_JWT, FAKE_PASSWORD, leaked_secrets
from rea.core.models import Conversation, ConversationMessage, Scan, Target, TargetKind
from rea.storage import Store
from rea.storage.db import DB_VERSION


def _scan(store: Store) -> Scan:
    t = store.upsert_target(Target(kind=TargetKind.WEBSITE, locator="https://x.test/"))
    return store.create_scan(Scan(target_id=t.id))


def test_round_trip_and_order(store: Store) -> None:
    scan = _scan(store)
    conv = store.create_conversation(
        Conversation(scan_id=scan.id, model="qwen3.5:4b", title="About the stack")
    )
    store.add_message(
        ConversationMessage(
            conversation_id=conv.id, role="user", content="Which libraries?", scan_id=scan.id
        )
    )
    store.add_message(
        ConversationMessage(
            conversation_id=conv.id,
            role="assistant",
            tool_calls=[{"name": "list_findings", "arguments": {"kind": "technology"}}],
        )
    )
    store.add_message(
        ConversationMessage(
            conversation_id=conv.id, role="tool", tool_name="list_findings", content='{"items": []}'
        )
    )
    msgs = store.get_messages(conv.id)
    assert [m.seq for m in msgs] == [1, 2, 3]
    assert [m.role for m in msgs] == ["user", "assistant", "tool"]
    assert msgs[1].tool_calls[0]["arguments"] == {"kind": "technology"}
    assert store.list_conversations(scan.id)[0].id == conv.id
    assert store.get_conversation(conv.id).title == "About the stack"


def test_switching_scan(store: Store) -> None:
    a, b = _scan(store), _scan(store)
    conv = store.create_conversation(Conversation(scan_id=a.id, model="m"))
    store.update_conversation(conv.model_copy(update={"scan_id": b.id}))
    assert store.get_conversation(conv.id).scan_id == b.id
    assert store.list_conversations(a.id) == []


def test_conversation_needs_existing_scan(store: Store) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        store.create_conversation(Conversation(scan_id="scan_missing", model="m"))


def test_messages_are_masked_on_disk(tmp_path: Path) -> None:
    db = tmp_path / "c.db"
    with Store(db) as store:
        scan = _scan(store)
        conv = store.create_conversation(
            Conversation(scan_id=scan.id, model="m", title=f"login as {FAKE_EMAIL}")
        )
        store.add_message(
            ConversationMessage(
                conversation_id=conv.id,
                role="user",
                content=f"My password={FAKE_PASSWORD} and token Bearer {FAKE_BEARER}",
            )
        )
        store.add_message(
            ConversationMessage(
                conversation_id=conv.id,
                role="assistant",
                tool_calls=[{"name": "search_evidence", "arguments": {"query": FAKE_JWT}}],
            )
        )
        store.update_conversation(conv.model_copy(update={"summary": f"user is {FAKE_EMAIL}"}))
    assert leaked_secrets(db.read_bytes()) == []


def test_phase1_database_is_upgraded(tmp_path: Path) -> None:
    db = tmp_path / "old.db"
    with Store(db) as store:
        scan = _scan(store)
        # Make it look like a phase 1 database.
        store.conn.executescript(
            "DROP TABLE messages; DROP TABLE conversations;"
            "DELETE FROM meta WHERE key = 'db_version';"
        )
    with Store(db) as store:  # reopening adds the new tables and keeps old data
        assert store.get_scan(scan.id) is not None
        version = store.conn.execute("SELECT value FROM meta WHERE key = 'db_version'").fetchone()[
            0
        ]
        assert version == str(DB_VERSION)
        conv = store.create_conversation(Conversation(scan_id=scan.id, model="m"))
        assert store.get_conversation(conv.id)
