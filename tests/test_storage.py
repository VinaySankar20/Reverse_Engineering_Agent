from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from fake_secrets import (
    FAKE_API_PARAM,
    FAKE_BEARER,
    FAKE_COOKIE_VALUE,
    FAKE_EMAIL,
    FAKE_JWT,
    FAKE_PASSWORD,
    leaked_secrets,
)
from rea.core.models import (
    Evidence,
    EvidenceKind,
    Finding,
    FindingKind,
    Limitation,
    Scan,
    Target,
    confidence,
)
from rea.storage import FindingRejectedError, Store


def _scan(store: Store, target: Target) -> Scan:
    t = store.upsert_target(target)
    return store.create_scan(Scan(target_id=t.id))


def _secret_evidence(scan_id: str) -> Evidence:
    return Evidence(
        scan_id=scan_id,
        kind=EvidenceKind.REQUEST,
        source=f"https://api.x.test/login?api_key={FAKE_API_PARAM}&user={FAKE_EMAIL}",
        summary=f"POST login with Bearer {FAKE_BEARER}",
        data={
            "request_headers": {
                "Authorization": f"Bearer {FAKE_BEARER}",
                "Cookie": f"sid={FAKE_COOKIE_VALUE}",
            },
            "response_headers": {"Set-Cookie": f"sid={FAKE_COOKIE_VALUE}; HttpOnly"},
            "password": FAKE_PASSWORD,
            "note": f"token in text {FAKE_JWT}",
            "request_shape": {"password": "string", "email": "string"},
        },
    )


def test_round_trip(store: Store, website: Target) -> None:
    scan = _scan(store, website)
    ev = store.add_evidence(
        Evidence(
            scan_id=scan.id,
            kind=EvidenceKind.SCRIPT,
            source="http://127.0.0.1:8765/a.js",
            summary="script a.js",
            data={"src": "/a.js"},
        )
    )
    f = store.add_finding(
        Finding(
            scan_id=scan.id,
            kind=FindingKind.TECHNOLOGY,
            title="Demo",
            confidence=confidence("observed.direct", "seen"),
            evidence_ids=[ev.id],
            attributes={"version": "1.0"},
        )
    )
    assert store.get_findings(scan.id) == [f]
    assert store.get_evidence(scan.id) == [ev]
    assert store.get_scan(scan.id) == scan


def test_target_reused(store: Store, website: Target) -> None:
    a = store.upsert_target(website)
    b = store.upsert_target(Target(kind=website.kind, locator=website.locator))
    assert a.id == b.id


def test_duplicate_evidence_stored_once(store: Store, website: Target) -> None:
    scan = _scan(store, website)
    one = store.add_evidence(
        Evidence(
            scan_id=scan.id,
            kind=EvidenceKind.META,
            source="p",
            summary="m",
            data={"name": "generator"},
        )
    )
    two = store.add_evidence(
        Evidence(
            scan_id=scan.id,
            kind=EvidenceKind.META,
            source="p",
            summary="m",
            data={"name": "generator"},
        )
    )
    assert one.id == two.id
    assert len(store.get_evidence(scan.id)) == 1


def test_finding_with_missing_evidence_rejected(store: Store, website: Target) -> None:
    scan = _scan(store, website)
    with pytest.raises(FindingRejectedError):
        store.add_finding(
            Finding(
                scan_id=scan.id,
                kind=FindingKind.TECHNOLOGY,
                title="Ghost",
                confidence=confidence("observed.direct", "seen"),
                evidence_ids=["ev_missing"],
            )
        )
    assert store.get_findings(scan.id) == []  # nothing half-written


def test_finding_with_other_scans_evidence_rejected(store: Store, website: Target) -> None:
    scan_a = _scan(store, website)
    scan_b = _scan(store, website)
    ev = store.add_evidence(
        Evidence(scan_id=scan_a.id, kind=EvidenceKind.META, source="p", summary="m")
    )
    with pytest.raises(FindingRejectedError):
        store.add_finding(
            Finding(
                scan_id=scan_b.id,
                kind=FindingKind.TECHNOLOGY,
                title="Cross",
                confidence=confidence("observed.direct", "seen"),
                evidence_ids=[ev.id],
            )
        )


def test_database_refuses_finding_without_evidence(store: Store, website: Target) -> None:
    """Even code that bypasses the models cannot store a finding with no evidence."""
    scan = _scan(store, website)
    with pytest.raises(sqlite3.IntegrityError):
        store.conn.execute(
            "INSERT INTO findings VALUES ('f1', ?, 'technology', 'X', 95, 'confirmed', 'r',"
            " 'observed.direct', '[]', '{}', 'test', '{}')",
            (scan.id,),
        )


def test_secrets_never_reach_the_database_file(tmp_path: Path, website: Target) -> None:
    db = tmp_path / "secrets.db"
    with Store(db) as store:
        target = store.upsert_target(
            Target(kind=website.kind, locator=f"https://x.test/?token={FAKE_API_PARAM}")
        )
        scan = store.create_scan(
            Scan(
                target_id=target.id,
                settings={"note": f"auth Bearer {FAKE_BEARER}"},
                stop_reason=f"blocked for {FAKE_EMAIL}",
            )
        )
        ev = store.add_evidence(_secret_evidence(scan.id))
        store.add_finding(
            Finding(
                scan_id=scan.id,
                kind=FindingKind.ENDPOINT,
                title=f"login {FAKE_EMAIL}",
                confidence=confidence("observed.direct", f"saw {FAKE_JWT}"),
                evidence_ids=[ev.id],
                attributes={"api_key": FAKE_API_PARAM},
            )
        )
        store.add_limitation(
            Limitation(scan_id=scan.id, topic="t", detail=f"password={FAKE_PASSWORD}")
        )
        stored = store.get_evidence(scan.id)[0]
        # Shapes (field names and types) survive masking.
        assert stored.data["request_shape"] == {"password": "string", "email": "string"}
        assert stored.data["request_headers"]["Cookie"] == "sid=[MASKED:cookie]"

    files = list(tmp_path.glob("secrets.db*"))
    assert files == [db], f"unexpected extra database files: {files}"
    raw = db.read_bytes()
    assert leaked_secrets(raw) == []
    # Sanity check: the file really holds our data.
    assert b"request_shape" in raw


def test_list_scans(store: Store, website: Target) -> None:
    scan = _scan(store, website)
    rows = store.list_scans()
    assert rows[0]["id"] == scan.id
    assert rows[0]["locator"] == website.locator
    assert json.loads(json.dumps(rows))  # plain data


def test_known_gap_unlabelled_secret_in_free_text() -> None:
    """Known limit, kept visible on purpose: a secret with no telling name and no
    telling shape cannot be recognised. Collectors avoid this by never storing raw
    values they do not need (cookie values, form values, JSON body values)."""
    from rea.core.masking import mask_data

    assert mask_data({"example": FAKE_PASSWORD}) == {"example": FAKE_PASSWORD}
