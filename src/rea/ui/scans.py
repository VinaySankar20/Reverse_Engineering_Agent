"""Scan pages: the list, one scan's details, one piece of evidence, the report and the guide.

Reports and guides are rea's own self-contained HTML files. They show text from
the scanned website, so they are served with a sandbox policy: the browser
runs them in an isolated origin with no scripts, which cannot read the UI or
its form token even if something slipped through.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from rea import config
from rea.core.masking import mask_data
from rea.core.models import FindingKind
from rea.report.builder import ScanNotFoundError, _pretty, build_report_data, render_html
from rea.storage import Store
from rea.ui.render import render

router = APIRouter()

SCAN_ID = re.compile(r"scan_[0-9a-f]{16}")
EVIDENCE_ID = re.compile(r"ev_[0-9a-f]{16}")

# For rea's report and guide files: their own inline styles, nothing else, sandboxed.
DOCUMENT_CSP = (
    "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
KIND_ORDER = [k.value for k in FindingKind]
KIND_TITLES = {
    "technology": "Technologies",
    "service": "Services",
    "endpoint": "API endpoints",
    "feature": "Visible features",
    "architecture": "Architecture",
    "exposure": "Exposures",
}


def _resolve(scan_id: str) -> str:
    """A real scan id from a path value; 'latest' works too. 404 for anything else."""
    with Store(config.db_path()) as store:
        if scan_id == "latest":
            rows = store.list_scans()
            if not rows:
                raise HTTPException(404, "No scans yet. Run a scan first.")
            return rows[0]["id"]
        if SCAN_ID.fullmatch(scan_id) and store.get_scan(scan_id) is not None:
            return scan_id
    raise HTTPException(404, "No scan with this id. See the scan list.")


def _data(scan_id: str) -> dict[str, Any]:
    with Store(config.db_path()) as store:
        try:
            return build_report_data(store, scan_id)
        except ScanNotFoundError:
            raise HTTPException(404, "No scan with this id. See the scan list.") from None


def _document(body: str | bytes, media_type: str = "text/html; charset=utf-8") -> Response:
    return Response(body, media_type=media_type, headers={"content-security-policy": DOCUMENT_CSP})


def _guide_path(scan_id: str):
    return config.scans_dir() / scan_id / "rebuild-guide.html"


@router.get("/scans", response_class=HTMLResponse)
def scan_list(request: Request) -> HTMLResponse:
    with Store(config.db_path()) as store:
        store.mark_stale_running_scans()  # a scan a crashed process left 'running'
        rows = store.list_scans()
    for r in rows:
        r["has_guide"] = _guide_path(r["id"]).exists()
    return render(request, "scans.html.j2", scans=rows)


@router.get("/scans/{scan_id}", response_class=HTMLResponse)
def scan_detail(request: Request, scan_id: str) -> Response:
    real = _resolve(scan_id)
    if real != scan_id:
        return RedirectResponse(f"/scans/{real}", status_code=303)
    data = _data(real)
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in data["findings"]:
        if f["kind"] == FindingKind.VULNERABILITY.value:
            continue  # vulnerabilities get their own severity-sorted section
        groups[f["kind"]].append(f)
    for items in groups.values():
        items.sort(key=lambda f: (-f["confidence"]["score"], f["title"]))
    evidence = {e["id"]: e for e in data["evidence"]}
    return render(
        request,
        "scan.html.j2",
        page="scans",
        scan_id=real,
        d=data,
        s=data["summary"],
        vulnerabilities=data.get("vulnerabilities", []),
        groups=[
            (k, KIND_TITLES.get(k, k.title()), groups[k])
            for k in KIND_ORDER
            if k in groups and k != FindingKind.VULNERABILITY.value
        ],
        evidence=evidence,
        has_guide=_guide_path(real).exists(),
    )


@router.get("/scans/{scan_id}/evidence/{evidence_id}", response_class=HTMLResponse)
def evidence_detail(request: Request, scan_id: str, evidence_id: str) -> HTMLResponse:
    real = _resolve(scan_id)
    if not EVIDENCE_ID.fullmatch(evidence_id):
        raise HTTPException(404, "No evidence with this id in this scan.")
    # Read just this item (fast), and mask it again as the report builder does.
    with Store(config.db_path()) as store:
        found = store.get_evidence(real, ids=[evidence_id])
        if not found:
            raise HTTPException(404, "No evidence with this id in this scan.")
        cited_by = [
            f.model_dump(mode="json")
            for f in store.get_findings(real)
            if evidence_id in f.evidence_ids
        ]
    item = found[0].model_dump(mode="json")
    return render(
        request,
        "evidence.html.j2",
        page="scans",
        scan_id=real,
        e=mask_data(item),
        cited_by=mask_data(sorted(cited_by, key=lambda f: -f["confidence"]["score"])),
    )


@router.get("/scans/{scan_id}/report")
def report(scan_id: str) -> Response:
    """The full HTML report, built fresh from the stored data (same as `rea report`)."""
    return _document(render_html(_data(_resolve(scan_id))))


@router.get("/scans/{scan_id}/report.json")
def report_json(scan_id: str) -> Response:
    real = _resolve(scan_id)
    resp = _document(_pretty(_data(real)), media_type="application/json")
    resp.headers["content-disposition"] = f'inline; filename="{real}-report.json"'
    return resp


@router.get("/scans/{scan_id}/guide", response_class=HTMLResponse)
def guide(request: Request, scan_id: str) -> Response:
    real = _resolve(scan_id)
    path = _guide_path(real)
    if not path.exists():
        return render(request, "no_guide.html.j2", page="scans", scan_id=real, status=404)
    return _document(path.read_bytes())
