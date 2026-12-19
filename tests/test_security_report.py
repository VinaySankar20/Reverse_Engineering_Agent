"""Milestone 4: vulnerabilities in the report, the web UI and the agent's tools."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rea import config
from rea.agent.tools import ScanTools
from rea.core.models import Target, TargetKind
from rea.core.pipeline import run_pipeline
from rea.report.builder import build_report_data, render_html
from rea.security.scanner import SecurityAnalyser
from rea.storage import Store
from rea.ui import UIConfig, create_app
from vuln_site import start_target_site

BASE = "http://127.0.0.1:8770"


def _unwrap(text: str) -> dict:
    """Strip the untrusted-data markers a tool result is wrapped in, then parse JSON."""
    import json

    return json.loads(text.split("\n", 1)[1].rsplit("\n", 1)[0])


@pytest.fixture
def sec_scan_id(rea_home: Path):
    site = start_target_site("vuln")
    try:
        with Store(config.db_path()) as store:
            scan = run_pipeline(
                store,
                Target(kind=TargetKind.WEBSITE, locator=site.base_url),
                [SecurityAnalyser()],
            )
        yield scan.id
    finally:
        site.stop()


# -- report data --------------------------------------------------------------


def test_report_data_has_sorted_vulnerabilities(sec_scan_id: str) -> None:
    with Store(config.db_path()) as store:
        data = build_report_data(store, sec_scan_id)
    vulns = data["vulnerabilities"]
    assert vulns, "expected vulnerability findings"
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ranks = [order[f["attributes"]["severity"]] for f in vulns]
    assert ranks == sorted(ranks)  # worst first
    assert vulns[0]["attributes"]["severity"] == "critical"
    sev = data["summary"]["severities"]
    assert sev["critical"] >= 1 and sev["high"] >= 1
    assert sum(sev.values()) == len(vulns)


def test_report_html_has_security_section(sec_scan_id: str) -> None:
    with Store(config.db_path()) as store:
        html = render_html(build_report_data(store, sec_scan_id))
    assert 'id="vulnerabilities"' in html
    assert "Security findings" in html
    assert 'class="sev sev-critical"' in html
    assert "Command injection" in html
    assert "parameterised" in html.lower() or "prepared statement" in html.lower()  # a remediation
    assert ">Security<" in html  # nav link


# -- the web UI ---------------------------------------------------------------


def test_ui_scan_page_shows_vulnerabilities(sec_scan_id: str) -> None:
    cfg = UIConfig(browser_check=False)
    with TestClient(create_app(cfg), base_url=BASE) as c:
        text = c.get(f"/scans/{sec_scan_id}").text
    assert "Security findings" in text
    assert "sev-critical" in text
    assert "Command injection" in text
    assert 'id="vulnerabilities"' in text
    # vulnerabilities are NOT also shown under a generic "Vulnerability" group
    assert "Vulnerability (" not in text


# -- the agent's tools --------------------------------------------------------


def test_agent_can_list_vulnerabilities(sec_scan_id: str) -> None:
    with Store(config.db_path()) as store:
        tools = ScanTools(store, sec_scan_id)
        result = tools.run("list_findings", {"kind": "vulnerability"})
    assert "vulnerability" in result
    assert "severity" in result  # severity surfaced in the brief list


def test_agent_summary_includes_severities(sec_scan_id: str) -> None:
    with Store(config.db_path()) as store:
        tools = ScanTools(store, sec_scan_id)
        summary = _unwrap(tools.run("get_summary", {}))
    assert summary["severities"]["critical"] >= 1
    assert summary["counts"]["vulnerability"] >= 1


def test_agent_finding_has_remediation(sec_scan_id: str) -> None:
    with Store(config.db_path()) as store:
        tools = ScanTools(store, sec_scan_id)
        listed = _unwrap(tools.run("list_findings", {"kind": "vulnerability"}))
        fid = listed["findings"][0]["id"]
        finding = _unwrap(tools.run("get_finding", {"id": fid}))
    assert "remediation" in finding["attributes"]
    assert finding["attributes"]["severity"] in ("critical", "high", "medium", "low", "info")
