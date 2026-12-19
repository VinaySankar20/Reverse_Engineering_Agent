"""The security analyser: runs the active checks and turns them into findings.

It runs as the last stage of a scan, and only when `rea secscan` adds it. A
normal `rea scan` never includes it, so the passive tool keeps its own rules.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any, ClassVar

from rea.core.analyser import Analyser, AnalyserResult, AnalysisContext, Stage
from rea.core.models import TargetKind
from rea.security.checks import CONFIG_CHECKS, SecurityContext
from rea.security.gate import require_local_target
from rea.security.http import SecurityHttpClient
from rea.security.injection import INJECTION_CHECKS
from rea.security.injection_advanced import ADVANCED_CHECKS

DEFAULT_CHECKS = [*CONFIG_CHECKS, *INJECTION_CHECKS, *ADVANCED_CHECKS]

log = logging.getLogger("rea.security")

# A check appends evidence/findings to the SecurityContext it is given.
Check = Callable[[SecurityContext], None]


class SecurityAnalyser(Analyser):
    name: ClassVar[str] = "security.config"
    version: ClassVar[str] = "0.1.0"
    stage: ClassVar[Stage] = Stage.SECURITY
    target_kinds: ClassVar[frozenset[TargetKind]] = frozenset({TargetKind.WEBSITE})

    def __init__(
        self,
        checks: list[Check] | None = None,
        client_factory: Callable[[str], SecurityHttpClient] | None = None,
    ) -> None:
        self.checks = checks if checks is not None else list(DEFAULT_CHECKS)
        self._client_factory = client_factory or SecurityHttpClient

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        base_url = require_local_target(ctx.target.locator)  # defensive: never non-local
        result = AnalyserResult()
        client = self._client_factory(base_url)
        sc = SecurityContext(ctx=ctx, client=client, base_url=base_url, result=result)
        try:
            for check in self.checks:
                try:
                    check(sc)
                except Exception as exc:  # one broken check must not sink the rest
                    log.warning(
                        "security check %s failed: %s", getattr(check, "__name__", check), exc
                    )
                    result.limitations.append(
                        ctx.make_limitation(
                            "Security check failed",
                            f"{getattr(check, '__name__', 'a check')} could not run: {exc}",
                        )
                    )
        finally:
            client.close()
        result.scan_ext = {
            "requests": client.count,
            "checks_run": len(self.checks),
            "vulnerabilities": len(result.findings),
        }
        log.info(
            "security scan of %s: %d request(s), %d finding(s)",
            base_url,
            client.count,
            len(result.findings),
        )
        return result


def security_analysers(
    client_factory: Callable[[str], SecurityHttpClient] | None = None,
) -> list[Analyser]:
    return [SecurityAnalyser(client_factory=client_factory)]


def security_scan_settings() -> dict[str, Any]:
    return {"security": True}
