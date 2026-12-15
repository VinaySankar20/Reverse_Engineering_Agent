"""Runs analysers in stage order and stores their results safely."""

from __future__ import annotations

from typing import Any

from rea.core.analyser import Analyser, AnalyserResult, AnalysisContext, Stage, StopScanError
from rea.core.logs import get_logger
from rea.core.models import Limitation, Scan, ScanStatus, Target, utcnow
from rea.storage import FindingRejectedError, Store

log = get_logger("pipeline")


def _persist(store: Store, scan: Scan, analyser: str, result: AnalyserResult) -> dict[str, int]:
    counts = {"evidence": 0, "findings": 0, "relationships": 0, "rejected": 0}
    id_map: dict[str, str] = {}
    for ev in result.evidence:
        stored = store.add_evidence(
            ev.model_copy(update={"scan_id": scan.id, "analyser": analyser})
        )
        id_map[ev.id] = stored.id
        counts["evidence"] += 1

    for f in result.findings:
        remapped = f.model_copy(
            update={
                "scan_id": scan.id,
                "analyser": analyser,
                "evidence_ids": list(dict.fromkeys(id_map.get(i, i) for i in f.evidence_ids)),
            }
        )
        try:
            store.add_finding(remapped)
            counts["findings"] += 1
        except FindingRejectedError as exc:
            counts["rejected"] += 1
            log.warning("%s: %s", analyser, exc)
            store.add_limitation(
                Limitation(
                    scan_id=scan.id,
                    topic="Rejected finding",
                    analyser=analyser,
                    detail=f"{f.title!r} was dropped because its evidence could not be verified.",
                )
            )

    for r in result.relationships:
        # Relationships may point at findings from earlier analysers; the database checks them.
        remapped = r.model_copy(
            update={
                "scan_id": scan.id,
                "analyser": analyser,
                "evidence_ids": list(dict.fromkeys(id_map.get(i, i) for i in r.evidence_ids)),
            }
        )
        try:
            store.add_relationship(remapped)
            counts["relationships"] += 1
        except FindingRejectedError as exc:
            counts["rejected"] += 1
            log.warning("%s: %s", analyser, exc)

    if result.scan_ext:
        scan.ext[analyser] = result.scan_ext
    for lim in result.limitations:
        store.add_limitation(lim.model_copy(update={"scan_id": scan.id, "analyser": analyser}))
    return counts


def run_pipeline(
    store: Store, target: Target, analysers: list[Analyser], settings: dict[str, Any] | None = None
) -> Scan:
    settings = settings or {}
    target = store.upsert_target(target)
    chosen = sorted((a for a in analysers if a.accepts(target)), key=lambda a: a.stage)
    scan = store.create_scan(
        Scan(
            target_id=target.id,
            settings=settings,
            analyser_versions={a.name: a.version for a in chosen},
        )
    )
    log.info("scan %s started for %s with %d analysers", scan.id, target.locator, len(chosen))
    status = ScanStatus.COMPLETED
    stop_reason: str | None = None

    if not chosen:
        status = ScanStatus.FAILED
        stop_reason = f"no analyser accepts targets of kind {target.kind.value!r}"

    for analyser in chosen:
        ctx = AnalysisContext(store, scan, target, settings, analyser.name)
        try:
            result = analyser.run(ctx)
        except StopScanError as stop:
            log.warning("%s stopped the scan: %s", analyser.name, stop.reason)
            _persist(store, scan, analyser.name, stop.result)
            status = ScanStatus.FAILED if stop.failed else ScanStatus.BLOCKED
            stop_reason = stop.reason
            store.add_limitation(
                Limitation(
                    scan_id=scan.id,
                    topic="Scan stopped",
                    detail=stop.reason,
                    analyser=analyser.name,
                )
            )
            continue  # later analysers still read whatever evidence was collected
        except Exception as exc:  # an analyser bug must not lose the whole scan
            log.exception("analyser %s failed", analyser.name)
            if analyser.stage == Stage.COLLECT:
                status = ScanStatus.FAILED  # no evidence could be collected reliably
                stop_reason = f"{analyser.name} failed: {exc}"
            elif status == ScanStatus.COMPLETED:
                status = ScanStatus.PARTIAL
            store.add_limitation(
                Limitation(
                    scan_id=scan.id,
                    topic=f"Analyser {analyser.name} failed",
                    detail=f"{type(exc).__name__}: {exc}",
                    analyser=analyser.name,
                )
            )
            continue
        counts = _persist(store, scan, analyser.name, result)
        log.info("%s stored %s", analyser.name, counts)

    scan = scan.model_copy(
        update={
            "status": status,
            "stop_reason": stop_reason,
            "finished_at": utcnow(),
            "ext": scan.ext,
        }
    )
    store.update_scan(scan)
    log.info("scan %s finished: %s", scan.id, status.value)
    return scan
