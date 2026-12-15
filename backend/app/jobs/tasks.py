"""Registered job handlers. Handlers must be idempotent."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import (
    FileObject,
    FileReport,
    IntegrationAccount,
    IntegrationEvent,
    Scan,
    SOCEvent,
)
from app.modules.files.analyzer import analyze_bytes
from app.modules.files.reporting import recommendation_for_severity, verdict_for_score
from app.modules.files.storage import FileStorage
from app.modules.integrations.service import renew_account, sync_account
from app.modules.soc.correlation import run_correlations
from app.schemas import DetectionResult
from app.services.alerts import create_alert
from app.services.scans import persist_detection

logger = logging.getLogger(__name__)

REGISTRY: dict[str, callable] = {}


def task(name: str):
    def _decorator(fn):
        REGISTRY[name] = fn
        return fn

    return _decorator


@task("integration.sync_account")
def sync_account_task(db: Session, payload: dict) -> dict:
    account = db.get(IntegrationAccount, payload.get("account_id"))
    if account is None:
        return {"skipped": "account not found"}
    return sync_account(db, account)


@task("integration.renew")
def renew_account_task(db: Session, payload: dict) -> dict:
    account = db.get(IntegrationAccount, payload.get("account_id"))
    if account is None:
        return {"skipped": "account not found"}
    return renew_account(db, account)


@task("soc.correlate")
def correlate_task(db: Session, payload: dict) -> dict:
    tenant_id = payload.get("tenant_id")
    if not tenant_id:
        return {"skipped": "no tenant"}
    window = int(payload.get("window_minutes", 15))
    from app.modules.soc.correlation import CorrelationConfig

    cfg = CorrelationConfig(window_minutes=window)
    return run_correlations(db, tenant_id, config=cfg)


@task("retention.purge")
def purge_task(db: Session, payload: dict) -> dict:
    """Delete records older than the configured retention window."""
    tenant_id = payload.get("tenant_id")
    days = int(payload.get("days", 90))
    cutoff = datetime.now(UTC) - timedelta(days=days)
    deleted = {"scans": 0, "soc_events": 0, "integration_events": 0}
    if tenant_id:
        deleted["scans"] = db.execute(
            delete(Scan).where(Scan.tenant_id == tenant_id, Scan.created_at < cutoff)
        ).rowcount
        deleted["soc_events"] = db.execute(
            delete(SOCEvent).where(SOCEvent.tenant_id == tenant_id, SOCEvent.event_time < cutoff)
        ).rowcount
        deleted["integration_events"] = db.execute(
            delete(IntegrationEvent).where(
                IntegrationEvent.tenant_id == tenant_id, IntegrationEvent.created_at < cutoff
            )
        ).rowcount
        db.commit()
    return deleted


@task("file.deep_scan")
def deep_scan_file_task(db: Session, payload: dict) -> dict:
    """Authoritative static analysis of a quarantined file.

    Runs in the dedicated scanner container: no network access, read-only
    filesystem, no host mounts. Uploaded files are inspected statically and are
    never executed. Idempotent: a second run for the same file is a no-op.
    """
    file_id = payload.get("file_id")
    if not file_id:
        return {"skipped": "no file_id"}
    record = db.get(FileObject, file_id)
    if record is None:
        return {"skipped": "file not found"}

    existing = db.execute(
        select(FileReport).where(
            FileReport.file_id == file_id, FileReport.engine == "static-deep"
        )
    ).scalar_one_or_none()
    if existing is not None:
        return {"skipped": "already scanned", "file_id": file_id}

    storage = FileStorage(settings.quarantine_path)
    data = storage.read_bytes(record.stored_path, max_bytes=settings.max_upload_mb * 1024 * 1024)
    analysis = analyze_bytes(data, declared_name=record.original_name)

    result = DetectionResult(
        module="file",
        target=analysis.sha256,
        score=analysis.score,
        severity=analysis.severity,
        verdict=verdict_for_score(analysis.score),
        evidence=analysis.evidence,
        recommended_action=recommendation_for_severity(str(analysis.severity)),
        metadata=analysis.metadata,
    )
    scan = persist_detection(
        db,
        tenant_id=record.tenant_id,
        user_id=record.user_id,
        result=result,
        source="scanner",
        commit=False,
    )
    db.add(
        FileReport(
            file_id=record.id,
            tenant_id=record.tenant_id,
            engine="static-deep",
            findings={
                "evidence": [e.model_dump(mode="json") for e in analysis.evidence],
                "scanner": "isolated",
            },
        )
    )
    db.commit()

    if analysis.score >= 65:
        create_alert(
            db,
            tenant_id=record.tenant_id,
            source_module="file_analysis",
            rule_id="file.high_risk_file.deep",
            title=f"High-risk file confirmed by deep scan: {record.original_name}",
            severity=str(analysis.severity),
            category="malware",
            evidence={
                "file_id": record.id,
                "scan_id": scan.id,
                "sha256": analysis.sha256,
                "score": analysis.score,
            },
            dedup_key=f"filedeep:{analysis.sha256}",
            scan_id=scan.id,
        )
    return {"file_id": file_id, "score": analysis.score, "severity": str(analysis.severity)}
