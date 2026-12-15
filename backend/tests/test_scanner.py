"""Tests for the isolated file-analysis scanner (deep scan job + offload)."""

from __future__ import annotations

from app.core.config import settings
from app.jobs.tasks import deep_scan_file_task
from app.models import FileReport, Job
from tests.conftest import auth_headers

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
# A distinct EICAR variant so its sha256 (and thus the alert dedup key) differs
# from the plain EICAR used by test_files, keeping tests independent.
EICAR_SCANNER = EICAR + b"#scanner-deep-scan"


def _upload(client, csrf, name="eicar.com", data=EICAR_SCANNER):
    r = client.post(
        "/api/v1/files/upload",
        files={"file": (name, data, "application/octet-stream")},
        headers=auth_headers(csrf),
    )
    assert r.status_code == 201, r.text
    return r.json()


def test_deep_scan_handler_creates_report_and_is_idempotent(owner, db):
    client, csrf = owner
    body = _upload(client, csrf)
    file_id = body["file"]["id"]
    db.expire_all()

    result = deep_scan_file_task(db, {"file_id": file_id})
    assert result["file_id"] == file_id
    assert result["severity"] == "critical"

    reports = db.query(FileReport).filter_by(file_id=file_id, engine="static-deep").all()
    assert len(reports) == 1

    again = deep_scan_file_task(db, {"file_id": file_id})
    assert again.get("skipped") == "already scanned"
    assert db.query(FileReport).filter_by(file_id=file_id, engine="static-deep").count() == 1


def test_deep_scan_missing_file_is_skipped(db):
    assert deep_scan_file_task(db, {})["skipped"] == "no file_id"
    assert deep_scan_file_task(db, {"file_id": "does-not-exist"})["skipped"] == "file not found"


def test_upload_offload_enqueues_scanner_job(owner, db, monkeypatch):
    client, csrf = owner
    monkeypatch.setattr(settings, "scan_offload", True)
    body = _upload(client, csrf, name="benign.txt", data=b"hello world")
    file_id = body["file"]["id"]
    db.expire_all()

    job = (
        db.query(Job)
        .filter(Job.idempotency_key == f"filedeep:{file_id}")
        .one_or_none()
    )
    assert job is not None
    assert job.task == "file.deep_scan"
    assert job.queue == settings.scan_queue
    assert job.payload == {"file_id": file_id}
