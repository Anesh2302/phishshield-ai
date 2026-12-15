"""Structural tests for the Docker Compose topology.

These run without a Docker daemon and guard the security-critical invariants of
the deployment (especially the isolated scanner) against regressions.
"""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str) -> dict:
    with open(ROOT / name, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def test_base_scanner_is_isolated():
    base = _load("docker-compose.yml")
    sc = base["services"]["scanner"]

    # No internet: attached only to the internal db-net (never app-net).
    assert sc["networks"] == ["db-net"]
    assert base["networks"]["db-net"]["internal"] is True

    # Hardened: read-only rootfs, all caps dropped, no privilege escalation.
    assert sc["read_only"] is True
    assert "ALL" in sc["cap_drop"]
    assert any("no-new-privileges" in opt for opt in sc["security_opt"])

    # No published ports and a read-only view of quarantined files only.
    assert not sc.get("ports")
    assert sc["volumes"] == ["storage:/data:ro"]

    # Dedicated queue, same worker entrypoint.
    assert sc["command"] == ["python", "-m", "app.jobs.worker"]
    assert sc["environment"]["WORKER_QUEUES"] == "scan"
    assert sc["environment"]["SCAN_QUEUE"] == "scan"


def test_backend_offloads_deep_scan_by_default():
    base = _load("docker-compose.yml")
    backend_env = base["services"]["backend"]["environment"]
    assert backend_env["SCAN_OFFLOAD"] == "${SCAN_OFFLOAD:-1}"
    assert backend_env["SCAN_QUEUE"] == "${SCAN_QUEUE:-scan}"
    # The general worker keeps the default queue and never consumes scan.
    assert base["services"]["worker"]["environment"]["WORKER_QUEUES"] == "default"


def test_no_service_publishes_ports_in_base():
    base = _load("docker-compose.yml")
    for name in ("db", "backend", "worker", "scanner", "frontend"):
        assert not base["services"][name].get("ports"), f"{name} must not publish ports"


def test_dev_ports_are_loopback_only():
    dev = _load("docker-compose.override.yml")
    for name in ("backend", "frontend", "db"):
        for mapping in dev["services"][name]["ports"]:
            assert mapping.startswith("127.0.0.1:"), mapping


def test_prod_exposes_only_proxy_and_pulls_ghcr_images():
    prod = _load("docker-compose.prod.yml")
    assert set(prod["services"]["proxy"]["ports"]) >= {"80:80", "443:443", "443:443/udp"}
    for name in ("backend", "worker", "scanner"):
        img = prod["services"][name]["image"]
        assert img.startswith("ghcr.io/anesh2302/phishshield-backend")
    assert prod["services"]["frontend"]["image"].startswith(
        "ghcr.io/anesh2302/phishshield-frontend"
    )
