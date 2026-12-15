"""Fail-fast validation of the production environment.

Invoked automatically by the container entrypoint when ``ENVIRONMENT`` is
``production``/``prod``. Exits non-zero with a clear message when a required
secret is missing or obviously insecure so that a misconfigured production
stack never starts serving traffic.

This is intentionally dependency-free (standard library only) so it can run
before any application import.
"""

from __future__ import annotations

import os
import sys

# Values that must never be used in production.
INSECURE_SECRETS = {
    "",
    "dev-insecure-secret-key-change-me",
    "REPLACE_ME_APP_SECRET",
    "changeme",
    "change-me",
    "secret",
}

INSECURE_DB_MARKERS = (
    "phishshield:phishshield@",
    "postgres:postgres@",
    "password@",
    "changeme@",
)

TRUTHY = {"1", "true", "yes", "on"}


def _truthy(value: str | None) -> bool:
    return (value or "").lower() in TRUTHY


def main() -> int:
    env = os.environ.get("ENVIRONMENT", "").lower()
    if env not in {"production", "prod"}:
        return 0

    errors: list[str] = []
    warnings: list[str] = []

    secret = os.environ.get("SECRET_KEY", "")
    if secret in INSECURE_SECRETS or len(secret) < 32:
        errors.append("SECRET_KEY must be a unique random value of at least 32 characters.")

    if _truthy(os.environ.get("MOCK_PROVIDERS")):
        errors.append("MOCK_PROVIDERS must be 0 in production.")

    db_url = os.environ.get("DATABASE_URL", "")
    if db_url.startswith("sqlite"):
        errors.append("DATABASE_URL must not point at SQLite in production.")
    elif any(marker in db_url for marker in INSECURE_DB_MARKERS):
        errors.append("DATABASE_URL contains a default/insecure database password.")

    if not os.environ.get("TOKEN_ENCRYPTION_KEY"):
        warnings.append(
            "TOKEN_ENCRYPTION_KEY is empty: provider OAuth token storage will be unavailable."
        )

    if not _truthy(os.environ.get("COOKIE_SECURE")):
        warnings.append("COOKIE_SECURE is not enabled; set it to 1 when serving over HTTPS.")

    for warning in warnings:
        sys.stderr.write(f"[env-guard] warning: {warning}\n")

    if errors:
        sys.stderr.write("[env-guard] refusing to start with insecure production configuration:\n")
        for error in errors:
            sys.stderr.write(f"  - {error}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
