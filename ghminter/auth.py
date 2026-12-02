"""L3 bearer: constant-time compare of sha256(bearer) to the deploy-time hash."""
from __future__ import annotations

import hashlib
import hmac


def bearer_ok(provided: str | None, expected_sha256: str) -> bool:
    if not provided or not expected_sha256:
        return False
    got = hashlib.sha256(provided.encode("utf-8")).hexdigest()
    exp = expected_sha256.strip().lower()
    if len(got) != 64 or len(exp) != 64:
        return False
    return hmac.compare_digest(got, exp)


def parse_authorization(header: str | None) -> str | None:
    if not header:
        return None
    parts = header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1].strip() or None
