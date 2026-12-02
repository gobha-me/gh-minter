"""One JSON line per request. No tokens, no keys, no bundle bytes."""
from __future__ import annotations

import json
import sys
import time

from .redact import scrub_or_drop


def line(request_id: str, **fields) -> None:
    rec = {"ts": int(time.time()), "request_id": request_id}
    rec.update(fields)
    raw = json.dumps(rec, separators=(",", ":"), default=str)
    sys.stdout.write(scrub_or_drop(raw, request_id) + "\n")
    sys.stdout.flush()
