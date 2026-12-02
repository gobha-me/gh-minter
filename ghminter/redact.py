"""Process-wide secret redaction. Every token/JWT is registered the moment it exists."""
from __future__ import annotations

import re
import sys

_SECRETS: set[str] = set()
_PATTERNS = [
    re.compile(r"gh[pousr]_[A-Za-z0-9_.-]{16,}"),
    re.compile(r"ghs_[A-Za-z0-9._-]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_.-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)(authorization:\s*)(\S+\s+)?\S+"),
]
_STILL_SECRET = re.compile(
    r"gh[pousr]_|"
    r"ghs_|"
    r"github_pat_|"
    r"AKIA[0-9A-Z]{8,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"eyJ[A-Za-z0-9_-]{8,}\."
)


def register(secret: str | None) -> None:
    if secret:
        _SECRETS.add(secret)


def forget(secret: str | None) -> None:
    if secret:
        _SECRETS.discard(secret)


def redact(text):
    if text is None:
        return text
    if not isinstance(text, str):
        text = str(text)
    for s in sorted(_SECRETS, key=len, reverse=True):
        if s and s in text:
            text = text.replace(s, "[REDACTED]")
    for p in _PATTERNS:
        text = p.sub(
            lambda m: (m.group(1) if m.re.pattern.startswith("(?i)(authorization") else "") + "[REDACTED]",
            text,
        )
    return text


def scrub_or_drop(text: str, request_id: str = "") -> str:
    """If a line still looks secret after redaction, replace the whole line."""
    out = redact(text)
    if out is None:
        return out
    if _STILL_SECRET.search(out):
        return "LOG-SCRUB-FAIL %s" % (request_id or "-")
    return out


def contains_secret(text) -> bool:
    return redact(text) != text


def out(*a) -> None:
    sys.stdout.write(scrub_or_drop(" ".join(str(x) for x in a)) + "\n")
    sys.stdout.flush()


def err(*a) -> None:
    sys.stderr.write(scrub_or_drop(" ".join(str(x) for x in a)) + "\n")
    sys.stderr.flush()
