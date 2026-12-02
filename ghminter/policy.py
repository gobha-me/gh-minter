"""Path, mode, identity and secret policy (P2, P4). Fail closed.

Applied per commit on the parsed structure, to the OLD and the NEW path of every
entry including deletes. Nothing here trusts git's rename detection.
"""
from __future__ import annotations

import re
import unicodedata

from . import constants as C


class Refuse(Exception):
    def __init__(self, code: str, detail: str = "", paths=None):
        self.code = code
        self.detail = detail
        self.paths = list(paths or [])
        super().__init__(code)


def path_hygiene(path_bytes: bytes) -> str:
    """Return the path as str or raise Refuse. Runs before any regex."""
    if not path_bytes or path_bytes.startswith(b"/") or b"\\" in path_bytes or b"\x00" in path_bytes:
        raise Refuse("path_hygiene")
    try:
        path = path_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise Refuse("path_utf8")
    for comp in path_bytes.split(b"/"):
        if not comp or comp in (b".", b".."):
            raise Refuse("path_hygiene")
        if comp.lower() == b".git":
            raise Refuse("path_dotgit")
        if len(comp) > C.MAX_COMPONENT_BYTES:
            raise Refuse("path_long")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise Refuse("path_control")
    return path


def refused_by_floor(path: str, extra=()) -> str | None:
    """Code floor first (case-insensitive), then config additions."""
    if C.GITHUB_DIR_RE.search(path):
        return "github_dir"
    for rx in C.HARNESS_FLOOR:
        if rx.search(path):
            return "harness_path"
    for rx in extra:
        if rx.search(path):
            return "config_path"
    return None


def check_case_collision(names: list[bytes]) -> None:
    seen = {}
    for n in names:
        try:
            key = unicodedata.normalize("NFC", n.decode("utf-8")).casefold()
        except UnicodeDecodeError:
            raise Refuse("path_utf8")
        if key in seen and seen[key] != n:
            raise Refuse("case_collision")
        seen[key] = n


def check_entry(status, old_mode, new_mode, path_b: bytes, extra=()) -> str:
    """Policy for one diff entry. Returns the validated path string."""
    path = path_hygiene(path_b)
    for m in (old_mode, new_mode):
        if m != "000000" and m not in C.ALLOWED_MODES:
            raise Refuse("mode", paths=[path])
    if status == "M" and old_mode != new_mode:
        raise Refuse("mode_flip", paths=[path])
    why = refused_by_floor(path, extra)
    if why:
        raise Refuse(why, paths=[path])
    return path


# Built-in secret patterns, applied to messages and added blobs (fail closed).
_SECRET = re.compile(
    rb"gh[pousr]_[A-Za-z0-9_.-]{16,}|github_pat_[A-Za-z0-9_.-]{20,}"
    rb"|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    rb"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
)


def has_secret(data: bytes) -> bool:
    return bool(_SECRET.search(data))


def check_identity(ident: dict, extra_refuse: list[str] = ()) -> None:
    """K1: an ALLOWLIST of exactly one lane identity. Author and committer must each equal
    (LANE_NAME, LANE_EMAIL); anything else, including other people and the owner, is refused.
    `extra_refuse` (deploy-time) is kept as an additional deny list and can never widen this."""
    if ident.get("name") != C.LANE_NAME or ident.get("email") != C.LANE_EMAIL:
        raise Refuse("identity")
    low = (ident["name"] + " " + ident["email"]).lower()
    if any(n in low for n in extra_refuse):
        raise Refuse("identity")


def check_message(message: str) -> None:
    """Last line must be the single attribution line (decision h)."""
    lines = message.rstrip("\n").split("\n")
    if not lines or not C.TRAILER_RE.match(lines[-1]):
        raise Refuse("attribution")
    if sum(1 for ln in lines if ln.startswith("Agent:")) != 1:
        raise Refuse("attribution")  # exactly one attribution line (decision h)
    if has_secret(message.encode("utf-8")):
        raise Refuse("secret_scan")
