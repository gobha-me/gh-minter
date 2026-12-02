"""Request field validation (P6). Charsets, lengths, rebuild-and-compare. No guessing regexes."""
from __future__ import annotations

from . import constants as C
from .policy import Refuse

META_KEYS = ("lane_id", "run_id", "repo", "issue", "slug", "branch", "title", "body", "model", "base_sha")


def _has_ctl(s: str, allow=()) -> bool:
    return any((ord(c) < 0x20 or ord(c) == 0x7F) and c not in allow for c in s)


def expected_branch(repo: str, issue: str, slug: str) -> str:
    return "agent/claude-%s-%s-%s" % (repo, issue, slug)


def validate_meta(meta, allowlist, lane_ids, max_body_bytes=C.MAX_BODY_BYTES) -> dict:
    if not isinstance(meta, dict) or set(meta) != set(META_KEYS):
        raise Refuse("meta")  # unknown or missing keys
    for k in META_KEYS:
        if not isinstance(meta[k], str) or not meta[k]:
            raise Refuse("meta_field", k)
    if meta["lane_id"] not in lane_ids or not C.IDENT_RE.fullmatch(meta["lane_id"]):
        raise Refuse("lane_id")
    if not C.IDENT_RE.fullmatch(meta["run_id"]):
        raise Refuse("run_id")
    if meta["repo"] not in allowlist or not C.REPO_RE.fullmatch(meta["repo"]):
        raise Refuse("repo")
    if not C.ISSUE_RE.fullmatch(meta["issue"]):
        raise Refuse("issue")
    if not C.SLUG_RE.fullmatch(meta["slug"]):
        raise Refuse("slug")
    if not C.MODEL_RE.fullmatch(meta["model"]):
        raise Refuse("model")
    if not C.SHA1_RE.fullmatch(meta["base_sha"]):
        raise Refuse("base_sha")
    t = meta["title"]
    if not 1 <= len(t) <= C.MAX_TITLE_LEN or _has_ctl(t) or t != t.strip():
        raise Refuse("title")
    b = meta["body"]
    try:
        braw = b.encode("utf-8")
    except UnicodeEncodeError:
        raise Refuse("body")
    if len(braw) > max_body_bytes or _has_ctl(b, allow="\n\t"):
        raise Refuse("body")
    if any(ln.startswith(("Agent:", "Forge-Action:")) for ln in b.replace("\r", "\n").split("\n")):
        raise Refuse("body_spoof")
    # Rebuild and compare. The caller's branch string is never parsed.
    if meta["branch"] != expected_branch(meta["repo"], meta["issue"], meta["slug"]):
        raise Refuse("branch")
    return meta


def attribution_line(model: str) -> str:
    if not C.MODEL_RE.fullmatch(model):
        raise Refuse("model")
    return "%s%s%s" % (C.ATTRIBUTION_PREFIX, model, C.ATTRIBUTION_SUFFIX)


def pr_footer(model: str, request_id: str) -> str:
    """Appended LAST, after validation; no field can influence it."""
    if not C.REQUEST_ID_RE.fullmatch(request_id):
        raise Refuse("request_id")
    return attribution_line(model) + "\n" + C.FORGE_ACTION_PREFIX + request_id + "\n"
