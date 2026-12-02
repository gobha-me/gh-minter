"""Strict config loader (P8, P4). A config that tries to widen policy is a start-up failure."""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import constants as C


class ConfigError(Exception):
    pass


def _regexes(name, lst):
    if not isinstance(lst, list) or len(lst) > 64:
        raise ConfigError("%s must be a list of at most 64 patterns" % name)
    out = []
    for p in lst:
        if not isinstance(p, str) or not p or len(p) > 200:
            raise ConfigError("%s: bad pattern" % name)
        try:
            out.append(re.compile(p, re.I))  # always case-insensitive
        except re.error:
            raise ConfigError("%s: pattern does not compile" % name)
    return out


def _cap(cfg, key, builtin, floor=1):
    v = cfg.get(key, builtin)
    if isinstance(v, bool) or not isinstance(v, int) or v < floor:
        raise ConfigError("%s must be an integer >= %d" % (key, floor))
    if v > builtin:
        raise ConfigError("%s cannot exceed the built-in cap" % key)  # tighten only
    return v


def parse(data: dict) -> dict:
    if not isinstance(data, dict):
        raise ConfigError("config must be a JSON object")
    bad = set(data) & C.FORBIDDEN_KEYS
    if bad:
        raise ConfigError("config may not set: %s" % ", ".join(sorted(bad)))
    unknown = set(data) - C.ALLOWED_CONFIG_KEYS
    if unknown:
        raise ConfigError("unknown config keys: %s" % ", ".join(sorted(unknown)))
    if data.get("api", C.API_URL) != C.API_URL:
        raise ConfigError("api url is a constant")
    if data.get("git_base", C.GIT_BASE) != C.GIT_BASE:
        raise ConfigError("git_base is a constant")
    allow = data.get("repo_allowlist")
    if not isinstance(allow, list) or not allow or not all(isinstance(x, str) and C.REPO_RE.match(x) for x in allow):
        raise ConfigError("repo_allowlist must be a non-empty list of repo names")
    lanes = data.get("lane_ids")
    if not isinstance(lanes, list) or not lanes or not all(isinstance(x, str) and C.IDENT_RE.match(x) for x in lanes):
        raise ConfigError("lane_ids must be a non-empty list of ids")
    hashes = data.get("lane_bearer_sha256")
    if not isinstance(hashes, list) or not hashes or not all(
        isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h) for h in hashes
    ):
        raise ConfigError("lane_bearer_sha256 must be a non-empty list of sha256 hex")
    for k in ("app_id", "installation_id"):
        if not isinstance(data.get(k), str) or not re.fullmatch(r"[0-9]{1,20}", data[k]):
            raise ConfigError("%s must be a numeric string" % k)
    footer = data.get("pr_footer_lines")
    if footer is not None and footer != [
        "Agent: Claude ({model}, Argus lane)",
        "Forge-Action: gh-minter {request_id}",
    ]:
        raise ConfigError("pr_footer_lines must match the fixed form")  # not configurable
    ids = data.get("refuse_identities", [])
    if not isinstance(ids, list) or not all(isinstance(x, str) and x for x in ids):
        raise ConfigError("refuse_identities must be a list of strings")
    cfg = {
        "app_id": data["app_id"],
        "installation_id": data["installation_id"],
        "allowlist": list(allow),
        "lane_ids": list(lanes),
        "bearer_hashes": list(hashes),
        # ADD-ONLY: these extend the code floor, they never replace it (P4).
        "extra_refuse": (
            _regexes("refuse_paths_ci", data.get("refuse_paths_ci", []))
            + _regexes("refuse_test_paths_ci", data.get("refuse_test_paths_ci", []))
            + _regexes("refuse_harness_paths_ci", data.get("refuse_harness_paths_ci", []))
        ),
        "refuse_identities": [x.lower() for x in ids],
        "max_bundle_bytes": _cap(data, "max_bundle_bytes", C.MAX_BUNDLE_BYTES, 1024),
        "max_commits": _cap(data, "max_commits", C.MAX_COMMITS),
        "max_files": _cap(data, "max_changed_files", C.MAX_FILES),
        "max_body_bytes": _cap(data, "max_body_bytes", C.MAX_BODY_BYTES, 64),
        "request_timeout_s": _cap(data, "request_timeout_s", C.REQUEST_TIMEOUT_S, 10),
        "rate_limit_per_hour": _cap(data, "rate_limit_per_hour", 60),
        "max_inflight": _cap(data, "max_inflight", 4),
        "revoke_tries": _cap(data, "revoke_verify_tries", C.REVOKE_TRIES),
        "revoke_delay_s": _cap(data, "revoke_verify_delay_s", 10),
    }
    return cfg


def load(path: str) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ConfigError("config unreadable")
    return parse(data)
