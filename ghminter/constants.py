"""Hard-coded policy. Not overridable from config.

Config may ADD refusals and TIGHTEN caps. It can never remove a built-in
refusal, widen a cap, or change the owner or the token permission set.
"""
from __future__ import annotations

import re
from types import MappingProxyType

# P8: owner and the exact 2-key permission set are constants, asserted at start-up
# and again per request before the token POST (see appauth.assert_constants).
OWNER = "gobha-me"
TOKEN_PERMISSIONS = MappingProxyType({"contents": "write", "pull_requests": "write"})
# GitHub may add metadata:read to the echo; accept only that extra, nothing else.
ECHO_OK_EXTRA = frozenset({("metadata", "read")})

API_URL = "https://api.github.com"
GIT_BASE = "https://github.com"  # public repos only, token-less (P9)

# K1: exactly ONE lane identity. Author and committer of every replayed commit must equal it.
# The wrapper builds its commits with this identity (agreed constant, not configurable).
LANE_NAME = "Claude (Argus lane)"
LANE_EMAIL = "claude-argus-lane@users.noreply.github.com"

ATTRIBUTION_PREFIX = "Agent: Claude ("
ATTRIBUTION_SUFFIX = ", Argus lane)"
FORGE_ACTION_PREFIX = "Forge-Action: gh-minter "

# Built-in caps. Config may only lower them.
MAX_BUNDLE_BYTES = 5 * 1024 * 1024
MAX_COMMITS = 50
MAX_FILES = 200
MAX_BODY_BYTES = 8192
MAX_TITLE_LEN = 120
REQUEST_TIMEOUT_S = 240
UNPACK_TIMEOUT_S = 120  # git is killed after this (P1)
MAX_MANIFEST_BYTES = 12 * 1024 * 1024  # raw material handed back by the unpacker
MAX_COMPONENT_BYTES = 255

# P6: charsets and lengths. Nothing is parsed out of a caller string with a regex
# that has to guess; the branch is rebuilt from validated fields and compared.
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
ISSUE_RE = re.compile(r"^[0-9]{1,6}$")
REPO_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,99}$")
IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")  # lane_id, run_id
SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
REQUEST_ID_RE = re.compile(r"^[0-9a-f]{16}$")
# The last line of every commit message (decision h, one line).
TRAILER_RE = re.compile(r"^Agent: Claude \([A-Za-z0-9][A-Za-z0-9._-]{0,39}, Argus lane\)$")

# P2: case-insensitive .github, full path (so every prefix is covered).
GITHUB_DIR_RE = re.compile(r"^\.github(/|$)", re.I)

# P4: built-in harness and test floor, case-insensitive. Config can add, never remove.
HARNESS_FLOOR = tuple(
    re.compile(p, re.I)
    for p in (
        r"(^|/)(GNU)?makefile$",
        r"(^|/)conftest\.py$",
        r"(^|/)pyproject\.toml$",
        r"(^|/)(tox|pytest)\.ini$",
        r"(^|/)noxfile\.py$",
        r"(^|/)setup\.(cfg|py)$",
        r"(^|/)\.coveragerc$",
        r"(^|/)sitecustomize\.py$",
        r"(^|/)usercustomize\.py$",
        r"\.pth$",
        r"(^|/)[^/]*requirements[^/]*\.txt$",
        r"(^|/)scripts/openapi-requirements\.txt$",
        r"(^|/)tests?(/|$)",
        r"(^|/)testdata(/|$)",
        r"(^|/)spec(/|$)",
        r"(^|/)fixtures?(/|$)",
        r"_test\.",
        r"\.test\.",
        r"\.spec\.",
        r"(^|/)test_[^/]+$",
        r"(^|/)tests?\.py$",
        r"(^|/)CODEOWNERS$",
        r"(^|/)\.gitleaks",
        r"(^|/)\.pre-commit-config\.ya?ml$",
        r"(^|/)\.gitmodules$",
    )
)

ALLOWED_MODES = frozenset({"100644", "100755"})  # no symlink 120000, no gitlink 160000

REVOKE_DEADLINE_S = 15.0
REVOKE_TRIES = 5
REVOKE_DELAY_S = 2.0

# Config keys. Anything else, and anything in FORBIDDEN_KEYS, is a start-up failure.
ALLOWED_CONFIG_KEYS = frozenset({
    "app_id", "installation_id", "api", "git_base", "repo_allowlist",
    "refuse_paths_ci", "refuse_test_paths_ci", "refuse_harness_paths_ci",
    "refuse_identities",
    "max_bundle_bytes", "max_commits", "max_changed_files", "max_body_bytes",
    "request_timeout_s", "rate_limit_per_hour", "max_inflight",
    "revoke_verify_tries", "revoke_verify_delay_s",
    "pr_footer_lines", "lane_bearer_sha256", "lane_ids",
})
FORBIDDEN_KEYS = frozenset({"token_permissions", "permissions", "owner", "owner_login", "api_url"})
