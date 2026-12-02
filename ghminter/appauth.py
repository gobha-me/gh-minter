"""Installation-token minting. Permissions and owner are hard-coded (P8).

The token lives only in memory, is registered for redaction, is never returned
to a caller, and is revoked with a bounded deadline (T4).
"""
from __future__ import annotations

import re
import time

from . import redact as R
from .constants import (
    API_URL,
    ECHO_OK_EXTRA,
    OWNER,
    REVOKE_DEADLINE_S,
    TOKEN_PERMISSIONS,
)
from .github import Client
from .rs256 import app_jwt, load_private_key

APP_TOKEN_RE = re.compile(r"^ghs_[A-Za-z0-9_.-]{20,}$")


class MintError(Exception):
    pass


# Independent literal copies: a mutated constant (or a patched module) trips the assert.
_EXPECT_PERMS = (("contents", "write"), ("pull_requests", "write"))
_EXPECT_OWNER = "gobha-me"


def assert_constants() -> None:
    """P8: called at start-up AND per request before the token POST."""
    if tuple(sorted(dict(TOKEN_PERMISSIONS).items())) != tuple(sorted(_EXPECT_PERMS)):
        raise MintError("permissions constant was altered")
    if OWNER != _EXPECT_OWNER:
        raise MintError("owner constant was altered")


class Creds:
    __slots__ = ("app_id", "installation_id", "_key")

    def __init__(self, app_id, installation_id, key_pem: bytes):
        self.app_id = str(app_id)
        self.installation_id = str(installation_id)
        self._key = load_private_key(key_pem)

    def __repr__(self):
        return "<Creds app_id=set installation_id=set>"


class InstallationToken:
    """Context manager. The token string is never a return value."""

    def __init__(self, creds: Creds, repos: list[str], transport=None, clock=time.time, sleep=time.sleep,
                 revoke_tries=5, revoke_delay_s=2.0):
        if not repos or len(repos) != 1 or not repos[0]:
            raise MintError("exactly one repository is required")
        self.creds = creds
        self.repos = list(repos)
        self.perms = dict(_EXPECT_PERMS)
        self.transport, self.clock, self.sleep = transport, clock, sleep
        self.revoke_tries, self.revoke_delay_s = int(revoke_tries), float(revoke_delay_s)
        self._tok = None
        self.client = None
        self.revoke_confirmed = False
        self.granted = None

    def __enter__(self):
        assert_constants()  # per request, before the POST
        jwt = app_jwt(self.creds.app_id, self.creds._key, self.clock())
        R.register(jwt)
        app = Client(API_URL, ("bearer", jwt), self.transport)
        body = {"permissions": dict(_EXPECT_PERMS), "repositories": list(self.repos)}
        d = app.req("POST", "/app/installations/%s/access_tokens" % self.creds.installation_id, body, ok=(201,))
        tok = d.get("token", "")
        R.register(tok)
        self._tok = tok
        self.client = Client(API_URL, ("token", tok), self.transport)
        if not APP_TOKEN_RE.match(tok):
            self._close()
            raise MintError("minted credential is not an installation token")
        got = d.get("permissions") or {}
        extra = {
            (k, v)
            for k, v in got.items()
            if dict(_EXPECT_PERMS).get(k) != v and (k, v) not in ECHO_OK_EXTRA
        }
        missing = {k: v for k, v in _EXPECT_PERMS if got.get(k) != v}
        if extra or missing:
            self._close()
            raise MintError("token permissions differ from the hard-coded request")
        names = sorted(r.get("name") for r in d.get("repositories") or [])
        if names != sorted(self.repos):
            self._close()
            raise MintError("token repository scope differs from the request")
        self.granted = dict(got)
        return self.client

    def _revoke(self):
        if not self._tok or self.client is None:
            return
        deadline = self.clock() + REVOKE_DEADLINE_S
        try:
            self.client.raw("DELETE", "/installation/token")
        except Exception:
            pass
        self.revoke_confirmed = False
        for _ in range(self.revoke_tries):
            if self.clock() > deadline:
                break
            try:
                st2, _, _ = self.client.raw("GET", "/installation/repositories?per_page=1")
            except Exception:
                break
            if st2 == 401:
                self.revoke_confirmed = True
                break
            remaining = deadline - self.clock()
            if remaining <= 0:
                break
            self.sleep(min(self.revoke_delay_s, remaining))
        self._tok = None

    def _close(self):
        try:
            self._revoke()
        finally:
            self._tok = None

    def __exit__(self, *exc):
        self._close()
        return False


def startup_installation_info(creds: Creds, transport=None, clock=time.time) -> dict:
    """T0: JWT GET /app and GET /app/installations/{id}. Ids and account only."""
    assert_constants()
    jwt = app_jwt(creds.app_id, creds._key, clock())
    R.register(jwt)
    app = Client(API_URL, ("bearer", jwt), transport)
    inst = app.req("GET", "/app/installations/%s" % creds.installation_id)
    if str(inst.get("id")) != str(creds.installation_id) or str(inst.get("app_id")) != str(creds.app_id):
        raise MintError("installation read-back does not match")
    login = ((inst.get("account") or {}).get("login") or "")
    if login.lower() != OWNER:
        raise MintError("installation account is not the hard-coded owner")
    if inst.get("suspended_at"):
        raise MintError("installation is suspended")
    return {
        "permission_key_names": sorted((inst.get("permissions") or {}).keys()),
        "repository_selection": inst.get("repository_selection"),
        "account": OWNER,
    }


SMOKE_PERMISSIONS = (("contents", "read"), ("metadata", "read"))


def startup_readonly_smoke(creds: Creds, repo: str, transport=None, clock=time.time, sleep=time.sleep) -> bool:
    """T0b: START-UP ONLY (reachable only from `serve --startup-readonly-smoke`, never from a request).
    Mint contents:read + metadata:read for one repo, read it, revoke, expect 401 afterwards."""
    assert_constants()
    jwt = app_jwt(creds.app_id, creds._key, clock())
    R.register(jwt)
    app = Client(API_URL, ("bearer", jwt), transport)
    d = app.req("POST", "/app/installations/%s/access_tokens" % creds.installation_id,
                {"permissions": dict(SMOKE_PERMISSIONS), "repositories": [repo]}, ok=(201,))
    tok = d.get("token", "")
    R.register(tok)
    c = Client(API_URL, ("token", tok), transport)
    try:
        if dict(d.get("permissions") or {}) != dict(SMOKE_PERMISSIONS):
            raise MintError("smoke token permissions differ")
        c.req("GET", "/repos/%s/%s" % (OWNER, repo))
    finally:
        try:
            c.raw("DELETE", "/installation/token")
        except Exception:
            pass
    st, _, _ = c.raw("GET", "/repos/%s/%s" % (OWNER, repo))
    return st == 401
