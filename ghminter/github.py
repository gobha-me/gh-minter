"""Tiny GitHub REST client. The transport is injectable so tests run fully offline."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

from .constants import API_URL, OWNER
from .redact import redact


class GitHubError(Exception):
    def __init__(self, status, method, path, message):
        self.status = status
        super().__init__(redact("%s %s -> %s: %s" % (method, path, status, message)))


def urllib_transport(method, url, headers, body, timeout=30):
    req = urllib.request.Request(url, method=method, data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers.items()), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()) if e.headers else {}, e.read()


_NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')

# K5/Q4: the ONLY (method, path) pairs this client will send, enforced at runtime in Client.raw.
# Path templates use {} for a dynamic segment. Anything else (merge, GraphQL, ref delete/patch,
# approvals, hooks, keys, ...) is refused before it reaches the transport.
ALLOWED_TEMPLATES = (
    ("GET", "/repos/{}/{}"),
    ("GET", "/repos/{}/{}/git/ref/heads/{}"),
    ("GET", "/repos/{}/{}/git/matching-refs/heads/agent/claude-{}-{}-"),
    ("POST", "/repos/{}/{}/git/blobs"),
    ("POST", "/repos/{}/{}/git/trees"),
    ("POST", "/repos/{}/{}/git/commits"),
    ("POST", "/repos/{}/{}/git/refs"),
    ("POST", "/repos/{}/{}/pulls"),
    # token management (appauth.py)
    ("POST", "/app/installations/{}/access_tokens"),
    ("GET", "/app/installations/{}"),
    ("DELETE", "/installation/token"),
    ("GET", "/installation/repositories?per_page=1"),
    ("GET", "/zen"),
)
_SEG = r"[A-Za-z0-9._-]+"
_O = re.escape(OWNER)
_RUNTIME = (
    ("GET", re.compile(r"^/repos/%s/(%s)$" % (_O, _SEG))),
    ("GET", re.compile(r"^/repos/%s/(%s)/git/ref/heads/[A-Za-z0-9._/-]{1,200}$" % (_O, _SEG))),
    ("GET", re.compile(r"^/repos/%s/([a-z0-9-]+)/git/matching-refs/heads/agent/claude-\1-[0-9]{1,6}-$" % _O)),
    ("POST", re.compile(r"^/repos/%s/(%s)/git/(blobs|trees|commits|refs)$" % (_O, _SEG))),
    ("POST", re.compile(r"^/repos/%s/(%s)/pulls$" % (_O, _SEG))),
    ("POST", re.compile(r"^/app/installations/[0-9]{1,20}/access_tokens$")),
    ("GET", re.compile(r"^/app/installations/[0-9]{1,20}$")),
    ("DELETE", re.compile(r"^/installation/token$")),
    ("GET", re.compile(r"^/installation/repositories\?per_page=1$")),
    ("GET", re.compile(r"^/zen$")),
)


def endpoint_allowed(method: str, path: str) -> bool:
    if ".." in path or "//" in path or "#" in path:
        return False
    return any(m == method and rx.match(path) for m, rx in _RUNTIME)


class Client:
    """auth is ('token', <installation token>), ('bearer', <app JWT>) or None (public, unauthenticated
    reads only). Never logged."""

    def __init__(self, api, auth, transport=None):
        self.api = (api or API_URL).rstrip("/")
        if self.api != API_URL:
            raise GitHubError(0, "INIT", api, "api url is hard-coded")
        self._auth = auth
        self.transport = transport or urllib_transport

    def _headers(self):
        h = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "gh-minter",
        }
        if self._auth is not None:
            kind, val = self._auth
            h["Authorization"] = ("Bearer " if kind == "bearer" else "token ") + val
        return h

    def raw(self, method, path, body=None):
        url = path if path.startswith("https://") or path.startswith("http://") else self.api + path
        if not url.startswith(self.api + "/"):
            raise GitHubError(0, method, path, "refusing off-API URL")
        if not endpoint_allowed(method, url[len(self.api):]):
            raise GitHubError(0, method, path, "endpoint not in the allowlist")
        if self._auth is None and method != "GET":
            raise GitHubError(0, method, path, "unauthenticated client is read-only")
        data = json.dumps(body).encode() if body is not None else None
        st, hdrs, b = self.transport(method, url, self._headers(), data)
        try:
            j = json.loads(b) if b else None
        except ValueError:
            j = {"message": b[:200].decode("utf-8", "replace")}
        return st, hdrs, j

    def req(self, method, path, body=None, ok=(200,)):
        st, _, j = self.raw(method, path, body)
        if st not in ok:
            msg = j.get("message") if isinstance(j, dict) else str(j)[:200]
            raise GitHubError(st, method, path, msg)
        return j
