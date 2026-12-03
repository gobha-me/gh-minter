"""Offline request fixtures and an independent Git object oracle."""

import base64
from copy import deepcopy
from datetime import datetime
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ghminter import appauth, config, handoff, minter

ROOT = Path(__file__).resolve().parents[1]
OWNER = "gobha-me"
REPO = "sample-292"
ISSUE = "123"
SLUG = "2fa-fix"
BRANCH = f"agent/claude-{REPO}-{ISSUE}-{SLUG}"
MODEL = "test-model.1"
TRAILER = f"Agent: Claude ({MODEL}, Argus lane)"
IDENT = "Claude (Argus lane) <claude-argus-lane@users.noreply.github.com>"
DATE = "1700000000 +0000"
RID = "1234abcd5678ef90"
OTHER = "f" * 40
API = "https://api.github.com"
TOKEN = "ghs_" + "TESTFIXTURE" * 3
JWT = "TEST-APP-JWT-CANARY"
BEARER = "local-fixture-bearer"
PERMS = {"contents": "write", "pull_requests": "write"}
CREDS = SimpleNamespace(app_id="100", installation_id="200", _key=object())
PROJECT = f"/repos/{OWNER}/{REPO}"


def config_data(**extra):
    return dict(app_id="100", installation_id="200", repo_allowlist=[REPO],
                lane_ids=["lane-local"],
                lane_bearer_sha256=[hashlib.sha256(BEARER.encode()).hexdigest()], **extra)


def cfg(**extra):
    return config.parse(config_data(**extra))


def meta(base=OTHER, **extra):
    return dict(dict(lane_id="lane-local", run_id="run.42", repo=REPO, issue=ISSUE,
                     slug=SLUG, branch=BRANCH, title="Update sample", body="Sample notes.",
                     model=MODEL, base_sha=base), **extra)


def oid(kind, raw):
    header = f"{kind} {len(raw)}".encode("ascii")
    return hashlib.sha1(header + b"\0" + raw).hexdigest()


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def tree_bytes(entries):
    return b"".join(mode.encode() + b" " + name + b"\0" + bytes.fromhex(sha)
                    for mode, name, sha in entries)


def commit_bytes(tree, parents, *, author=IDENT, committer=IDENT, author_date=DATE,
                 commit_date=DATE, message=None):
    parent_lines = "".join(f"parent {p}\n" for p in parents)
    if message is None:
        message = f"Update sample\n\n{TRAILER}\n"
    return (f"tree {tree}\n{parent_lines}author {author} {author_date}\n"
            f"committer {committer} {commit_date}\n\n{message}").encode("utf-8")


def bundle_header(base, head, *, prereqs=None, refs=None, version=2, note="fixture"):
    prereqs = [base] if prereqs is None else prereqs
    refs = [(head, f"refs/heads/{BRANCH}")] if refs is None else refs
    lines = [f"# v{version} git bundle"]
    lines.extend(f"-{sha} {note}" for sha in prereqs)
    lines.extend(f"{sha} {ref}" for sha, ref in refs)
    return ("\n".join(lines) + "\n\n").encode() + b"fixture pack placeholder"


class PlanFixture:
    """Raw manifest inputs. The normal keyed path reads the same files as in production."""

    def __init__(self, base_files=None):
        self.trees = {}
        self.blobs = {}
        self.commits = []
        base_tree = self.tree({} if base_files is None else base_files)
        self.base_raw = commit_bytes(base_tree, [], message="Fixture base\n")
        self.tip = self.base = oid("commit", self.base_raw)

    def tree(self, files):
        entries = []
        folders = {}
        for path, value in files.items():
            if isinstance(path, str):
                path = path.encode()
            name, sep, rest = path.partition(b"/")
            if sep:
                folders.setdefault(name, {})[rest] = value
                continue
            mode, value = value if isinstance(value, tuple) else ("100644", value)
            if isinstance(value, bytes):
                sha = oid("blob", value)
                self.blobs[sha] = value
            else:
                sha = value
            entries.append((mode, name, sha))
        entries.extend(("40000", name, self.tree(child)) for name, child in folders.items())
        raw = tree_bytes(sorted(entries, key=lambda item: item[1] + (b"/" if item[0] == "40000" else b"")))
        sha = oid("tree", raw)
        self.trees[sha] = raw
        return sha

    def add(self, files, *, parents=None, **kwargs):
        raw = commit_bytes(self.tree(files), [self.tip] if parents is None else parents, **kwargs)
        self.tip = oid("commit", raw)
        self.commits.append({"reported_id": self.tip, "raw_b64": b64(raw)})
        return self

    def manifest(self):
        return {"base_commit_b64": b64(self.base_raw), "base_sha": self.base, "head_sha": self.tip,
                "commits": deepcopy(self.commits), "trees": {k: b64(v) for k, v in self.trees.items()},
                "blobs": list(self.blobs), "reported_ids": list(self.blobs)}

    def publish(self, root, rid, manifest=None, blobs=None):
        out = Path(root) / "out" / rid
        objects = out / "objects"
        objects.mkdir(parents=True)
        for sha, data in (self.blobs if blobs is None else blobs).items():
            (objects / sha).write_bytes(data)
        record = self.manifest() if manifest is None else manifest
        (out / "manifest.json").write_text(json.dumps(record), encoding="utf-8")

    def run(self, root, *, api=None, request=None, bundle=None, manifest=None, blobs=None, settings=None):
        handoff.ensure_layout(root)
        api = api if api is not None else StubGitHub(self.base)
        request = request if request is not None else meta(self.base)
        bundle = bundle if bundle is not None else bundle_header(self.base, self.tip)
        put = handoff.put_request

        def respond(root, rid, request, bundle):
            put(root, rid, request, bundle)
            self.publish(root, rid, manifest, blobs)

        with (patch.object(appauth, "app_jwt", return_value=JWT),
              patch.object(handoff, "put_request", side_effect=respond)):
            return minter.handle_pr(settings or cfg(), CREDS, request, bundle, RID, root, transport=api)


class StubGitHub:
    def __init__(self, tip, *, authenticated_tip=None, default="main", refs=(), wrong_sha=None,
                 permissions=None, repositories=None, ref_status=201, revoke_probe=401):
        self.tip, self.default = tip, default
        self.authenticated_tip = authenticated_tip or tip
        self.refs = list(refs)
        self.wrong_sha = wrong_sha
        self.permissions = dict(PERMS, metadata="read") if permissions is None else permissions
        self.repositories = [REPO] if repositories is None else repositories
        self.ref_status, self.revoke_probe = ref_status, revoke_probe
        self.calls = []

    @property
    def mint_posts(self):
        return [c for c in self.calls if c[:2] == ("POST", "/app/installations/200/access_tokens")]

    @property
    def writes(self):
        return [c for c in self.calls if c[0] == "POST" and c[1].startswith("/repos/")]

    def __call__(self, method, url, headers, data):
        if not url.startswith(API + "/"):
            raise AssertionError(f"unexpected transport URL {url}")
        path = url[len(API):]
        body = json.loads(data) if data is not None else None
        authorization = headers.get("Authorization")
        self.calls.append((method, path, authorization, body))
        if method == "GET" and path == PROJECT:
            payload = {"owner": {"login": OWNER}, "private": False, "archived": False,
                       "default_branch": self.default}
            status = 200
        elif method == "GET" and path == PROJECT + "/git/ref/heads/" + self.default:
            status, payload = 200, {"object": {"sha": self.authenticated_tip if authorization else self.tip}}
        elif method == "GET" and path == PROJECT + f"/git/matching-refs/heads/agent/claude-{REPO}-{ISSUE}-":
            status, payload = 200, [{"ref": f"refs/heads/{ref}"} for ref in self.refs]
        elif method == "POST" and path == "/app/installations/200/access_tokens":
            assert authorization == f"Bearer {JWT}"
            status, payload = 201, {"token": TOKEN, "permissions": self.permissions,
                                    "repositories": [{"name": r} for r in self.repositories]}
        elif method == "DELETE" and path == "/installation/token":
            assert authorization == f"token {TOKEN}"
            status, payload = 204, None
        elif method == "GET" and path == "/installation/repositories?per_page=1":
            assert authorization == f"token {TOKEN}"
            status, payload = self.revoke_probe, {}
        elif method == "POST" and path.startswith(PROJECT + "/git/"):
            assert authorization == f"token {TOKEN}"
            kind = path.rsplit("/", 1)[1][:-1]
            if kind == "ref":
                status, payload = self.ref_status, {}
            else:
                status, payload = 201, {"sha": self.object_sha(kind, body)}
        elif method == "POST" and path == PROJECT + "/pulls":
            assert authorization == f"token {TOKEN}"
            status, payload = 201, {"number": 47, "html_url": f"https://github.com/{OWNER}/{REPO}/pull/47"}
        else:
            raise AssertionError(f"unexpected transport call {method} {path}")
        return status, {}, json.dumps(payload).encode()

    def object_sha(self, kind, body):
        if self.wrong_sha == kind:
            return OTHER
        if kind == "blob":
            raw = base64.b64decode(body["content"], validate=True)
        elif kind == "tree":
            raw = tree_bytes([(e["mode"].lstrip("0"), e["path"].encode(), e["sha"]) for e in body["tree"]])
        elif kind == "commit":
            dates = {who: body[who]["date"] for who in ("author", "committer")}
            def git_date(date):
                parsed = datetime.fromisoformat(date)
                return f"{int(parsed.timestamp())} {parsed:%z}"

            identity = {who: f'{body[who]["name"]} <{body[who]["email"]}>' for who in dates}
            raw = commit_bytes(body["tree"], body["parents"], **identity, message=body["message"],
                               author_date=git_date(dates["author"]), commit_date=git_date(dates["committer"]))
        else:
            raise AssertionError(f"unexpected object type {kind}")
        return oid(kind, raw)
