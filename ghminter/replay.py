"""REST replay of the validated plan, create-only ref, open PR. No merge, no ref delete or patch,
no reviews, no workflow endpoints. The replayed ids are compared to the locally recomputed ones."""
from __future__ import annotations

import base64

from . import objects as O
from .constants import OWNER
from .github import Client
from .policy import Refuse
from .validate import expected_branch, pr_footer

# The endpoint table lives in github.py (ALLOWED_TEMPLATES) and is enforced at runtime in Client.raw.


def repo_state(client: Client, repo: str) -> dict:
    info = client.req("GET", "/repos/%s/%s" % (OWNER, repo))
    if info.get("archived") or info.get("private") or (info.get("owner") or {}).get("login") != OWNER:
        raise Refuse("repo_state")
    return info


def default_tip(client: Client, repo: str, default: str) -> str:
    ref = client.req("GET", "/repos/%s/%s/git/ref/heads/%s" % (OWNER, repo, default))
    return (ref.get("object") or {}).get("sha")


def matching_claude_refs(client: Client, repo: str, issue: str) -> list:
    path = "/repos/%s/%s/git/matching-refs/heads/agent/claude-%s-%s-" % (OWNER, repo, repo, issue)
    st, _, j = client.raw("GET", path)
    if st == 404:
        return []
    if st != 200 or not isinstance(j, list):
        raise Refuse("ref_lookup")
    return j


def precheck_public(client: Client, meta: dict) -> str:
    """Before handoff, unauthenticated (public repos only): base_sha must be the live default tip."""
    info = repo_state(client, meta["repo"])
    default = info.get("default_branch")
    if not default or default == meta["branch"]:
        raise Refuse("default_branch")
    if default_tip(client, meta["repo"], default) != meta["base_sha"]:
        raise Refuse("stale_base")
    return default


def replay_and_open_pr(client: Client, meta: dict, plan: dict, request_id: str) -> dict:
    repo = meta["repo"]
    base = "/repos/%s/%s/git" % (OWNER, repo)
    info = repo_state(client, repo)
    default = info.get("default_branch")
    if meta["branch"] != expected_branch(repo, meta["issue"], meta["slug"]) or meta["branch"] == default:
        raise Refuse("branch")
    if default_tip(client, repo, default) != meta["base_sha"] or plan["base_sha"] != meta["base_sha"]:
        raise Refuse("stale_base")
    if matching_claude_refs(client, repo, meta["issue"]):
        raise Refuse("branch_exists")

    # What was validated is what is pushed: blobs, then trees bottom-up, then commits.
    for bid, data in plan["blobs"].items():
        r = client.req("POST", base + "/blobs", {"content": base64.b64encode(data).decode(), "encoding": "base64"}, ok=(201,))
        if r.get("sha") != bid:
            raise Refuse("sha_mismatch")
    for tid in plan["tree_order"]:
        entries = [{"path": name.decode("utf-8"), "mode": mode.rjust(6, "0"),
                    "type": "tree" if O.is_tree(mode) else "blob", "sha": child}
                   for mode, name, child in plan["trees"][tid]]
        r = client.req("POST", base + "/trees", {"tree": entries}, ok=(201,))
        if r.get("sha") != tid:
            raise Refuse("sha_mismatch")
    for c in plan["commits"]:
        body = {
            "message": c["message"], "tree": c["tree"], "parents": [c["parent"]],
            "author": {"name": c["author"]["name"], "email": c["author"]["email"], "date": c["author_date"]},
            "committer": {"name": c["committer"]["name"], "email": c["committer"]["email"], "date": c["committer_date"]},
        }
        r = client.req("POST", base + "/commits", body, ok=(201,))
        if r.get("sha") != c["id"]:  # must hold BEFORE the ref exists
            raise Refuse("sha_mismatch")

    # Create-only ref (GitHub 422 if it exists).
    st, _, _ = client.raw("POST", base + "/refs", {"ref": "refs/heads/%s" % meta["branch"], "sha": plan["head_sha"]})
    if st == 422:
        raise Refuse("ref_exists")
    if st not in (200, 201):
        raise Refuse("ref_create")

    body = meta["body"].rstrip() + "\n\n" + pr_footer(meta["model"], request_id)  # footer last
    pr = client.req("POST", "/repos/%s/%s/pulls" % (OWNER, repo),
                    {"title": meta["title"], "head": meta["branch"], "base": default, "body": body, "draft": False}, ok=(201,))
    return {"pr_url": pr.get("html_url"), "number": pr.get("number"), "head_sha": plan["head_sha"],
            "branch": meta["branch"], "request_id": request_id,
            "forge_action_line": "Forge-Action: gh-minter " + request_id}
