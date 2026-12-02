"""`unpack` subcommand: the ONLY process that runs git (P1). It has no App key, no TLS key
and no config, and it accepts no flag that could point at one.

It turns a bundle into raw material (raw commit bytes, raw tree bytes, raw blob bytes)
for the keyed side to recompute and validate. Its own conclusions are not trusted.
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from . import constants as C
from . import handoff
from .bundle import parse_header
from .policy import Refuse

_MAX_OBJECTS = 5000
_GIT_CONFIG = (
    "transfer.fsckObjects=true", "fetch.fsckObjects=true", "receive.fsckObjects=true",
    "core.hooksPath=/dev/null", "protocol.allow=never", "core.fsmonitor=false",
    "core.symlinks=false", "core.protectNTFS=true", "core.protectHFS=true",
    "gc.auto=0", "advice.detachedHead=false", "credential.helper=",
)


def _env(home: str) -> dict:
    return {
        "PATH": "/usr/bin:/bin", "HOME": home, "LANG": "C", "LC_ALL": "C",
        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_ATTR_NOSYSTEM": "1",
        "GIT_OPTIONAL_LOCKS": "0",
    }


class Git:
    """A throwaway BARE repo. No checkout, no worktree, no hooks, no filters, no credentials."""

    def __init__(self, repo: str, home: str, deadline: float):
        self.repo, self.home, self.deadline = repo, home, deadline

    def run(self, *args, extra=(), env_extra=None, stdin=None) -> bytes:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise Refuse("unpack_timeout")
        cmd = ["git", "--git-dir", self.repo]
        for kv in _GIT_CONFIG + ("safe.directory=" + self.repo,) + tuple(extra):
            cmd += ["-c", kv]
        cmd += list(args)
        env = _env(self.home)
        env.update(env_extra or {})
        try:
            p = subprocess.run(cmd, input=stdin, capture_output=True, timeout=left, env=env, cwd=self.home, check=False)
        except subprocess.TimeoutExpired:
            raise Refuse("unpack_timeout")  # subprocess.run kills the child
        if p.returncode != 0:
            # stderr is never forwarded (could carry paths); only a code.
            raise Refuse("unpack_git")
        return p.stdout


def _parse_difftree(out: bytes):
    """`diff-tree -r -t --raw -z`: ':old new oid1 oid2 S\0path\0' records."""
    parts = out.split(b"\x00")
    i, res = 0, []
    while i + 1 < len(parts) and parts[i].startswith(b":"):
        meta = parts[i][1:].split(b" ")
        if len(meta) != 5:
            raise Refuse("unpack_difftree")
        res.append((meta[0].decode(), meta[1].decode(), meta[2].decode(), meta[3].decode(), parts[i + 1]))
        i += 2
    return res


def unpack_one(req_dir: Path, out_tmp: Path, git_base: str = C.GIT_BASE, timeout_s: int = C.UNPACK_TIMEOUT_S) -> None:
    """Process in/<rid> into out_tmp. Raises Refuse. Everything runs under a hard deadline."""
    deadline = time.monotonic() + timeout_s
    meta = json.loads(handoff.read_regular(req_dir / "meta.json", 4096))
    repo, base_sha = meta.get("repo"), meta.get("base_sha")
    if not isinstance(repo, str) or not C.REPO_RE.fullmatch(repo) or not isinstance(base_sha, str) or not C.SHA1_RE.fullmatch(base_sha):
        raise Refuse("unpack_meta")
    bundle_path = req_dir / "bundle"
    bundle = handoff.read_regular(bundle_path, C.MAX_BUNDLE_BYTES)
    hdr = parse_header(bundle, base_sha)  # prerequisites == [base_sha], one ref
    work = tempfile.mkdtemp(prefix="unpack-", dir=os.environ.get("TMPDIR", "/tmp"))
    try:
        os.chmod(work, 0o700)
        bare = os.path.join(work, "r.git")
        local_bundle = os.path.join(work, "in.bundle")
        Path(local_bundle).write_bytes(bundle)  # literal local path for the one file fetch below
        subprocess.run(["git", "init", "-q", "--bare", "--template=", bare], check=True, capture_output=True, env=_env(work), timeout=30)
        g = Git(bare, work, deadline)
        # P9: token-less depth-1 fetch of base_sha from the public URL built here from the allowlisted repo.
        url = "%s/%s/%s.git" % (git_base, C.OWNER, repo)
        g.run("fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", url, base_sha,
              extra=("protocol.https.allow=always",), env_extra={"GIT_ALLOW_PROTOCOL": "https"})
        # Bundle transport needs the minimum exception: protocol.file for that one command, literal path.
        g.run("fetch", "--quiet", "--no-tags", "--no-recurse-submodules", local_bundle, "%s:refs/bundle/head" % hdr["ref"],
              extra=("protocol.file.allow=always",), env_extra={"GIT_ALLOW_PROTOCOL": "file"})
        head = g.run("rev-parse", "--verify", "refs/bundle/head^{commit}").decode().strip()
        if head != hdr["head_sha"]:
            raise Refuse("unpack_head")
        lines = g.run("rev-list", "--reverse", "--topo-order", "--parents", "%s..%s" % (base_sha, head)).decode().split("\n")
        chain = [ln.split() for ln in lines if ln.strip()]
        if not chain or len(chain) > C.MAX_COMMITS:
            raise Refuse("unpack_commits")
        manifest = {"base_sha": base_sha, "head_sha": head, "commits": [], "trees": {}, "blobs": [], "reported_ids": []}
        budget = [C.MAX_MANIFEST_BYTES]
        objdir = out_tmp / "objects"
        objdir.mkdir()
        os.chmod(objdir, 0o777)
        seen = set()

        blob_left = [C.MAX_BUNDLE_BYTES]

        def raw(kind, oid_):
            # K3: ask for the size FIRST and refuse before reading anything over budget.
            size_s = g.run("cat-file", "-s", oid_).decode().strip()
            if not size_s.isdigit() or int(size_s) > budget[0] or (kind == "blob" and int(size_s) > blob_left[0]):
                raise Refuse("unpack_size")
            if kind == "blob":
                blob_left[0] -= int(size_s)
            data = g.run("cat-file", kind, oid_)
            budget[0] -= len(data)
            if budget[0] < 0:
                raise Refuse("unpack_size")
            return data

        def add_tree(oid_):
            if oid_ in seen or oid_ == "0" * 40:
                return
            seen.add(oid_)
            manifest["trees"][oid_] = base64.b64encode(raw("tree", oid_)).decode()
            if len(seen) > _MAX_OBJECTS:
                raise Refuse("unpack_size")

        base_raw = raw("commit", base_sha)
        manifest["base_commit_b64"] = base64.b64encode(base_raw).decode()
        add_tree(g.run("rev-parse", "--verify", base_sha + "^{tree}").decode().strip())
        prev = base_sha
        for fields in chain:
            cid, parents = fields[0], fields[1:]
            if parents != [prev]:
                raise Refuse("unpack_nonlinear")
            manifest["commits"].append({"reported_id": cid, "raw_b64": base64.b64encode(raw("commit", cid)).decode()})
            add_tree(g.run("rev-parse", "--verify", cid + "^{tree}").decode().strip())
            out = g.run("diff-tree", "-r", "-t", "--no-renames", "--raw", "-z", "--no-abbrev", prev, cid)
            for old_mode, new_mode, old_id, new_id, _path in _parse_difftree(out):
                for mode, oid_ in ((old_mode, old_id), (new_mode, new_id)):
                    if mode == "040000":
                        add_tree(oid_)
                if new_mode in C.ALLOWED_MODES and new_id not in manifest["reported_ids"]:
                    manifest["reported_ids"].append(new_id)
                    data = raw("blob", new_id)
                    fd = os.open(str(objdir / new_id), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o666)
                    with os.fdopen(fd, "wb") as f:
                        f.write(data)
                    os.chmod(objdir / new_id, 0o666)
                    manifest["blobs"].append(new_id)
            prev = cid
        (out_tmp / "manifest.json").write_bytes(json.dumps(manifest, separators=(",", ":")).encode())
        os.chmod(out_tmp / "manifest.json", 0o666)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _fail(out_tmp: Path, code: str) -> None:
    (out_tmp / "error.json").write_text(json.dumps({"code": code}))
    os.chmod(out_tmp / "error.json", 0o666)


def process(root: str, rid: str, git_base: str = C.GIT_BASE, timeout_s: int = C.UNPACK_TIMEOUT_S) -> None:
    req = Path(root) / "in" / rid
    tmp, final = Path(root) / "out" / (".tmp-" + rid), Path(root) / "out" / rid
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(mode=0o777)
    os.chmod(tmp, 0o777)
    try:
        unpack_one(req, tmp, git_base, timeout_s)
    except Refuse as e:
        _fail(tmp, e.code)
    except Exception:
        _fail(tmp, "error")
    finally:
        shutil.rmtree(req, ignore_errors=True)  # in/<rid> is removed whatever happened
    os.rename(tmp, final)


def _refuse_if_key_visible() -> None:
    # Defense in depth: the unpack path has no business seeing any key material.
    for k in os.environ:
        if k.upper().startswith(("GHMINTER_KEY", "GITHUB_APP", "GH_TOKEN", "GITHUB_TOKEN")):
            raise SystemExit("unpack: refusing to run with credential environment")


def serve_handoff(root: str, git_base: str = C.GIT_BASE, once: bool = False, poll_s: float = 0.3) -> None:
    _refuse_if_key_visible()
    handoff.ensure_layout(root)
    last_clean = 0.0
    while True:
        if time.time() - last_clean > 60:
            handoff.clean_stale(root)
            last_clean = time.time()
        did = False
        for p in sorted((Path(root) / "in").iterdir()):
            if p.name.startswith(".") or not C.REQUEST_ID_RE.fullmatch(p.name) or p.is_symlink() or not p.is_dir():
                continue
            process(root, p.name, git_base)
            did = True
        if once:
            return
        if not did:
            time.sleep(poll_s)
