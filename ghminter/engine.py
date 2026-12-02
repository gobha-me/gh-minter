"""Keyed-side validation of the unpacker's raw material (P1, P2, P4, P6, P9).

Nothing here trusts a conclusion from the unpacker. Every object id is recomputed
in pure Python; the plan returned is the single in-memory structure that is
checked AND replayed (no second read, no second parse).
"""
from __future__ import annotations

import base64
import binascii

from . import handoff
from . import objects as O
from . import policy as P
from . import constants as C
from .policy import Refuse


def _b64(s) -> bytes:
    if not isinstance(s, str):
        raise Refuse("manifest")
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise Refuse("manifest")


def build_plan(manifest, meta: dict, header: dict, cfg: dict, handoff_root: str, rid: str) -> dict:
    """Return {"commits": [...], "trees": {id: entries}, "blobs": {id: bytes}, "head_sha", "base_sha", "files"}."""
    if not isinstance(manifest, dict):
        raise Refuse("manifest")
    base_sha = meta["base_sha"]
    # --- base commit, recomputed
    base_raw = _b64(manifest.get("base_commit_b64"))
    if O.oid("commit", base_raw) != base_sha:
        raise Refuse("base_mismatch")
    try:
        base = {"tree": O.commit_tree_id(base_raw)}
    except O.ObjectError:
        raise Refuse("base_commit")
    # --- trees: key by OUR id, never the reported one
    raw_trees = manifest.get("trees")
    if not isinstance(raw_trees, dict) or len(raw_trees) > 5000:
        raise Refuse("manifest")
    trees: dict[str, bytes] = {}
    budget = cfg["max_bundle_bytes"] + C.MAX_MANIFEST_BYTES // 2
    for _reported, b in raw_trees.items():
        raw = _b64(b)
        budget -= len(raw)
        if budget < 0:
            raise Refuse("manifest_size")
        trees[O.oid("tree", raw)] = raw

    def get_tree(i):
        if i not in trees:
            raise Refuse("manifest_missing_tree")
        return trees[i]

    # --- commit chain
    raw_commits = manifest.get("commits")
    if not isinstance(raw_commits, list) or not raw_commits or len(raw_commits) > cfg["max_commits"]:
        raise Refuse("commit_count")
    prev_id, prev_tree = base_sha, base["tree"]
    commits, files, blob_bytes = [], 0, 0
    blobs: dict[str, bytes] = {}
    for item in raw_commits:
        if not isinstance(item, dict):
            raise Refuse("manifest")
        raw = _b64(item.get("raw_b64"))
        cid = O.oid("commit", raw)
        try:
            c = O.parse_commit(raw)
        except O.ObjectError as e:
            raise Refuse("commit_shape", str(e))
        if c["parents"] != [prev_id]:
            raise Refuse("nonlinear")  # no merges, no reorder, parent is the previous recomputed id
        P.check_message(c["message"])
        last = c["message"].rstrip("\n").split("\n")[-1]
        if last != "%s%s%s" % (C.ATTRIBUTION_PREFIX, meta["model"], C.ATTRIBUTION_SUFFIX):
            raise Refuse("attribution_model")
        for who in ("author", "committer"):
            P.check_identity(c[who], cfg["refuse_identities"])
        try:  # K8: dates are validated here, before the mint; replay reuses these strings
            dates = {w: O.iso_date(c[w]["ts"], c[w]["tz"]) for w in ("author", "committer")}
        except O.ObjectError:
            raise Refuse("commit_shape", "date")
        # P2: recursive tree diff vs the parent, renames OFF, deletes included.
        for status, om, oi, nm, ni, path_b in O.diff_trees(get_tree, prev_tree, c["tree"]):
            files += 1
            if files > cfg["max_files"]:
                raise Refuse("too_many_files")
            P.check_entry(status, om, nm, path_b, cfg["extra_refuse"])
            if ni and ni not in blobs:
                data = handoff.read_object_file(handoff_root, rid, ni, cfg["max_bundle_bytes"])
                blob_bytes += len(data)
                if blob_bytes > cfg["max_bundle_bytes"]:
                    raise Refuse("blob_size")
                if O.oid("blob", data) != ni:
                    raise Refuse("blob_id_mismatch")
                if P.has_secret(data):
                    raise Refuse("secret_scan", paths=[path_b.decode("utf-8", "replace")])
                blobs[ni] = data
        commits.append({"id": cid, "tree": c["tree"], "parent": prev_id, "author": c["author"],
                        "committer": c["committer"], "message": c["message"],
                        "author_date": dates["author"], "committer_date": dates["committer"]})
        prev_id, prev_tree = cid, c["tree"]
    if prev_id != header["head_sha"]:
        raise Refuse("head_mismatch")  # the bundle's own head must equal what we validated
    # --- trees to replay: everything reachable from each commit root through provided trees,
    # parsed once, case-collision checked on the NEW side.
    parsed: dict[str, list] = {}
    order: list[str] = []

    def walk(tid):
        if tid in parsed or tid not in trees:
            return
        ents = O.parse_tree(trees[tid])
        P.check_case_collision([e[1] for e in ents])
        parsed[tid] = ents
        for mode, _name, child in ents:
            if O.is_tree(mode):
                walk(child)
        order.append(tid)  # post-order: children first

    for c in commits:
        if c["tree"] not in trees:
            raise Refuse("manifest_missing_tree")
        walk(c["tree"])
    return {"commits": commits, "trees": parsed, "tree_order": order, "blobs": blobs,
            "head_sha": prev_id, "base_sha": base_sha, "files": files}
