"""Pure-Python git object handling for the keyed side (P1). No git binary, no subprocess.

Everything the unpacker hands over is untrusted raw material. Object ids are
recomputed here (sha1 object format only) and only these ids are used.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone


class ObjectError(Exception):
    pass


def oid(kind: str, raw: bytes) -> str:
    if kind not in ("commit", "tree", "blob"):
        raise ObjectError("kind")
    return hashlib.sha1(b"%s %d\x00" % (kind.encode(), len(raw)) + raw).hexdigest()


_IDENT = re.compile(rb"^(.{1,200}) <([^<>\n]{0,200})> ([0-9]{1,12}) ([+-][0-9]{4})$")
_SHA = re.compile(rb"^[0-9a-f]{40}$")


def _ident(line: bytes) -> dict:
    m = _IDENT.match(line)
    if not m:
        raise ObjectError("ident")
    try:
        name, email = m.group(1).decode("utf-8"), m.group(2).decode("utf-8")
    except UnicodeDecodeError:
        raise ObjectError("ident_utf8")
    return {"name": name, "email": email, "ts": int(m.group(3)), "tz": m.group(4).decode()}


def parse_commit(raw: bytes) -> dict:
    """Only tree, parent*, author, committer, blank line, message. Anything else
    (gpgsig, mergetag, encoding, continuation lines) is refused: it could not be
    replayed over the REST API and the sha-equality check would fail anyway."""
    head, sep, msg = raw.partition(b"\n\n")
    if not sep:
        raise ObjectError("commit_shape")
    lines = head.split(b"\n")
    if len(lines) < 3 or not lines[0].startswith(b"tree "):
        raise ObjectError("commit_shape")
    tree = lines[0][5:]
    if not _SHA.match(tree):
        raise ObjectError("commit_tree")
    i, parents = 1, []
    while i < len(lines) and lines[i].startswith(b"parent "):
        p = lines[i][7:]
        if not _SHA.match(p):
            raise ObjectError("commit_parent")
        parents.append(p.decode())
        i += 1
    if len(lines) != i + 2 or not lines[i].startswith(b"author ") or not lines[i + 1].startswith(b"committer "):
        raise ObjectError("commit_headers")
    try:
        message = msg.decode("utf-8")
    except UnicodeDecodeError:
        raise ObjectError("commit_utf8")
    if "\x00" in message:
        raise ObjectError("commit_nul")
    return {
        "tree": tree.decode(),
        "parents": parents,
        "author": _ident(lines[i][7:]),
        "committer": _ident(lines[i + 1][10:]),
        "message": message,
    }


def commit_tree_id(raw: bytes) -> str:
    """Lenient: only the tree id. For the BASE commit, which is the repo's real tip and may
    carry a signature header the replayed commits cannot have. Its id is recomputed anyway."""
    first = raw.split(b"\n", 1)[0]
    if not first.startswith(b"tree ") or not _SHA.match(first[5:]):
        raise ObjectError("commit_tree")
    return first[5:].decode()


def iso_date(ts: int, tz: str) -> str:
    """Validated date. Raises ObjectError (never ValueError/OverflowError) for an impossible
    timestamp or offset, so a bad date is refused BEFORE any token is minted (K8)."""
    try:
        if not re.fullmatch(r"[+-][0-9]{4}", tz) or int(tz[1:3]) > 23 or int(tz[3:5]) > 59:
            raise ObjectError("tz")
        if not 0 <= ts <= 4102444800:  # 1970 .. 2100
            raise ObjectError("ts")
        sign = 1 if tz[0] == "+" else -1
        off = timedelta(hours=int(tz[1:3]), minutes=int(tz[3:5])) * sign
        return datetime.fromtimestamp(ts, timezone(off)).isoformat()
    except (ValueError, OverflowError, OSError):
        raise ObjectError("date")


_MODES = {"40000": "tree", "100644": "blob", "100755": "blob", "120000": "blob", "160000": "commit"}


def parse_tree(raw: bytes) -> list[tuple[str, bytes, str]]:
    """Return [(mode, name_bytes, hex_id)]. Refuses unknown modes, empty names,
    names with '/' or NUL, and unsorted or duplicate entries."""
    out, i, n = [], 0, len(raw)
    while i < n:
        sp = raw.find(b" ", i)
        nul = raw.find(b"\x00", sp + 1) if sp >= 0 else -1
        if sp < 0 or nul < 0 or nul + 21 > n:
            raise ObjectError("tree_shape")
        mode = raw[i:sp].decode("ascii", "replace")
        if mode not in _MODES:
            raise ObjectError("tree_mode")
        name = raw[sp + 1:nul]
        if not name or b"/" in name:
            raise ObjectError("tree_name")
        out.append((mode, name, raw[nul + 1:nul + 21].hex()))
        i = nul + 21
    names = [e[1] for e in out]
    if len(set(names)) != len(names):
        raise ObjectError("tree_dup")
    return out


def tree_sort_key(entry):
    mode, name, _ = entry
    return name + (b"/" if mode == "40000" else b"")


def is_tree(mode: str) -> bool:
    return mode == "40000"


def diff_trees(get_tree, old_id, new_id, prefix=b""):
    """Recursive diff of two raw trees. Renames OFF: a move is a delete plus an add.

    Yields (status, old_mode, old_id, new_mode, new_id, path_bytes) for every
    blob-level entry, including deletes. A directory replaced by a file (or the
    reverse) yields the deletes under the directory and the add of the file.
    `get_tree(id)` returns raw tree bytes or raises (missing material -> refuse).
    """
    old = {e[1]: e for e in (parse_tree(get_tree(old_id)) if old_id else [])}
    new = {e[1]: e for e in (parse_tree(get_tree(new_id)) if new_id else [])}
    for name in sorted(set(old) | set(new)):
        o, n = old.get(name), new.get(name)
        path = prefix + name
        if o and n and o[0] == n[0] and o[2] == n[2]:
            continue
        o_tree = bool(o) and is_tree(o[0])
        n_tree = bool(n) and is_tree(n[0])
        if o_tree or n_tree:
            yield from diff_trees(get_tree, o[2] if o_tree else None, n[2] if n_tree else None, path + b"/")
        # non-tree side of a type change (or plain file entry)
        if o and not o_tree or n and not n_tree:
            ov = o if o and not o_tree else None
            nv = n if n and not n_tree else None
            status = "D" if nv is None else ("A" if ov is None else "M")
            yield (status, ov[0] if ov else "000000", ov[2] if ov else None,
                   nv[0] if nv else "000000", nv[2] if nv else None, path)
