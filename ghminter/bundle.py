"""Bundle header parsing (P9). Text only: this module never parses the pack."""
from __future__ import annotations

import re

from . import constants as C
from .policy import Refuse

_HEAD_LIMIT = 4096
_PREREQ = re.compile(rb"^-([0-9a-f]{40})( [^\n\x00]{0,200})?$")
_REF = re.compile(rb"^([0-9a-f]{40}) (refs/heads/[A-Za-z0-9._/-]{1,200})$")


def parse_header(bundle: bytes, base_sha: str) -> dict:
    """Return {"head_sha", "ref"}. Prerequisites must be EXACTLY [base_sha]:
    zero, two, or a different one is refused. Only v2 (sha1) bundles."""
    end = bundle.find(b"\n\n", 0, _HEAD_LIMIT)
    if end < 0 or not bundle.startswith(b"# v2 git bundle\n"):
        raise Refuse("bundle_header")
    lines = bundle[len(b"# v2 git bundle\n"):end].split(b"\n")
    prereqs, refs = [], []
    for ln in lines:
        m = _PREREQ.match(ln)
        if m:
            prereqs.append(m.group(1).decode())
            continue
        m = _REF.match(ln)
        if m and b".." not in m.group(2):
            refs.append((m.group(1).decode(), m.group(2).decode()))
            continue
        raise Refuse("bundle_header")
    if prereqs != [base_sha]:
        raise Refuse("bundle_prereq")
    if len(refs) != 1:
        raise Refuse("bundle_refs")
    if not C.SHA1_RE.fullmatch(refs[0][0]):
        raise Refuse("bundle_header")
    return {"head_sha": refs[0][0], "ref": refs[0][1]}
