"""File handoff between the keyed process and the unpacker (P1).

Layout under --handoff:
    in/<request_id>/{bundle,meta.json}    written by the keyed side (atomic rename)
    out/<request_id>/manifest.json + objects/<id>   written by the unpacker (atomic rename)

The keyed side treats everything in out/ as untrusted data. Files are opened
with O_NOFOLLOW, must be regular, and are size-checked before they are read.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import time
from pathlib import Path

from . import constants as C
from .policy import Refuse

STALE_S = 900


def ensure_layout(root: str) -> None:
    for sub in ("in", "out"):
        p = Path(root) / sub
        p.mkdir(parents=True, exist_ok=True)
        os.chmod(p, 0o777)  # two uids share this dir; no sticky bit so each side can clean up


def _open_regular(path: Path, cap: int) -> bytes:
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > cap:
            raise Refuse("handoff_file")
        with os.fdopen(fd, "rb", closefd=False) as f:
            data = f.read(cap + 1)
        if len(data) > cap:
            raise Refuse("handoff_file")
        return data
    finally:
        os.close(fd)


def read_regular(path: Path, cap: int) -> bytes:
    try:
        return _open_regular(path, cap)
    except OSError:
        raise Refuse("handoff_file")


def _write(path: Path, data: bytes) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o666)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(path, 0o666)


def put_request(root: str, rid: str, meta: dict, bundle: bytes) -> None:
    if not C.REQUEST_ID_RE.fullmatch(rid) or len(bundle) > C.MAX_BUNDLE_BYTES:
        raise Refuse("handoff_request")
    base = Path(root) / "in"
    tmp, final = base / (".tmp-" + rid), base / rid
    tmp.mkdir(mode=0o777)
    os.chmod(tmp, 0o777)
    _write(tmp / "bundle", bundle)
    _write(tmp / "meta.json", json.dumps(meta, separators=(",", ":")).encode())
    os.rename(tmp, final)  # atomic publish


def wait_manifest(root: str, rid: str, timeout_s: float, poll_s: float = 0.2) -> dict:
    """Return the parsed (still untrusted) manifest dict, or raise Refuse."""
    out = Path(root) / "out" / rid
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if out.is_dir() and not out.is_symlink():
            err = out / "error.json"
            if err.exists():
                try:
                    code = json.loads(read_regular(err, 4096)).get("code", "unpacker")
                except (ValueError, AttributeError):
                    code = "unpacker"
                code = code if isinstance(code, str) and code.isidentifier() and len(code) < 40 else "error"
                raise Refuse(code if code.startswith("unpack_") else "unpack_" + code)
            m = out / "manifest.json"
            if m.exists():
                try:
                    return json.loads(read_regular(m, C.MAX_MANIFEST_BYTES))
                except ValueError:
                    raise Refuse("manifest_json")
        time.sleep(poll_s)
    raise Refuse("unpack_timeout")


def read_object_file(root: str, rid: str, oid_hex: str, cap: int) -> bytes:
    if not C.SHA1_RE.fullmatch(oid_hex):
        raise Refuse("manifest")
    return read_regular(Path(root) / "out" / rid / "objects" / oid_hex, cap)


def cleanup_request(root: str, rid: str) -> None:
    for sub in ("in", "out"):
        shutil.rmtree(Path(root) / sub / rid, ignore_errors=True)
        shutil.rmtree(Path(root) / sub / (".tmp-" + rid), ignore_errors=True)


def clean_stale(root: str, now=None, max_age=STALE_S) -> int:
    now = now or time.time()
    n = 0
    for sub in ("in", "out"):
        d = Path(root) / sub
        if not d.is_dir():
            continue
        for p in d.iterdir():
            try:
                if now - p.lstat().st_mtime > max_age:
                    shutil.rmtree(p, ignore_errors=True) if p.is_dir() and not p.is_symlink() else p.unlink()
                    n += 1
            except OSError:
                pass
    return n
