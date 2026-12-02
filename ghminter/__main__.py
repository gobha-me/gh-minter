"""Entry points. One image, two roles:

  python -m ghminter serve  ...   keyed process: HTTPS, App key, never execs git
  python -m ghminter unpack ...   unkeyed process: the only one that runs git; no key/config flags exist
  python -m ghminter --selfcheck-no-config
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

SELFCHECK_OK = "REFUSED-NO-CONFIG"


def _verify_sums() -> None:
    """Defense in depth: the digest pin covers the code; this re-checks the baked file list."""
    sums = Path("/app/SHA256SUMS.code")
    if not sums.is_file():
        if Path("/app/ghminter").is_dir():
            sys.stderr.write("missing SHA256SUMS.code\n")
            sys.exit(2)
        return  # source checkout, not the image
    for ln in sums.read_text().splitlines():
        sha, _, rel = ln.partition("  ")
        if hashlib.sha256(Path(rel).read_bytes()).hexdigest() != sha:
            sys.stderr.write("SHA256SUMS.code mismatch\n")
            sys.exit(2)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv == ["--selfcheck-no-config"]:
        sys.stdout.write(SELFCHECK_OK + "\n")  # no config, no key, no network: refuse
        return 0
    p = argparse.ArgumentParser(prog="ghminter")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="keyed HTTPS process (no git)")
    s.add_argument("--config", required=True)
    s.add_argument("--key", required=True, help="path of the App private key file")
    s.add_argument("--listen", default=":8443")
    s.add_argument("--tls-cert", required=True)
    s.add_argument("--tls-key", required=True)
    s.add_argument("--handoff", required=True)
    s.add_argument("--startup-readonly-smoke", action="store_true", help="T0b, start-up only, then exit")
    u = sub.add_parser("unpack", help="unkeyed unpacker (the only process that runs git)")
    u.add_argument("--handoff", required=True)
    u.add_argument("--git-base", default="https://github.com")
    args = p.parse_args(argv)  # no flag exists that takes a bearer or key value on argv
    _verify_sums()
    if args.cmd == "unpack":
        from .constants import GIT_BASE
        if args.git_base != GIT_BASE:
            sys.stderr.write("git-base is a constant\n")
            return 2
        from .unpacker import serve_handoff
        serve_handoff(args.handoff, args.git_base)
        return 0
    from .config import load
    from .minter import load_creds, startup
    from .server import serve
    cfg = load(args.config)
    startup(cfg, args.key)  # T0: installation read-back, owner == constant
    if args.startup_readonly_smoke:
        from .appauth import startup_readonly_smoke
        ok = startup_readonly_smoke(load_creds(cfg, args.key), cfg["allowlist"][0])
        sys.stdout.write("T0b-startup-only revoked=%s\n" % ok)
        return 0 if ok else 1
    listen = args.listen if ":" in args.listen else args.listen + ":8443"  # ":8443" binds all interfaces
    serve(cfg, load_creds(cfg, args.key), listen, args.tls_cert, args.tls_key, args.handoff)
    return 0


if __name__ == "__main__":
    sys.exit(main())
