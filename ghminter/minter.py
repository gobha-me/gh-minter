"""Keyed path: validate, hand off, recompute, mint, replay, open PR, revoke. Never execs git (P1)."""
from __future__ import annotations

from pathlib import Path

from . import constants as C
from . import handoff
from .appauth import Creds, InstallationToken, assert_constants, startup_installation_info
from .bundle import parse_header
from .engine import build_plan
from .github import Client
from .policy import Refuse
from .replay import precheck_public, replay_and_open_pr
from .validate import validate_meta


def load_creds(cfg: dict, key_file: str) -> Creds:
    return Creds(cfg["app_id"], cfg["installation_id"], Path(key_file).read_bytes())


def startup(cfg: dict, key_file: str, transport=None) -> dict:
    """T0 only. No request route reaches anything but handle_pr."""
    assert_constants()
    return startup_installation_info(load_creds(cfg, key_file), transport=transport)


def handle_pr(cfg: dict, creds: Creds, meta, bundle: bytes, request_id: str, handoff_root: str, transport=None) -> dict:
    meta = validate_meta(meta, cfg["allowlist"], cfg["lane_ids"], cfg["max_body_bytes"])
    if len(bundle) > cfg["max_bundle_bytes"]:
        raise Refuse("size")
    header = parse_header(bundle, meta["base_sha"])  # prerequisites == [base_sha], I parse it myself
    precheck_public(Client(C.API_URL, None, transport), meta)  # unauthenticated, public repos only
    handoff.put_request(handoff_root, request_id, {"repo": meta["repo"], "base_sha": meta["base_sha"], "branch": meta["branch"]}, bundle)
    try:
        wait = min(cfg["request_timeout_s"], C.UNPACK_TIMEOUT_S + 30)
        manifest = handoff.wait_manifest(handoff_root, request_id, wait)  # untrusted data
        plan = build_plan(manifest, meta, header, cfg, handoff_root, request_id)
    finally:
        handoff.cleanup_request(handoff_root, request_id)
    assert_constants()  # per request, before the token POST
    token = InstallationToken(creds, [meta["repo"]], transport=transport,
                              revoke_tries=cfg["revoke_tries"], revoke_delay_s=cfg["revoke_delay_s"])
    try:
        client = token.__enter__()
        result = replay_and_open_pr(client, meta, plan, request_id)
    finally:
        token.__exit__(None, None, None)
    result["revoke_confirmed"] = token.revoke_confirmed
    return result
