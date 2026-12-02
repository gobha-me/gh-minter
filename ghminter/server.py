"""HTTPS front door for `serve`. One request in flight. Does not exec git and never returns tokens.

/livez   process alive, no network (liveness probe)
/healthz readiness: includes a GitHub egress self-test (readiness only, never liveness)
"""
from __future__ import annotations

import base64
import json
import ssl
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

from . import constants as C
from .auth import bearer_ok, parse_authorization
from .github import Client
from .logjson import line as logline
from .minter import handle_pr
from .policy import Refuse


class State:
    cfg: dict = {}
    creds = None
    handoff_root = "/run/handoff"
    transport = None
    lock = threading.Lock()
    hour: list = []
    egress_ok = (0.0, False)


def egress_selftest(transport=None) -> bool:
    """Unauthenticated read of a public endpoint. Cached for 30 s."""
    now = time.time()
    if now - State.egress_ok[0] < 30:
        return State.egress_ok[1]
    try:
        st, _, _ = Client(C.API_URL, None, transport).raw("GET", "/zen")
        ok = st == 200
    except Exception:
        ok = False
    State.egress_ok = (now, ok)
    return ok


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # K2: the TLS handshake runs lazily in THIS handler thread, so this timeout also bounds a
    # connection that never speaks TLS. StreamRequestHandler applies it to the socket.
    timeout = 30

    def log_message(self, fmt, *args):
        return  # no default access log (could include headers)

    def _send(self, code: int, obj: dict):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/livez":
            self._send(200, {"ok": True})
        elif path == "/healthz":
            ok = egress_selftest(State.transport)
            self._send(200 if ok else 503, {"ok": ok})
        else:
            self._send(404, {"ok": False, "code": "not_found"})

    def do_POST(self):
        if self.path.split("?", 1)[0] != "/v1/pr":
            self._send(404, {"ok": False, "code": "not_found"})
            return
        cfg = State.cfg
        req_id = uuid.uuid4().hex[:16]
        started = time.time()
        meta = None
        try:
            presented = parse_authorization(self.headers.get("Authorization"))
            if not any(bearer_ok(presented, h) for h in cfg["bearer_hashes"]):
                self._send(401, {"ok": False, "code": "auth"})
                logline(req_id, decision="refused", reason_code="auth")
                return
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0 or length > cfg["max_bundle_bytes"] * 4 // 3 + 65536:
                raise Refuse("size")
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                meta = data["meta"]
                bundle = base64.b64decode(data["bundle_b64"], validate=True)
            except Exception:
                raise Refuse("body")
            now = time.time()
            State.hour[:] = [t for t in State.hour if now - t < 3600]
            if len(State.hour) >= cfg["rate_limit_per_hour"]:
                raise Refuse("rate")
            if not State.lock.acquire(blocking=False):
                raise Refuse("busy")
            try:
                State.hour.append(now)
                result = handle_pr(cfg, State.creds, meta, bundle, req_id, State.handoff_root, State.transport)
                logline(req_id, decision="allowed", repo=meta.get("repo"), issue=meta.get("issue"),
                        pr_number=result.get("number"), phase_ms=int((time.time() - started) * 1000),
                        revoke_confirmed=bool(result.get("revoke_confirmed")))
                result.pop("revoke_confirmed", None)
                self._send(200, dict(ok=True, **result))
            finally:
                State.lock.release()
        except Refuse as e:
            logline(req_id, decision="refused", reason_code=e.code, paths=e.paths, phase_ms=int((time.time() - started) * 1000))
            payload = {"ok": False, "code": e.code, "request_id": req_id}
            if e.paths:
                payload["paths"] = e.paths
            self._send(400, payload)
        except Exception as e:
            logline(req_id, decision="error", reason_code=type(e).__name__, phase_ms=int((time.time() - started) * 1000))
            self._send(500, {"ok": False, "code": "error", "request_id": req_id})


class _Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass  # timeouts and resets by idle or hostile peers are expected; nothing is printed


def serve(cfg, creds, listen, tls_cert, tls_key, handoff_root, transport=None) -> None:
    State.cfg, State.creds, State.handoff_root, State.transport = cfg, creds, handoff_root, transport
    host, port_s = listen.rsplit(":", 1)
    httpd = _Server((host, int(port_s)), _Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(tls_cert, tls_key)
    # K2: no handshake in the accept loop (one idle socket must not stall /livez).
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)
    httpd.serve_forever()
