import base64
from contextlib import ExitStack
import http.client
import io
import json
import socket
import ssl
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from ghminter import appauth, github, handoff, server

from support import BEARER, CREDS, JWT, ROOT, PlanFixture, StubGitHub, bundle_header, cfg, meta


CERT = str(ROOT / "tests/fixtures/localhost-tls.crt")
KEY = str(ROOT / "tests/fixtures/localhost-tls.fixture")


def request_bytes(method, path, payload=None, bearer=None):
    body = json.dumps(payload).encode() if payload is not None else b""
    headers = {"Host": "localhost", "Connection": "close", "Content-Length": str(len(body))}
    if bearer is not None:
        headers["Authorization"] = "Bearer " + bearer
    lines = [f"{method} {path} HTTP/1.1", *(f"{k}: {v}" for k, v in headers.items()), "", ""]
    return "\r\n".join(lines).encode() + body


def read_response(sock):
    with http.client.HTTPResponse(sock) as response:
        response.begin()
        return response.status, json.loads(response.read())


class MemoryConnection:
    def __init__(self, incoming):
        self.input = io.BytesIO(incoming)
        self.output = bytearray()

    def settimeout(self, timeout):
        pass

    def makefile(self, mode, buffering=-1):
        return self.input

    def response(self):
        return read_response(Mock(makefile=Mock(return_value=io.BytesIO(self.output))))

    def sendall(self, data):
        self.output.extend(data)


class HandlerTests(unittest.TestCase):
    def setUp(self):
        self.root = self.enterContext(tempfile.TemporaryDirectory())
        handoff.ensure_layout(self.root)
        self.fixture = PlanFixture().add({"readme.txt": b"hello"})
        self.transport = StubGitHub(self.fixture.base)
        self.enterContext(patch.multiple(server.State, lock=threading.Lock(), hour=[], cfg=cfg(),
                                        creds=CREDS, handoff_root=self.root, transport=self.transport,
                                        egress_ok=(0.0, False)))
        self.enterContext(patch.object(server, "logline"))
        self.enterContext(patch.object(github, "urllib_transport", side_effect=AssertionError("unexpected network")))
        self.enterContext(patch.object(appauth, "app_jwt", return_value=JWT))
        self.smoke = self.enterContext(patch.object(appauth, "startup_readonly_smoke",
                                                   side_effect=AssertionError("startup-only smoke reached")))
        self.payload = {
            "meta": meta(self.fixture.base),
            "bundle_b64": base64.b64encode(bundle_header(self.fixture.base, self.fixture.tip)).decode(),
        }

    def call(self, method, path, payload=None, bearer=None):
        connection = MemoryConnection(request_bytes(method, path, payload, bearer))
        server._Handler(connection, ("local-test", 1), None)
        return connection.response()

    def post(self, bearer=BEARER, path="/v1/pr", payload=None):
        return self.call("POST", path, self.payload if payload is None else payload, bearer)

    def test_liveness_ignores_failing_egress_and_readiness_reports_status(self):
        for status in (503, 200):
            with self.subTest(status=status):
                transport = Mock(side_effect=OSError("egress unavailable")) if status == 503 else Mock(
                    return_value=(200, {}, b'"local fixture"'))
                with patch.multiple(server.State, transport=transport, egress_ok=(0.0, False)):
                    self.assertEqual(self.call("GET", "/livez"), (200, {"ok": True}))
                    transport.assert_not_called()
                    self.assertEqual(self.call("GET", "/healthz"), (status, {"ok": status == 200}))
                    transport.assert_called_once()
                    self.assertEqual(transport.call_args.args[:2], ("GET", "https://api.github.com/zen"))
                    self.assertNotIn("Authorization", transport.call_args.args[2])

    def test_T12_concurrent_second_request_is_busy_before_token_post(self):
        entered, release = threading.Event(), threading.Event()
        put = handoff.put_request

        def wait_at_handoff(root, rid, request_meta, bundle):
            put(root, rid, request_meta, bundle)
            if not entered.is_set():
                entered.set()
                if not release.wait(3):
                    raise AssertionError("test did not release first request")
            self.fixture.publish(root, rid)

        first = {}
        with patch.object(handoff, "put_request", side_effect=wait_at_handoff):
            def make_first_request():
                try:
                    first["response"] = self.post()
                except Exception as error:
                    first["error"] = error

            thread = threading.Thread(target=make_first_request, daemon=True)
            thread.start()
            try:
                self.assertTrue(entered.wait(2), "first request did not reach handoff")
                status, body = self.post()
                self.assertEqual((status, body.get("code")), (400, "busy"))
                self.assertEqual(self.transport.mint_posts, [])
            finally:
                release.set()
                thread.join(4)
        self.assertFalse(thread.is_alive())
        self.assertNotIn("error", first)
        self.assertEqual(first["response"][0], 200)
        self.assertEqual(len(self.transport.mint_posts), 1)
        self.smoke.assert_not_called()

    def test_T33_request_routing_auth_and_startup_only_smoke(self):
        for path, bearer, payload, status, code in (
            ("/v1/pr", None, self.payload, 401, "auth"),
            ("/v1/pr", "wrong", self.payload, 401, "auth"),
            ("/v1/pr", BEARER, {"meta": {}, "bundle_b64": "?"}, 400, "body"),
            ("/startup-readonly-smoke", BEARER, self.payload, 404, "not_found"),
            ("/v1/pr/startup-readonly-smoke", BEARER, self.payload, 404, "not_found"),
        ):
            with self.subTest(path=path, status=status):
                actual, body = self.post(bearer, path, payload)
                self.assertEqual((actual, body["code"]), (status, code))
        self.assertEqual(self.transport.calls, [])
        self.smoke.assert_not_called()

    def test_K2_serve_configures_lazy_handshake_on_listener(self):
        listener = Mock()
        context = Mock()
        with patch.object(server, "_Server", return_value=listener), patch.object(server.ssl, "SSLContext", return_value=context):
            server.serve(cfg(), CREDS, "127.0.0.1:0", CERT, KEY, self.root, self.transport)
        context.load_cert_chain.assert_called_once_with(CERT, KEY)
        kwargs = context.wrap_socket.call_args.kwargs
        self.assertEqual(kwargs, {"server_side": True, "do_handshake_on_connect": False})
        self.assertIs(listener.socket, context.wrap_socket.return_value)
        listener.serve_forever.assert_called_once_with()

    def test_K2_idle_tcp_connection_does_not_block_tls_listener(self):
        with ExitStack() as stack:
            try:
                listener = server._Server(("127.0.0.1", 0), server._Handler)
            except PermissionError as error:
                self.skipTest(f"loopback TCP unavailable: {error}")
            stack.enter_context(listener)
            listener_address = listener.server_address
            stack.enter_context(patch.object(server, "_Server", return_value=listener))
            stack.enter_context(patch.object(server._Handler, "timeout", 0.55))
            running, finished = threading.Event(), threading.Event()
            listen = listener.serve_forever

            def accept():
                running.set()
                listen(poll_interval=0.05)

            def start_server():
                try:
                    server.serve(cfg(), CREDS, "127.0.0.1:0", CERT, KEY, self.root, self.transport)
                finally:
                    finished.set()

            stack.enter_context(patch.object(listener, "serve_forever", side_effect=accept))
            thread = threading.Thread(target=start_server, daemon=True)
            thread.start()
            stack.callback(thread.join, 3)
            self.assertTrue(running.wait(2), "TLS server did not reach its accept loop")
            stack.callback(lambda: None if finished.is_set() else listener.shutdown())
            with socket.create_connection(listener_address, timeout=2) as idle:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                with socket.create_connection(listener_address, timeout=0.35) as active:
                    with context.wrap_socket(active, server_hostname="localhost") as secure:
                        secure.sendall(request_bytes("GET", "/livez"))
                        self.assertEqual(read_response(secure), (200, {"ok": True}))
                self.assertEqual(idle.recv(1), b"")
