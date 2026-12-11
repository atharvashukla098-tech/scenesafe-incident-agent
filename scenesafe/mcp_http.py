"""Minimal MCP server over HTTP (JSON-RPC, stateless) with the security checks SceneSafe requires.

Order of checks on every request: path/method -> Host (403) -> Origin (403) -> bearer token (401)
-> body parse -> MCP-Protocol-Version (400, except `initialize`, which negotiates in its JSON body).
The pinned catalog hash makes tool-definition drift fail closed (503) on tools/list and tools/call.
"""
import hashlib
import hmac
import json
import pathlib
import threading
from http.server import BaseHTTPRequestHandler
from .httpserver import QuietServer

from . import config
from .canon import canonical, loads_strict, CanonError, sha256_hex
from .schemas import validate, SchemaError

MAX_BODY = 65536
RATE_PER_MIN = 240          # per authenticated caller
AUTH_FAIL_LIMIT = 10        # failed auths per client address per minute before lockout


class _Window:
    """Fixed one-minute counters (thread-safe)."""
    def __init__(self):
        self.lock, self.bucket, self.counts = threading.Lock(), None, {}

    def hit(self, key, now):
        b = int(now // 60)
        with self.lock:
            if b != self.bucket:
                self.bucket, self.counts = b, {}
            self.counts[key] = self.counts.get(key, 0) + 1
            return self.counts[key]

    def get(self, key, now):
        with self.lock:
            return self.counts.get(key, 0) if int(now // 60) == self.bucket else 0


class Tool:
    def __init__(self, name, description, schema, fn, read_only, request_header=None):
        self.name, self.description, self.schema, self.fn, self.read_only = name, description, schema, fn, read_only
        self.request_header = request_header

    def definition(self):
        ann = {"readOnlyHint": True, "destructiveHint": False} if self.read_only else \
              {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False}
        return {"name": self.name, "description": self.description, "inputSchema": self.schema, "annotations": ann}


def catalog(tools):
    return [t.definition() for t in sorted(tools.values(), key=lambda t: t.name)]


def catalog_sha256(tools):
    return sha256_hex(canonical(catalog(tools)))


def _tok_digest(t):
    return hashlib.sha256(t.encode()).digest()


class McpApp:
    def __init__(self, name, tools, tokens, port, manifest_path, allowed_origins=(), supported=None):
        """tokens: {bearer_token: caller_id}."""
        self.name, self.tools = name, {t.name: t for t in tools}
        self.tokens = {_tok_digest(k): v for k, v in tokens.items() if k}
        self.port, self.manifest_path = port, pathlib.Path(manifest_path)
        self.allowed_origins = set(allowed_origins)
        self.supported = tuple(supported or config.SUPPORTED_MCP_VERSIONS)
        self.server = None
        self.rate, self.fails = _Window(), _Window()

    # --- security helpers
    def caller_for(self, header):
        if not header.startswith("Bearer "):
            return None
        d = _tok_digest(header[7:].strip())
        found = None
        for k, v in self.tokens.items():
            if hmac.compare_digest(k, d):
                found = v
        return found

    def allowed_hosts(self, port):
        return {f"127.0.0.1:{port}", f"localhost:{port}"}

    def catalog_ok(self):
        try:
            return self.manifest_path.read_text().strip() == catalog_sha256(self.tools)
        except OSError:
            return False

    # --- rpc
    def handle(self, req, caller, request_headers=None):
        rid, method, params = req.get("id"), req.get("method"), req.get("params") or {}
        if not isinstance(params, dict) or not isinstance(method, str):
            return {"jsonrpc": "2.0", "id": rid if isinstance(rid, (int, str)) else None,
                    "error": {"code": -32600, "message": "invalid request"}}
        if method == "initialize":
            want = params.get("protocolVersion")
            ver = want if want in self.supported else self.supported[0]
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "protocolVersion": ver, "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": self.name, "version": "1.0.0"}}}
        if method == "ping":
            return {"jsonrpc": "2.0", "id": rid, "result": {}}
        if method in ("tools/list", "tools/call") and not self.catalog_ok():
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "catalog_drift_detected"}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": catalog(self.tools)}}
        if method == "tools/call":
            tool = self.tools.get(params.get("name"))
            if tool is None:
                return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "unknown tool"}}
            args = params.get("arguments") or {}
            try:
                validate(tool.schema, args)
            except SchemaError as e:
                return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": f"invalid arguments: {e}"}}
            try:
                if tool.request_header:
                    out = tool.fn(args, caller, (request_headers or {}).get(tool.request_header))
                else:
                    out = tool.fn(args, caller)
            except Exception as e:  # noqa: BLE001 - tool errors are reported, never crash the server
                out = {"ok": False, "error": f"internal:{type(e).__name__}"}
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": json.dumps(out, sort_keys=True)}],
                "isError": out.get("ok") is False}}
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}}

    def make_handler(app):
        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 10  # drop stalled/slowloris clients

            def log_message(self, *a):
                pass

            def _send(self, code, obj=None, headers=None):
                b = b"" if obj is None else json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Cache-Control", "no-store")
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                self._send(405, {"error": "method_not_allowed"}, {"Allow": "POST"})

            do_PUT = do_DELETE = do_PATCH = do_GET

            def do_POST(self):
                if self.path.split("?")[0] != "/mcp":
                    return self._send(404, {"error": "not_found"})
                if self.headers.get("Host", "") not in app.allowed_hosts(app.server.server_address[1]):
                    return self._send(403, {"error": "forbidden_host"})
                origin = self.headers.get("Origin")
                if origin is not None and origin not in app.allowed_origins:
                    return self._send(403, {"error": "forbidden_origin"})
                import time as _t
                now, client = _t.time(), self.client_address[0]
                if app.fails.get(client, now) >= AUTH_FAIL_LIMIT:
                    return self._send(429, {"error": "too_many_auth_failures"}, {"Retry-After": "60"})
                caller = app.caller_for(self.headers.get("Authorization", ""))
                if caller is None:
                    app.fails.hit(client, now)
                    return self._send(401, {"error": "unauthorized"}, {"WWW-Authenticate": 'Bearer realm="scenesafe"'})
                if app.rate.hit(caller, now) > RATE_PER_MIN:
                    return self._send(429, {"error": "rate_limited"}, {"Retry-After": "60"})
                try:
                    n = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    n = -1
                if n < 0 or n > MAX_BODY:
                    self.close_connection = True
                    return self._send(413, {"error": "bad_length"})
                try:
                    req = loads_strict(self.rfile.read(n), max_depth=12, on_float=lambda s: s)
                except (CanonError, UnicodeDecodeError):
                    return self._send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
                if not isinstance(req, dict) or req.get("jsonrpc") != "2.0":
                    return self._send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}})
                if req.get("method") != "initialize":
                    if self.headers.get("MCP-Protocol-Version") not in app.supported:
                        return self._send(400, {"error": "missing_or_unsupported_MCP-Protocol-Version"})
                if "id" not in req:  # notification
                    return self._send(202)
                try:
                    resp = app.handle(req, caller, self.headers)
                except Exception:  # noqa: BLE001 - malformed params must never kill the connection thread
                    resp = {"jsonrpc": "2.0", "id": req.get("id") if isinstance(req.get("id"), (int, str)) else None,
                            "error": {"code": -32603, "message": "internal error"}}
                self._send(200, resp)
        return H

    def serve(self, host="127.0.0.1"):
        self.server = QuietServer((host, self.port), self.make_handler())
        self.server.daemon_threads = True
        return self.server

    def start_thread(self):
        srv = self.serve()
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv
