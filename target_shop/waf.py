"""Independent mock WAF (separate process). Rules are leased with a TTL and can fault-inject."""
import hmac
import json
import threading
import time
from http.server import BaseHTTPRequestHandler
from scenesafe.httpserver import QuietServer


class WafState:
    def __init__(self, admin_token, read_token=""):
        self.token, self.read_token, self.lock = admin_token, read_token, threading.Lock()
        self.rules, self.mutations, self.fault = {}, 0, "none"

    def active(self, now=None):
        """Rules still enforced. Under the delay_removal fault, expired rules linger (removal is late)."""
        now = now or time.time()
        return [r for r in self.rules.values() if r["expires_at"] > now or r.get("linger")]


def make_handler(st):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        timeout = 10

        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def _auth(self, write=False):
            """Admin token: read+write. Read token: GET only (policy service, Gate 1, health checks)."""
            tok = self.headers.get("Authorization", "")
            given = tok[7:].encode() if tok.startswith("Bearer ") else b""
            ok_admin = bool(st.token) and hmac.compare_digest(given, st.token.encode())
            ok_read = bool(st.read_token) and hmac.compare_digest(given, st.read_token.encode())
            if ok_admin or (ok_read and not write):
                return True
            self._send(403 if ok_read else 401, {"error": "forbidden" if ok_read else "unauthorized"})
            return False

        def do_GET(self):
            if not self._auth():
                return
            if self.path == "/admin/rules":
                return self._send(200, {"rules": st.active()})
            if self.path == "/admin/state":
                return self._send(200, {"mutation_count": st.mutations, "fault": st.fault, "active": len(st.active())})
            self._send(404, {"error": "not_found"})

        def do_POST(self):
            if not self._auth(write=True):
                return
            try:
                n = int(self.headers.get("Content-Length", 0))
                if not 0 <= n <= 65536:
                    raise ValueError
                body = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError
            except (ValueError, json.JSONDecodeError):
                return self._send(400, {"error": "bad_json"})
            if self.path == "/admin/fault":
                st.fault = body.get("mode", "none")
                return self._send(200, {"fault": st.fault})
            if self.path == "/admin/release":
                with st.lock:
                    r = st.rules.get(body.get("rule_id"))
                    if r is not None:
                        r["linger"] = False
                        r["expires_at"] = min(r["expires_at"], time.time())
                        st.mutations += 1
                return self._send(200, {"ok": True})
            if self.path == "/admin/reset":
                with st.lock:
                    st.rules, st.mutations, st.fault = {}, 0, "none"
                return self._send(200, {"ok": True})
            if self.path == "/admin/rules":
                ttl = body.get("ttl_minutes")
                if body.get("kind") not in ("ip_block", "rate_limit") or not isinstance(body.get("rule_id"), str) \
                        or not isinstance(body.get("subject"), str) or isinstance(ttl, bool) \
                        or not isinstance(ttl, int) or not 1 <= ttl <= 1440:
                    return self._send(400, {"error": "bad_rule"})
                with st.lock:
                    rid = body["rule_id"]
                    if rid not in st.rules:  # idempotent on rule_id
                        st.rules[rid] = {**body, "expires_at": time.time() + ttl * 60,
                                         "linger": st.fault == "delay_removal"}
                        st.mutations += 1
                    if st.fault == "drop_ack_once":
                        st.fault = "none"
                        self.close_connection = True
                        self.connection.close()
                        return
                return self._send(200, {"ok": True, "rule_id": rid})
            self._send(404, {"error": "not_found"})

    return H


def serve(admin_token, port, read_token=""):
    st = WafState(admin_token, read_token)
    srv = QuietServer(("127.0.0.1", port), make_handler(st))
    srv.daemon_threads = True
    srv.waf = st
    return srv


if __name__ == "__main__":
    from scenesafe import config
    config.load_env()
    port = config.get_int("MOCK_WAF_PORT", 8102)
    from scenesafe import isolation
    isolation.self_check("waf")
    s = serve(config.get("TARGET_ADMIN_TOKEN", ""), port, config.get("TARGET_READ_TOKEN", ""))
    print(f"mock-waf on 127.0.0.1:{port}", flush=True)
    s.serve_forever()
