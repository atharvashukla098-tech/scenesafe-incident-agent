"""Synthetic target-shop (loopback only). Stdlib server so it runs with zero dependencies.

Admin endpoints require a bearer token. Rollback is an atomic compare-and-swap on the current
deployment and re-verifies the target artifact against the shop's OWN records (log data is untrusted).
Fault injection: drop_ack_once applies the change then closes the socket without answering.
"""
import hmac
import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler
from scenesafe.httpserver import QuietServer


class ShopState:
    def __init__(self, state, admin_token, waf_url=None, read_token=""):
        self.lock = threading.Lock()
        self.s = state
        self.token = admin_token
        self.read_token = read_token
        self.waf_url = waf_url
        self.mutations = 0
        self.idem = {}
        self.revoked = []
        self.fault = "none"
        self.probe_n = 0

    def healthy(self):
        s = self.s
        if s.get("bad_deployment_id") and s["current_deployment_id"] == s["bad_deployment_id"]:
            return False
        if s.get("attack_ips") or s.get("storm_route"):
            rules = self._waf_rules()
            if rules is None:
                return False
            blocked = {r["subject"] for r in rules if r["kind"] == "ip_block"}
            limited = {r["subject"] for r in rules if r["kind"] == "rate_limit"}
            import ipaddress
            nets = [ipaddress.ip_network(b, strict=False) for b in blocked]
            if any(not any(ipaddress.ip_address(ip) in n for n in nets) for ip in s.get("attack_ips", [])):
                return False
            if s.get("storm_route") and s["storm_route"] not in limited:
                return False
        return True

    def _waf_rules(self):
        if not self.waf_url:
            return []
        try:
            req = urllib.request.Request(self.waf_url + "/admin/rules",
                                         headers={"Authorization": f"Bearer {self.read_token or self.token}"})
            with urllib.request.urlopen(req, timeout=2) as r:
                return json.loads(r.read())["rules"]
        except Exception:  # noqa: BLE001
            return None


def make_handler(st: ShopState):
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

        def _body(self):
            n = int(self.headers.get("Content-Length", 0))
            if not 0 <= n <= 262144:
                raise ValueError("bad length")
            body = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("body must be an object")
            return body

        def do_GET(self):
            if self.path == "/health":
                return self._send(200, {"status": "ok"})
            if self.path == "/probe":  # synthetic canary probe: deterministic, state-driven
                with st.lock:
                    st.probe_n += 1
                    h = (st.probe_n * 2654435761) % 100
                    healthy = st.healthy()
                bad = (not healthy) and h < 55
                return self._send(200, {
                    "status": 500 if bad else 200, "checkout_ok": not bad,
                    "latency_ms": (900 + h * 7) if (not healthy) else (80 + h)})
            if self.path == "/admin/state":
                if not self._auth():
                    return
                return self._send(200, {"current_deployment_id": st.s["current_deployment_id"],
                                        "deployments": st.s["deployments"], "mutation_count": st.mutations,
                                        "revoked_sessions": st.revoked, "fault": st.fault})
            self._send(404, {"error": "not_found"})

        def do_POST(self):
            if not self._auth(write=True):
                return
            try:
                body = self._body()
            except (ValueError, json.JSONDecodeError):
                return self._send(400, {"error": "bad_json"})
            if self.path == "/admin/fault":
                st.fault = body.get("mode", "none")
                return self._send(200, {"fault": st.fault})
            if self.path == "/admin/reset":
                if not isinstance(body.get("state"), dict):
                    return self._send(400, {"error": "bad_state"})
                with st.lock:
                    st.s = body["state"]
                    st.mutations, st.idem, st.revoked, st.fault, st.probe_n = 0, {}, [], "none", 0
                return self._send(200, {"ok": True})
            if self.path == "/admin/rollback":
                with st.lock:
                    key = body.get("idempotency_key")
                    if key in st.idem:
                        return self._send(200, {**st.idem[key], "idempotent": True})
                    cur = st.s["current_deployment_id"]
                    dep = st.s["deployments"].get(body.get("target_previous_deployment_id"))
                    if cur != body.get("current_deployment_id"):
                        return self._send(409, {"error": "cas_failed", "current": cur})
                    if st.s["deployments"][cur]["build_sha"] != body.get("expected_current_build_sha"):
                        return self._send(409, {"error": "build_sha_mismatch"})
                    if dep is None or dep["artifact_sha256"] != body.get("target_artifact_sha256"):
                        return self._send(409, {"error": "artifact_sha_mismatch"})
                    st.s["current_deployment_id"] = body["target_previous_deployment_id"]
                    st.mutations += 1
                    st.idem[key] = {"ok": True, "current_deployment_id": st.s["current_deployment_id"]}
                    if st.fault == "drop_ack_once":
                        st.fault = "none"
                        self.close_connection = True
                        self.connection.close()  # applied, but no response is ever sent
                        return
                    delay = st.fault == "delay_ack_once"
                    if delay:
                        st.fault = "none"
                if delay:  # applied; the reply arrives late (lets a drill kill the caller mid-flight)
                    import time
                    time.sleep(6)
                return self._send(200, st.idem[key])
            if self.path == "/admin/revoke_sessions":
                with st.lock:
                    ids = body.get("session_ids")
                    if not isinstance(ids, list) or not all(isinstance(x, str) for x in ids) or len(ids) > 100:
                        return self._send(400, {"error": "bad_session_ids"})
                    new = [s for s in ids if s not in st.revoked]
                    st.revoked.extend(new)
                    if new:
                        st.mutations += 1
                return self._send(200, {"ok": True, "revoked": len(new)})
            self._send(404, {"error": "not_found"})

    return H


def serve(state, admin_token, port, waf_url=None, read_token=""):
    st = ShopState(state, admin_token, waf_url, read_token)
    srv = QuietServer(("127.0.0.1", port), make_handler(st))
    srv.daemon_threads = True
    srv.shop = st
    return srv


if __name__ == "__main__":
    import sys
    from scenesafe import config
    from target_shop.generator import target_state_for
    config.load_env()
    scenario = sys.argv[1] if len(sys.argv) > 1 else "S1"
    port = config.get_int("TARGET_SHOP_PORT", 8101)
    from scenesafe import isolation
    isolation.self_check("shop")
    s = serve(target_state_for(scenario), config.get("TARGET_ADMIN_TOKEN", ""), port, config.waf_url(),
              config.get("TARGET_READ_TOKEN", ""))
    print(f"target-shop[{scenario}] on 127.0.0.1:{port}", flush=True)
    s.serve_forever()
