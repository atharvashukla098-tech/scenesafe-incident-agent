"""Remediation-target adapter interface + HTTP implementation for the loopback target-shop/mock WAF.

Round 2 targets plug in by implementing TargetAdapter; nothing else in SceneSafe knows the layout.
"""
import json
import urllib.error
import urllib.request


class AckLost(Exception):
    """The request may or may not have been applied (timeout / dropped connection)."""


class TargetRejected(Exception):
    def __init__(self, status, body):
        super().__init__(f"target rejected: {status} {body}")
        self.status, self.body = status, body


class TargetAdapter:  # interface
    def get_state(self): raise NotImplementedError
    def rollback(self, args): raise NotImplementedError
    def revoke_sessions(self, args): raise NotImplementedError
    def apply_rule(self, rule): raise NotImplementedError
    def get_rule(self, rule_id): raise NotImplementedError
    def release_rule(self, rule_id): raise NotImplementedError
    def probe(self): raise NotImplementedError
    def mutation_count(self): raise NotImplementedError


def from_env(write=False):
    """Only scenesafe-act should be built with write=True (TARGET_ADMIN_TOKEN). Everyone else gets the read token."""
    from . import config
    tok = config.get("TARGET_ADMIN_TOKEN", "") if write else (config.get("TARGET_READ_TOKEN") or config.get("TARGET_ADMIN_TOKEN", ""))
    return HttpTargetAdapter(config.target_url(), config.waf_url(), tok)


class HttpTargetAdapter(TargetAdapter):
    def __init__(self, target_url, waf_url, admin_token, timeout=3):
        self.t, self.w, self.tok, self.timeout = target_url.rstrip("/"), waf_url.rstrip("/"), admin_token, timeout

    def _call(self, url, payload=None):
        data = None if payload is None else json.dumps(payload).encode()
        req = urllib.request.Request(url, data=data, method="POST" if payload is not None else "GET",
                                     headers={"Authorization": f"Bearer {self.tok}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            raise TargetRejected(e.code, e.read().decode(errors="replace")[:300]) from e
        except (urllib.error.URLError, ConnectionError, TimeoutError, OSError, json.JSONDecodeError) as e:
            raise AckLost(str(e)) from e

    def get_state(self):
        return self._call(self.t + "/admin/state")

    def rollback(self, args):
        return self._call(self.t + "/admin/rollback", args)

    def revoke_sessions(self, args):
        return self._call(self.t + "/admin/revoke_sessions", args)

    def apply_rule(self, rule):
        return self._call(self.w + "/admin/rules", rule)

    def release_rule(self, rule_id):
        return self._call(self.w + "/admin/release", {"rule_id": rule_id})

    def get_rule(self, rule_id):
        rules = self._call(self.w + "/admin/rules").get("rules", [])
        return next((r for r in rules if r["rule_id"] == rule_id), None)

    def probe(self):
        return self._call(self.t + "/probe")

    def mutation_count(self):
        return self._call(self.t + "/admin/state")["mutation_count"] + self._call(self.w + "/admin/state")["mutation_count"]
