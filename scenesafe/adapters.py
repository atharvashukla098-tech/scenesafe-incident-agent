"""Remediation-target adapter interface + HTTP implementation for the loopback target-shop/mock WAF.

Round 2 targets plug in by implementing TargetAdapter; nothing else in SceneSafe knows the layout.
"""
import json
import subprocess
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
    tok = config.get("TARGET_ADMIN_TOKEN", "") if write else config.get("TARGET_READ_TOKEN", "")
    if not tok:   # never fall back to the admin (write) token for a read-only component
        raise RuntimeError("TARGET_READ_TOKEN is not set" if not write else "TARGET_ADMIN_TOKEN is not set")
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


class DockerTargetAdapter(TargetAdapter):
    """Real-container TargetAdapter: inspects/rolls back a labelled Docker container + probes HTTP."""

    def __init__(self, container="scenesafe-shop", health_url="http://127.0.0.1:8101/probe", runner=None):
        self.container, self.health_url = container, health_url
        self.runner = runner or subprocess.run
        self._mutations = 0

    def _docker(self, *args):
        try:
            p = self.runner(["docker", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15)
        except OSError as e:
            raise AckLost(str(e)) from e
        if p.returncode != 0:
            raise TargetRejected(500, p.stderr.strip()[:200])
        return p.stdout.strip()

    def get_state(self):
        raw = self._docker("inspect", "--format", "{{json .Config.Labels}}", self.container)
        labels = json.loads(raw or "{}")
        return {
            "current_deployment_id": labels.get("scenesafe.deployment_id", "unknown"),
            "current_build_sha": labels.get("scenesafe.build_sha", ""),
        }

    def rollback(self, args):
        cur = self.get_state()
        if cur["current_deployment_id"] != args["current_deployment_id"]:
            raise TargetRejected(409, "deployment_cas_mismatch")
        target = args["target_previous_deployment_id"]
        image = args.get("target_image") or self._docker("inspect", "--format", "{{.Config.Image}}", self.container)
        cmd_raw = self._docker("inspect", "--format", "{{json .Config.Cmd}}", self.container)
        cmd = json.loads(cmd_raw) if cmd_raw and cmd_raw != "null" else []
        self._docker("rm", "-f", self.container)
        run_args = ["run", "-d", "--name", self.container, "--label", f"scenesafe.deployment_id={target}"]
        if args.get("target_artifact_sha256"):
            run_args += ["--label", f"scenesafe.build_sha={args['target_artifact_sha256']}"]
        run_args.append(image)
        run_args.extend(cmd)
        self._docker(*run_args)
        self._mutations += 1
        return {"ok": True, "current_deployment_id": target}

    def revoke_sessions(self, args):
        raise TargetRejected(501, "session_revocation_not_supported_on_docker_adapter")

    def apply_rule(self, rule):
        raise TargetRejected(501, "waf_rules_not_supported_on_docker_adapter")

    def get_rule(self, rule_id):
        return None

    def release_rule(self, rule_id):
        return {"ok": True}

    def probe(self):
        try:
            with urllib.request.urlopen(self.health_url, timeout=3) as r:
                return json.loads(r.read() or b"{}")
        except Exception as e:
            raise AckLost(str(e)) from e

    def mutation_count(self):
        return self._mutations
