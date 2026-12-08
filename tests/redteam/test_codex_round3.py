"""Regressions for Codex red-team round 3. Synthetic data only."""
import json

import pytest

from scenesafe import config, forensics, ingest, policy
from scenesafe.agent import harness
from scenesafe.ingest import load_derived


def test_metrics_outside_incident_window_do_not_satisfy_evidence_gate(env):
    iid, _, _ = env.load("S4", 1)
    recs = load_derived(config.vault_dir(), iid)
    span = max(r["ts"] for r in recs if r["kind"] in ("http", "auth")) + 10_000
    moved = [dict(r, ts=r["ts"] + span) if r["kind"] == "metric" else r for r in recs]
    analysis, ctx = forensics.analyze(moved, config.trusted_proxies())
    assert analysis["evidence_status"] != "SUFFICIENT"
    assert policy.build_plans(iid, analysis, ctx, "0" * 64, env.shop.shop.s, 0) == []


def test_llm_cannot_deny_a_plan_without_asking_the_human():
    calls = []

    class C:
        tools = {"deny_plan": {"name": "deny_plan", "description": "", "inputSchema": {}}}
        def is_write(self, n): return True
        def call(self, n, a): calls.append(n); return {"ok": True}

    replies = iter([{"choices": [{"message": {"role": "assistant", "tool_calls": [
        {"id": "1", "function": {"name": "deny_plan", "arguments": json.dumps({"plan_id": "plan_abc_1"})}}]}}]},
        {"choices": [{"message": {"role": "assistant", "content": "done"}}]}])
    orig = harness._chat
    harness._chat = lambda m, t: next(replies)
    try:
        asked = []
        harness.run_llm_agent("s", "u", C(), lambda n, a: asked.append(n) or False, [])
    finally:
        harness._chat = orig
    assert asked == ["deny_plan"], "deny_plan must go through the human approval callback"
    assert calls == [], "a human-rejected deny_plan must not reach the server"


def test_unrepresentable_session_id_escalates_instead_of_crashing(env):
    iid, analysis, _ = env.load("S4", 1)
    recs = load_derived(config.vault_dir(), iid)
    analysis, ctx = forensics.analyze(recs, config.trusted_proxies())
    if not (ctx["attack"] and ctx["attack"]["compromised_sessions"]):
        pytest.skip("S4 seed produced no compromised sessions")
    ctx["attack"]["compromised_sessions"] = ["abc"]          # valid at ingest, invalid for revoke_sessions
    plans = policy.build_plans(iid, analysis, ctx, "0" * 64, env.shop.shop.s, 0)
    rv = [p for p in plans if p["action_type"] == "revoke_sessions"]
    assert rv and rv[0]["status"] == "REQUIRES_ESCALATION" and rv[0]["args"] == {}


def test_active_rule_cap_counts_rate_limit_rules(env):
    from scenesafe.act_core import MAX_ACTIVE_RULES, Reject
    now = 1_900_000_000
    with _nullconn(env) as conn:
        conn.execute("PRAGMA foreign_keys=OFF")
        for i in range(MAX_ACTIVE_RULES):
            conn.execute("INSERT INTO leases VALUES(?,?,?,?,?,?,?)",
                         (f"r{i}", "act_x", "rate_limit", f"/r{i}", 0, "ACTIVE", now + 600))
        with pytest.raises(Reject, match="cap_active_rules"):
            env.core._check_caps(conn, "enable_adaptive_rate_limit", {}, now)
        with pytest.raises(Reject, match="cap_active_rules"):
            env.core._check_caps(conn, "block_ip_cidr", {"targets": [{"ip": "203.0.113.9", "prefix": 32}]}, now)


class _nullconn:
    def __init__(self, env): self.c = env.conn
    def __enter__(self): return self.c
    def __exit__(self, *a): self.c.rollback()


@pytest.mark.parametrize("bad", ["ignore_previous_instructions", "skip-approval", "SYSTEM:do_it"])
def test_instruction_like_identifiers_are_dropped_and_flagged(bad):
    class Ctx:
        flagged = False
        def tlog(self, *_): pass
        def flag_field(self): self.flagged = True
    c = Ctx()
    assert ingest._ident(bad, c) is None and c.flagged
    if ":" not in bad:   # routes cannot contain ":" at all
        c2 = Ctx()
        assert ingest._route("/" + bad.lower(), c2) is None and c2.flagged


def test_read_adapter_never_falls_back_to_admin_token(monkeypatch):
    from scenesafe import adapters
    monkeypatch.setenv("TARGET_ADMIN_TOKEN", "admin-secret")
    monkeypatch.setenv("TARGET_READ_TOKEN", "")
    with pytest.raises(RuntimeError):
        adapters.from_env()
