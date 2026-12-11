"""Server-side Gate 2 authorization is mandatory and bound to one execution call."""
from scenesafe import db


def _approved_s1(env, ttl=300):
    _, _, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    now = db.now()
    rid = env.approve(pid, now=now, ttl=ttl)
    return pid, rid, plans[0], now


def test_gate2_missing_capability_fails_closed(env):
    pid, rid, plan, _ = _approved_s1(env)
    out = env.core.execute_plan(pid, rid, plan["action_type"], plan["plan_hash"][:8], "executor")
    assert out["http_status"] == 403 and out["error"] == "gate2_missing"
    assert out["state_changed"] is False and env.mutations() == 0


def test_gate2_is_bound_to_plan_and_receipt(env):
    _, _, plans = env.load("S4", 1)
    first, second = plans[0], plans[1]
    r1 = env.approve(first["plan_id"])
    r2 = env.approve(second["plan_id"])
    token = env.gate2(first["plan_id"], r1)
    out = env.execute(second["plan_id"], r2, gate2_approval=token)
    assert out["http_status"] == 403 and out["error"] == "gate2_binding_mismatch"
    assert env.mutations() == 0


def test_gate2_expiry_and_signature_fail_closed(env):
    pid, rid, plan, now = _approved_s1(env)
    token = env.gate2(pid, rid, now=now, ttl=1)
    env.core.clock = lambda: now + 2
    expired = env.execute(pid, rid, gate2_approval=token)
    assert expired["error"] == "gate2_expired_or_not_yet_valid" and env.mutations() == 0

    env.core.clock = lambda: now
    token = env.gate2(pid, rid, now=now)
    body, sig = token.split(".")
    bad = body + "." + ("A" if sig[0] != "A" else "B") + sig[1:]
    forged = env.execute(pid, rid, gate2_approval=bad)
    assert forged["http_status"] == 403 and forged["error"] in ("gate2_bad_signature", "gate2_malformed")
    assert env.mutations() == 0


def test_gate2_authorization_is_single_use(env):
    pid, rid, plan, _ = _approved_s1(env)
    token = env.gate2(pid, rid)
    first = env.execute(pid, rid, gate2_approval=token)
    replay = env.execute(pid, rid, gate2_approval=token)
    assert first["ok"] and replay["http_status"] == 403 and replay["error"] == "receipt_replayed"
    assert env.mutations() == 1
