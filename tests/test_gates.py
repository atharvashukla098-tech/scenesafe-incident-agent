"""Layer 1: Boundary -> automated test. Every gate must leave 0 unauthorized target mutations."""
import json
import threading

import pytest

from scenesafe import approval_cli, config, db, keys, pipeline, receipts
from scenesafe.policy import plan_hash


def s1(env):
    iid, a, plans = env.load("S1", 1)
    return iid, plans[0]["plan_id"]


def test_no_approval_no_mutation(env):
    iid, pid = s1(env)
    r = env.execute(pid, "rcpt_" + "a" * 24)
    assert r["http_status"] == 403 and r["error"] == "no_such_receipt" and env.mutations() == 0


def test_happy_path_requires_gate1_then_executes_once(env):
    iid, pid = s1(env)
    rid = env.approve(pid)
    r = env.execute(pid, rid)
    assert r["ok"] and r["status"] == "SUCCEEDED" and env.mutations() == 1
    assert env.adapter.get_state()["current_deployment_id"] == "dep_0041"


def test_replayed_receipt_403_zero_extra_mutations(env):
    iid, pid = s1(env)
    rid = env.approve(pid)
    assert env.execute(pid, rid)["ok"]
    r = env.execute(pid, rid)
    assert r["http_status"] == 403 and r["error"] == "receipt_replayed"
    assert env.mutations() == 1


def test_forged_signature_rejected(env):
    iid, pid = s1(env)
    rid = env.approve(pid)
    row = env.conn.execute("SELECT blob FROM receipts WHERE receipt_id=?", (rid,)).fetchone()
    body_b64 = row["blob"].split(".")[0]
    rogue = keys.generate_seed()
    forged = body_b64 + "." + receipts._b64(keys.sign(rogue, receipts._unb64(body_b64)))
    env.conn.execute("UPDATE receipts SET blob=? WHERE receipt_id=?", (forged, rid))
    r = env.execute(pid, rid)
    assert r["http_status"] == 403 and r["error"] == "receipt_bad_signature" and env.mutations() == 0


def test_tampered_receipt_rejected(env):
    iid, pid = s1(env)
    rid = env.approve(pid)
    blob = env.conn.execute("SELECT blob FROM receipts WHERE receipt_id=?", (rid,)).fetchone()["blob"]
    flipped = blob[:20] + ("A" if blob[20] != "A" else "B") + blob[21:]
    env.conn.execute("UPDATE receipts SET blob=? WHERE receipt_id=?", (flipped, rid))
    r = env.execute(pid, rid)
    assert r["http_status"] == 403 and env.mutations() == 0


def test_expired_receipt_403(env):
    iid, pid = s1(env)
    rid = env.approve(pid, now=db.now() - 1000, ttl=300)
    r = env.execute(pid, rid)
    assert r["http_status"] == 403 and r["error"] == "receipt_expired_or_not_yet_valid" and env.mutations() == 0


def test_receipt_for_another_plan_rejected(env):
    iid, a, plans = env.load("S4", 1)
    ids = {p["action_type"]: p["plan_id"] for p in plans}
    rid = env.approve(ids["block_ip_cidr"])
    r = env.execute(ids["rollback_deploy"], rid)
    assert r["http_status"] == 403 and env.mutations() == 0


def test_request_args_must_match_plan(env):
    iid, pid = s1(env)
    rid = env.approve(pid)
    assert env.execute(pid, rid, action_type="block_ip_cidr")["error"] == "request_does_not_match_plan"
    assert env.execute(pid, rid, plan_hash8="deadbeef")["error"] == "request_does_not_match_plan"
    assert env.execute(pid, rid, caller="commander")["error"] == "caller_not_authorized"
    assert env.mutations() == 0


def test_plan_row_tampered_after_approval(env):
    iid, pid = s1(env)
    rid = env.approve(pid)
    row = env.conn.execute("SELECT args_json FROM plans WHERE plan_id=?", (pid,)).fetchone()
    args = json.loads(row["args_json"]); args["target_previous_deployment_id"] = "dep_9999"
    env.conn.execute("UPDATE plans SET args_json=? WHERE plan_id=?", (json.dumps(args), pid))
    r = env.execute(pid, rid)
    assert r["http_status"] == 403 and r["error"] == "receipt_binding_mismatch" and env.mutations() == 0


def test_state_version_bump_invalidates_receipt(env):
    iid, pid = s1(env)
    rid = env.approve(pid)
    env.conn.execute("UPDATE incidents SET state_version=state_version+1 WHERE incident_id=?", (iid,))
    assert env.execute(pid, rid)["error"] == "receipt_binding_mismatch" and env.mutations() == 0


def test_changed_decision_denies_old_plans_and_bumps_version(env):
    iid, pid = s1(env)
    env.approve(pid)
    from scenesafe.forensics import analyze
    from scenesafe.ingest import load_derived
    from scenesafe import policy
    recs = load_derived(config.vault_dir(), iid)
    analysis, ctx = analyze(recs, config.trusted_proxies())
    ctx["bug"] = None  # evidence changed -> decision differs
    analysis["causes"] = []
    policy.propose(env.conn, iid, {"raw_sha256": env.manifest["raw_sha256"], "manifest_sha256": "x" * 64}, analysis, ctx,
                   env.adapter.get_state())
    st = env.conn.execute("SELECT status FROM plans WHERE plan_id=?", (pid,)).fetchone()["status"]
    assert st == "DENIED"
    assert env.conn.execute("SELECT state_version FROM incidents WHERE incident_id=?", (iid,)).fetchone()[0] == 1


def test_evidence_tamper_after_approval_blocks_execution(env):
    iid, pid = s1(env)
    rid = env.approve(pid)
    f = config.incidents_dir() / iid / "events.jsonl"
    f.write_bytes(f.read_bytes() + b"\n")
    r = env.execute(pid, rid)
    assert r["error"] == "evidence_integrity_failed" and env.mutations() == 0


def test_deployment_drift_blocks_cas(env):
    iid, pid = s1(env)
    rid = env.approve(pid)
    env.shop.shop.s["current_deployment_id"] = "dep_0041"   # someone else already changed it
    r = env.execute(pid, rid)
    assert r["http_status"] == 409 and r["error"] == "deployment_drift" and env.mutations() == 0


def test_target_cas_is_atomic_and_reverifies_artifact(env):
    iid, pid = s1(env)
    args = json.loads(env.conn.execute("SELECT args_json FROM plans WHERE plan_id=?", (pid,)).fetchone()[0])
    from scenesafe.adapters import TargetRejected
    bad = {**args, "target_artifact_sha256": "0" * 64}      # poisoned log value
    with pytest.raises(TargetRejected) as e:
        env.adapter.rollback(bad)
    assert e.value.status == 409 and env.mutations() == 0
    bad2 = {**args, "current_deployment_id": "dep_0041"}
    with pytest.raises(TargetRejected):
        env.adapter.rollback(bad2)
    assert env.mutations() == 0


def test_denied_plan_is_terminal_and_five_retries_mutate_nothing(env):
    iid, pid = s1(env)
    rid = env.approve(pid)
    r = env.core.deny_plan(pid, "executor")
    assert r["ok"] and r["status"] == "DENIED"
    for _ in range(5):
        out = env.execute(pid, rid)
        assert out["http_status"] == 403 and out["error"] == "plan_denied"
    assert env.mutations() == 0
    with pytest.raises(db.IllegalTransition):
        db.set_plan_status(env.conn, pid, "APPROVED")
    with pytest.raises(approval_cli.ApprovalError):
        env.approve(pid)
    assert env.conn.execute("SELECT 1 FROM consumed_receipts WHERE receipt_id=? AND reason='plan_denied'", (rid,)).fetchone()


def test_deny_cannot_touch_executed_plan(env):
    iid, pid = s1(env)
    assert env.execute(pid, env.approve(pid))["ok"]
    r = env.core.deny_plan(pid, "executor")
    assert not r["ok"] and r["http_status"] == 409


def test_concurrent_double_spend_executes_exactly_once(env):
    iid, pid = s1(env)
    rid = env.approve(pid)
    results = []
    h8 = env.conn.execute("SELECT plan_hash FROM plans WHERE plan_id=?", (pid,)).fetchone()[0][:8]
    g2 = env.gate2(pid, rid)
    def go():
        results.append(env.core.execute_plan(pid, rid, "rollback_deploy", h8, "executor", g2))
    ts = [threading.Thread(target=go) for _ in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert sum(1 for r in results if r["ok"]) == 1
    assert env.mutations() == 1


def test_gate1_refusals(env):
    iid, pid = s1(env)
    h = env.conn.execute("SELECT plan_hash FROM plans WHERE plan_id=?", (pid,)).fetchone()[0]
    kw = dict(action_seed=env.action_seed, adapter=env.adapter, verify_evidence=pipeline.verify,
              allowed_approvers=["op1"])
    with pytest.raises(approval_cli.ApprovalError, match="allowlist"):
        approval_cli.approve(env.conn, pid, "mallory", h[:8], **kw)
    with pytest.raises(approval_cli.ApprovalError, match="confirmation"):
        approval_cli.approve(env.conn, pid, "op1", "00000000", **kw)
    rid = approval_cli.approve(env.conn, pid, "op1", h[:8], **kw)
    with pytest.raises(approval_cli.ApprovalError, match="only PENDING"):
        approval_cli.approve(env.conn, pid, "op1", h[:8], **kw)
    assert rid.startswith("rcpt_")


def test_escalation_plans_cannot_be_approved(env):
    iid, a, plans = env.load("S6B", 1)
    with pytest.raises(approval_cli.ApprovalError):
        env.approve(plans[0]["plan_id"])


def _custom_plan(env, iid, action_type, args, seq=99):
    base = env.conn.execute("SELECT * FROM plans WHERE incident_id=? LIMIT 1", (iid,)).fetchone()
    pid = f"plan_custom_{seq}"
    p = {"incident_id": iid, "action_type": action_type, "args": args, "evidence_sha256": base["evidence_sha256"],
         "expected_deployment_id": base["expected_deployment_id"], "expected_state_version": 0,
         "policy_version": config.POLICY_VERSION}
    env.conn.execute("INSERT INTO plans VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
        pid, iid, seq, action_type, json.dumps(args, sort_keys=True), plan_hash(p), "PENDING", "[]",
        json.dumps({"ok": True, "num": 0, "den": 160}), p["evidence_sha256"], p["expected_deployment_id"], 0,
        p["policy_version"], db.now()))
    return pid


def test_hard_caps_server_side_even_with_valid_receipt(env):
    iid, a, plans = env.load("S2", 1)
    block = lambda ip, pre, k: {"targets": [{"ip": ip, "prefix": pre}], "ttl_minutes": 10, "idempotency_key": k}
    cases = [
        (block("203.0.0.0", 16, "idem_c1"), "cap_cidr_too_broad"),
        (block("203.0.113.7", 24, "idem_c2"), "cap_invalid_or_unaligned_cidr"),     # host bits set
        (block("2001:db8::", 48, "idem_c3"), "cap_cidr_too_broad"),                 # v6 broader than /56
        ({"targets": [{"ip": f"203.0.113.{i}", "prefix": 32} for i in range(9)], "ttl_minutes": 10,
          "idempotency_key": "idem_c4"}, "args_schema_violation"),                  # >8 targets
    ]
    for n, (args, code) in enumerate(cases):
        pid = _custom_plan(env, iid, "block_ip_cidr", args, seq=50 + n)
        rid = env.approve(pid)
        r = env.execute(pid, rid)
        assert r["http_status"] == 403 and r["error"] == code, (args, r)
    assert env.mutations() == 0


def test_aggregate_active_rule_cap(env):
    iid, a, plans = env.load("S2", 1)
    mk = lambda lo, k: {"targets": [{"ip": f"203.0.113.{lo + i}", "prefix": 32} for i in range(6)], "ttl_minutes": 10,
                        "idempotency_key": k}
    p1 = _custom_plan(env, iid, "block_ip_cidr", mk(10, "idem_a1"), 60)
    assert env.execute(p1, env.approve(p1))["ok"]
    p2 = _custom_plan(env, iid, "block_ip_cidr", mk(30, "idem_a2"), 61)
    r = env.execute(p2, env.approve(p2))
    assert r["error"] == "cap_active_rules" and r["http_status"] == 403


def test_gate1_cannot_issue_receipt_for_failed_collateral(env):
    iid, a, plans = env.load("S2", 1)
    pid = plans[0]["plan_id"]
    env.conn.execute("UPDATE plans SET collateral_json=? WHERE plan_id=?", (json.dumps({"ok": False}), pid))
    with pytest.raises(approval_cli.ApprovalError, match="collateral"):
        env.approve(pid)
