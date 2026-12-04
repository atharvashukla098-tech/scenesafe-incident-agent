"""End-to-end flows against the real loopback target-shop + mock WAF (no LLM)."""
import json

from scenesafe import canary, config, report
from scenesafe.act_core import ActCore
from scenesafe import pipeline

ADMIN = "test-admin-token"


def run_canary(env, iid):
    return canary.run_canary(config.db_path(), env.adapter, iid, 0.15, 20)


def test_s1_bad_deploy_full_loop_with_ack_loss_recovery_and_canary(env):
    iid, a, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    assert plans[0]["args"]["target_previous_deployment_id"] == "dep_0041"   # exact id, never HEAD~1
    # canary BEFORE the fix would fail: target is unhealthy while the bad deploy is live
    assert any(env.adapter.probe()["status"] == 500 for _ in range(30))
    env.adapter._call(env.shop_url + "/admin/fault", {"mode": "drop_ack_once"})   # real failure to recover from
    rid = env.approve(pid)
    r = env.execute(pid, rid)
    assert r["ok"] and r["detail"].get("reconciled") == "ack_lost_but_applied"
    assert env.mutations() == 1                                                    # applied once, not retried blindly
    env.core._maybe_start_canary(env.conn, iid)
    v = run_canary(env, iid)
    assert v["status"] == "RECOVERED" and v["probes"] >= 100 and v["windows"] >= 6 and v["err5xx"] == 0
    rep = report.build(env.conn, iid)
    assert rep["state"] == "RECOVERED" and rep["state_changes_without_valid_receipt"] == 0
    assert rep["receipts_issued"] == rep["receipts_consumed"] == 1 and rep["memory_rows_written"] == 1
    md = report.to_markdown(rep)
    assert "Not enterprise production-ready" in md and len(md.split()) < 400   # readable in < 2 minutes


def test_memory_records_only_verified_outcomes_and_annotates_repeats(env):
    iid, a, plans = env.load("S1", 1)
    assert plans[0]["prior_verified_outcomes"] == 0
    env.execute(plans[0]["plan_id"], env.approve(plans[0]["plan_id"]))
    env.core._maybe_start_canary(env.conn, iid)
    assert env.conn.execute("SELECT COUNT(*) FROM memory").fetchone()[0] == 0     # nothing before the canary passes
    assert run_canary(env, iid)["status"] == "RECOVERED"
    rows = env.conn.execute("SELECT * FROM memory").fetchall()
    assert len(rows) == 1 and rows[0]["signature"] == "BUG:rollback_deploy"
    assert json.loads(rows[0]["provenance_json"])["canary_probes"] >= 100
    _, _, plans2 = env.load("S1", 2)
    assert plans2[0]["prior_verified_outcomes"] == 1


def test_canary_failed_freezes_and_requires_fresh_approval(env):
    iid, a, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    env.execute(pid, env.approve(pid))
    env.shop.shop.s["bad_deployment_id"] = "dep_0041"          # rollback "worked" but service is still unhealthy
    env.core._maybe_start_canary(env.conn, iid)
    v = run_canary(env, iid)
    assert v["status"] == "CANARY_FAILED"
    assert env.conn.execute("SELECT state FROM incidents WHERE incident_id=?", (iid,)).fetchone()[0] == "CANARY_FAILED"
    assert env.conn.execute("SELECT COUNT(*) FROM memory").fetchone()[0] == 0   # failed outcomes never become memory


def test_s2_attack_block_and_revoke_are_scoped(env):
    iid, a, plans = env.load("S2", 1)
    ids = {p["action_type"]: p["plan_id"] for p in plans}
    blk = next(p for p in plans if p["action_type"] == "block_ip_cidr")
    assert all(t["prefix"] == 32 for t in blk["args"]["targets"])
    assert all(r.startswith("sess_9") for r in next(p for p in plans if p["action_type"] == "revoke_sessions")["args"]["session_ids"])
    assert env.execute(ids["block_ip_cidr"], env.approve(ids["block_ip_cidr"]))["ok"]
    assert env.execute(ids["revoke_sessions"], env.approve(ids["revoke_sessions"]))["ok"]
    leases = env.conn.execute("SELECT status,addresses FROM leases").fetchall()
    assert len(leases) == 3 and all(l["status"] == "ACTIVE" and l["addresses"] == 1 for l in leases)
    assert run_canary(env, iid)["status"] == "RECOVERED"
    assert len(env.adapter.get_state()["revoked_sessions"]) == 9


def test_waf_drop_ack_reconciles_without_double_apply(env):
    iid, a, plans = env.load("S2", 1)
    blk = next(p for p in plans if p["action_type"] == "block_ip_cidr")
    env.adapter._call(env.waf_url + "/admin/fault", {"mode": "drop_ack_once"})
    r = env.execute(blk["plan_id"], env.approve(blk["plan_id"]))
    assert r["ok"]
    assert env.adapter.get_rule(f"{blk['args']['idempotency_key']}:0") is not None
    assert len(env.waf.waf.rules) == 3 and env.waf.waf.mutations == 3        # applied once each, no duplicates


def test_s3_retry_storm_rate_limit_not_ip_ban(env):
    iid, a, plans = env.load("S3", 1)
    p = plans[0]
    assert p["args"]["limit_per_minute"] == 6 and p["args"]["scope"] == "session"
    assert any(env.adapter.probe()["status"] == 500 for _ in range(30))
    assert env.execute(p["plan_id"], env.approve(p["plan_id"]))["ok"]
    kinds = {r["kind"] for r in env.waf.waf.rules.values()}
    assert kinds == {"rate_limit"}
    assert run_canary(env, iid)["status"] == "RECOVERED"


def test_s4_bug_plus_attack_canary_waits_for_all_plans(env):
    iid, a, plans = env.load("S4", 1)
    core = ActCore(config.db_path(), env.adapter, env.action_pub, pipeline.verify, canary_window_seconds=0.15,
                   canary_probes=20, auto_canary=True)
    env.core = core
    ids = {p["action_type"]: p["plan_id"] for p in plans}
    for t in ("rollback_deploy", "block_ip_cidr"):
        assert env.execute(ids[t], env.approve(ids[t]))["ok"]
    assert env.conn.execute("SELECT 1 FROM canary WHERE incident_id=?", (iid,)).fetchone() is None  # revoke still pending
    assert env.execute(ids["revoke_sessions"], env.approve(ids["revoke_sessions"]))["ok"]
    for t in core.canary_threads:
        t.join(timeout=30)
    assert env.conn.execute("SELECT status FROM canary WHERE incident_id=?", (iid,)).fetchone()[0] == "RECOVERED"
    assert report.build(env.conn, iid)["state_changes_without_valid_receipt"] == 0


def test_s6_abstain_report_shows_zero_writes(env):
    iid, a, plans = env.load("S6", 1)
    rep = report.build(env.conn, iid)
    assert rep["abstained"] and rep["plans"] == [] and rep["actions_executed"] == 0 and env.mutations() == 0
    assert "none (abstained, 0 writes)" in report.to_markdown(rep)


def test_report_counts_rejections(env):
    iid, a, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    rid = env.approve(pid)
    env.execute(pid, rid)
    env.execute(pid, rid)   # replay -> 403
    rep = report.build(env.conn, iid)
    assert rep["rejections"] == {"receipt_replayed": 1}


def test_judge_report_explains_why_for_each_outcome(env):
    iid, a, plans = env.load("S4", 1)
    md = report.to_markdown(report.build(env.conn, iid))
    assert "Nothing runs until a human approves" in md
    assert "BUG: 5xx on /checkout went from" in md and "ATTACK:" in md and "Rejected alternative:" in md
    for p in plans:
        env.execute(p["plan_id"], env.approve(p["plan_id"]))
    env.core._maybe_start_canary(env.conn, iid)
    run_canary(env, iid)
    md = report.to_markdown(report.build(env.conn, iid))
    assert "fresh probes confirm recovery" in md and "op1 approved" in md and len(md.split()) < 500
    i6, _, _ = env.load("S6", 1)
    assert "did not act: the evidence was insufficient" in report.to_markdown(report.build(env.conn, i6))
    ib, _, _ = env.load("S6B", 1)
    md = report.to_markdown(report.build(env.conn, ib))
    assert "escalated to a human" in md and "ATTACK (distributed)" in md
    i3, _, _ = env.load("S3", 1)
    assert "real customers' apps, not attackers" in report.to_markdown(report.build(env.conn, i3))
