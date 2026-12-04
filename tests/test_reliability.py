"""Crash recovery, leases, WAL under multiple processes, backup/integrity, malformed-input robustness."""
import http.client
import json
import subprocess
import sys
import textwrap
import threading

import pytest

from scenesafe import canary, config, db, receipts
from scenesafe.act_server import build_act_app
from scenesafe.mcp_http import catalog_sha256

TOK = "act-token-test"


def simulate_crash_after_consume(env, pid, rid, apply_first):
    """Receipt consumed + plan/action EXECUTING, then the process 'dies' (optionally after the target applied)."""
    p = env.conn.execute("SELECT * FROM plans WHERE plan_id=?", (pid,)).fetchone()
    args = json.loads(p["args_json"])
    with db.tx(env.conn):
        env.conn.execute("INSERT INTO consumed_receipts VALUES(?,?,?)", (rid, db.now() - 120, "executed"))
        db.set_plan_status(env.conn, pid, "EXECUTING")
        env.conn.execute("INSERT INTO actions VALUES(?,?,?,?,?,?,?,?)", (
            f"act_{pid}", pid, rid, args["idempotency_key"], "EXECUTING", "{}", db.now() - 120, db.now() - 120))
    if apply_first:
        env.adapter.rollback(args)


def test_crash_after_apply_reconciles_without_reapplying(env):
    iid, a, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    simulate_crash_after_consume(env, pid, env.approve(pid), apply_first=True)
    rep = env.core.reconcile(stuck_after=30)
    assert rep["actions"][f"act_{pid}"] == "SUCCEEDED"
    assert env.mutations() == 1                                   # observed, never re-applied
    st = env.conn.execute("SELECT status FROM plans WHERE plan_id=?", (pid,)).fetchone()[0]
    assert st == "SUCCEEDED"
    assert env.conn.execute("SELECT status FROM canary WHERE incident_id=?", (iid,)).fetchone()[0] == "REMEDIATED_PENDING_CANARY"


def test_crash_before_apply_marks_failed_and_never_retries(env):
    iid, a, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    rid = env.approve(pid)
    simulate_crash_after_consume(env, pid, rid, apply_first=False)
    rep = env.core.reconcile(stuck_after=30)
    assert rep["actions"][f"act_{pid}"] == "FAILED" and env.mutations() == 0
    assert env.execute(pid, rid)["error"] == "receipt_replayed"   # needs a fresh human approval
    assert env.mutations() == 0


def test_recent_actions_are_not_touched(env):
    iid, a, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    simulate_crash_after_consume(env, pid, env.approve(pid), apply_first=False)
    env.conn.execute("UPDATE actions SET updated_at=?", (db.now(),))
    assert env.core.reconcile(stuck_after=30)["actions"] == {}    # may still be in flight


def test_unreachable_target_leaves_action_flagged(env):
    iid, a, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    simulate_crash_after_consume(env, pid, env.approve(pid), apply_first=False)
    env.shop.shutdown(); env.shop.server_close()
    assert env.core.reconcile(stuck_after=30)["actions"][f"act_{pid}"] == "target_unreachable"
    assert env.conn.execute("SELECT status FROM actions").fetchone()[0] == "EXECUTING"
    env.shop = type("D", (), {"shutdown": lambda s: None, "server_close": lambda s: None})()


def test_startup_fails_safe_interrupted_canary_and_expires_leases(env):
    iid, a, plans = env.load("S2", 1)
    blk = next(p for p in plans if p["action_type"] == "block_ip_cidr")
    assert env.execute(blk["plan_id"], env.approve(blk["plan_id"]))["ok"]
    env.core._maybe_start_canary(env.conn, iid)          # row created, no thread (process 'crashed')
    env.conn.execute("UPDATE leases SET expires_at=?", (db.now() - 1,))
    rep = env.core.reconcile(at_startup=True)
    assert rep["leases_expired"] == 3 and rep["canaries_failed"] == 0   # revoke plan still pending -> no canary yet
    assert {r[0] for r in env.conn.execute("SELECT status FROM leases")} == {"EXPIRED"}


def test_interrupted_canary_state(env):
    iid, a, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    env.execute(pid, env.approve(pid))
    env.core._maybe_start_canary(env.conn, iid)
    assert env.core.reconcile(at_startup=True)["canaries_failed"] == 1
    assert env.conn.execute("SELECT state FROM incidents").fetchone()[0] == "CANARY_FAILED"
    assert "interrupted_by_restart" in env.conn.execute("SELECT verdict_json FROM canary").fetchone()[0]


def test_canary_thread_error_fails_safe(env, monkeypatch):
    iid, a, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    env.execute(pid, env.approve(pid))
    env.core._maybe_start_canary(env.conn, iid)
    monkeypatch.setattr(canary, "run_canary", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    canary._safe_run(config.db_path(), env.adapter, iid, 0.1, 5)
    assert env.conn.execute("SELECT state FROM incidents").fetchone()[0] == "CANARY_FAILED"


def test_reanalysis_after_recovery_does_not_replan(env):
    from scenesafe import pipeline
    iid, a, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    env.execute(pid, env.approve(pid))
    before = env.conn.execute("SELECT COUNT(*) FROM plans").fetchone()[0]
    analysis, again = pipeline.analyze_incident(env.conn, iid, env.adapter)   # target is now dep_0041
    assert env.conn.execute("SELECT COUNT(*) FROM plans").fetchone()[0] == before
    assert [p["status"] for p in again] == ["SUCCEEDED"]
    assert env.conn.execute("SELECT state_version FROM incidents").fetchone()[0] == 0


def test_integrity_check_and_online_backup(env, tmp_path):
    iid, a, plans = env.load("S1", 1)
    assert db.integrity_ok(env.conn)
    dest = tmp_path / "bk" / "copy.db"
    db.backup(env.conn, dest)
    c = db.connect(dest)
    assert c.execute("SELECT COUNT(*) FROM plans").fetchone()[0] == 1 and db.integrity_ok(c)
    assert env.conn.execute("PRAGMA synchronous").fetchone()[0] == 2          # FULL
    assert env.conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert env.conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_multi_process_wal_writers_no_lost_rows(env, tmp_path):
    code = textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {str(config.ROOT)!r})
        from scenesafe import db
        c = db.connect({str(config.db_path())!r})
        for i in range(60):
            with db.tx(c):
                db.audit(c, "stress", "t", "p" + sys.argv[1], "ALLOWED", str(i))
    """)
    procs = [subprocess.Popen([sys.executable, "-c", code, str(n)]) for n in range(4)]
    assert [p.wait(timeout=60) for p in procs] == [0, 0, 0, 0]
    assert env.conn.execute("SELECT COUNT(*) FROM audit WHERE component='stress'").fetchone()[0] == 240
    assert db.integrity_ok(env.conn)


def test_ipv6_caps(env):
    from scenesafe.act_core import Reject
    chk = lambda tgt: env.core._check_caps(env.conn, "block_ip_cidr", {"targets": [tgt]}, db.now())
    chk({"ip": "2001:db8::1", "prefix": 128})
    chk({"ip": "2001:db8::", "prefix": 56})
    with pytest.raises(Reject):
        chk({"ip": "2001:db8::", "prefix": 48})
    with pytest.raises(Reject):
        chk({"ip": "2001:db8::1", "prefix": 56})        # host bits set


def test_receipt_type_confusion_rejected(env):
    from scenesafe import keys
    iid, a, plans = env.load("S1", 1)
    p = env.conn.execute("SELECT * FROM plans").fetchone()
    plan = {"incident_id": iid, "action_type": p["action_type"], "args": json.loads(p["args_json"]),
            "evidence_sha256": p["evidence_sha256"], "plan_id": p["plan_id"], "plan_hash": p["plan_hash"],
            "expected_deployment_id": p["expected_deployment_id"], "expected_state_version": 0,
            "policy_version": p["policy_version"]}
    kid = keys.fingerprint(env.action_pub)
    for field, bad in (("expires_at", "9999999999"), ("expected_state_version", True), ("nonce", 5), ("args", [])):
        payload = receipts.build_payload(plan, "op1", kid, db.now())
        payload[field] = bad
        blob = receipts.sign(payload, env.action_seed)
        with pytest.raises(receipts.ReceiptError) as e:
            receipts.parse_and_verify(blob, env.action_pub, db.now())
        assert e.value.code == "bad_field_types"


def test_mcp_malformed_params_do_not_kill_server(env, tmp_path):
    app = build_act_app(env.core, {TOK: "executor"}, 0, tmp_path / "m.sha")
    (tmp_path / "m.sha").write_text(catalog_sha256(app.tools))
    srv = app.serve()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    hdr = {"Authorization": f"Bearer {TOK}", "MCP-Protocol-Version": config.SUPPORTED_MCP_VERSIONS[0],
           "Content-Type": "application/json"}
    def post(body):
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
        c.request("POST", "/mcp", json.dumps(body), hdr)
        r = c.getresponse(); out = (r.status, json.loads(r.read() or b"null")); c.close(); return out
    for body in ({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": []},
                 {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": ["x"], "arguments": 5}},
                 {"jsonrpc": "2.0", "id": {"a": 1}, "method": 5},
                 {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "execute_plan", "arguments": []}}):
        s, b = post(body)
        assert s in (200, 400) and ("error" in b)
    assert post({"jsonrpc": "2.0", "id": 9, "method": "ping"})[0] == 200      # still alive
    srv.shutdown(); srv.server_close()


def test_totp_rfc6238_vectors():
    import base64
    from scenesafe.operator_auth import totp
    secret = base64.b32encode(b"12345678901234567890").decode()
    # RFC 6238 Appendix B (SHA1), 8 digits
    for t, want in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (2000000000, "69279037")):
        assert totp(secret, t, digits=8) == want


def test_operator_auth_pin_totp_lockout_replay(env, monkeypatch, tmp_path):
    from scenesafe import operator_auth as oa
    monkeypatch.setenv("OPERATORS_FILE", str(tmp_path / "ops.json"))
    with pytest.raises(oa.AuthError):
        oa.authenticate("op1", "whatever!!", "000000")                # nobody enrolled -> fail closed
    with pytest.raises(oa.AuthError):
        oa.enroll("op1", "short")
    sec = oa.enroll("op1", "correct horse")
    now = 1_900_000_000
    assert oa.authenticate("op1", "correct horse", oa.totp(sec, now), now)
    with pytest.raises(oa.AuthError, match="already used"):          # same code cannot be replayed
        oa.authenticate("op1", "correct horse", oa.totp(sec, now), now)
    with pytest.raises(oa.AuthError):
        oa.authenticate("op1", "correct horse", "123456", now + 60)   # PIN alone is not enough
    with pytest.raises(oa.AuthError):
        oa.authenticate("op1", "wrong pin!!", oa.totp(sec, now + 90), now + 90)   # TOTP alone is not enough
    for i in range(3):
        with pytest.raises(oa.AuthError):
            oa.authenticate("op1", "bad", "000000", now + 100 + i)
    with pytest.raises(oa.AuthError, match="locked"):                 # 5 failures -> locked, even with good creds
        oa.authenticate("op1", "correct horse", oa.totp(sec, now + 120), now + 120)
    assert oa.authenticate("op1", "correct horse", oa.totp(sec, now + 1200), now + 1200)   # lock expires
    raw = (tmp_path / "ops.json").read_text()
    assert "correct horse" not in raw and (tmp_path / "ops.json").stat().st_mode & 0o777 == 0o600


def test_cli_approve_requires_pin_and_totp(env, monkeypatch, tmp_path):
    from scenesafe import approval_cli, operator_auth as oa
    monkeypatch.setenv("OPERATORS_FILE", str(tmp_path / "ops.json"))
    monkeypatch.setenv("TARGET_ADMIN_TOKEN", "")
    monkeypatch.setenv("TARGET_READ_TOKEN", "test-read-token")
    monkeypatch.setenv("TARGET_SHOP_PORT", str(env.shop.server_address[1]))
    monkeypatch.setenv("MOCK_WAF_PORT", str(env.waf.server_address[1]))
    iid, a, plans = env.load("S1", 1)
    pid, h8 = plans[0]["plan_id"], plans[0]["plan_hash"][:8]
    sec = oa.enroll("op1", "correct horse")
    monkeypatch.setenv("SCENESAFE_OPERATOR_PIN", "correct horse")
    monkeypatch.setenv("SCENESAFE_OPERATOR_TOTP", "000000")
    assert approval_cli.main(["approve", pid, "--approver", "op1", "--confirm", h8]) == 2
    assert env.conn.execute("SELECT COUNT(*) FROM receipts").fetchone()[0] == 0
    monkeypatch.setenv("SCENESAFE_OPERATOR_TOTP", oa.totp(sec))
    assert approval_cli.main(["approve", pid, "--approver", "op1", "--confirm", h8]) == 0
    assert env.conn.execute("SELECT status FROM plans").fetchone()[0] == "APPROVED"
    login = env.conn.execute("SELECT reason FROM audit WHERE tool='login'").fetchone()[0]
    assert "os_user=" in login and "uid=" in login


def test_loose_private_key_permissions_refused(env, tmp_path, monkeypatch):
    import os
    from scenesafe import keys
    k = config.key_path("ACTION_SIGNING_KEY_PATH")
    os.chmod(k, 0o644)
    with pytest.raises(PermissionError):
        keys.read_secret(k)
    monkeypatch.setenv("SCENESAFE_ALLOW_LOOSE_KEY_PERMS", "1")
    assert len(keys.read_secret(k)) == 32
    monkeypatch.delenv("SCENESAFE_ALLOW_LOOSE_KEY_PERMS")
    os.chmod(k, 0o600)
    assert len(keys.read_secret(k)) == 32


def test_lease_expiry_verified_and_delay_removal_fault_detected(env):
    iid, a, plans = env.load("S2", 1)
    blk = next(p for p in plans if p["action_type"] == "block_ip_cidr")
    env.adapter._call(env.waf_url + "/admin/fault", {"mode": "delay_removal"})
    assert env.execute(blk["plan_id"], env.approve(blk["plan_id"]))["ok"]
    for r in env.waf.waf.rules.values():
        r["expires_at"] = 0                                    # TTL passed on the WAF
    env.conn.execute("UPDATE leases SET expires_at=?", (db.now() - 1,))
    # WAF honours an explicit release -> verified EXPIRED
    rep = env.core.reconcile()
    assert rep["leases_expired"] == 3 and rep["leases_release_failed"] == 0
    assert env.waf.waf.active() == []


def test_release_failure_when_waf_ignores_release(env, monkeypatch):
    iid, a, plans = env.load("S2", 1)
    blk = next(p for p in plans if p["action_type"] == "block_ip_cidr")
    assert env.execute(blk["plan_id"], env.approve(blk["plan_id"]))["ok"]
    env.conn.execute("UPDATE leases SET expires_at=?", (db.now() - 1,))
    monkeypatch.setattr(env.adapter, "release_rule", lambda rid: {"ok": True})   # WAF silently keeps the rule
    rep = env.core.reconcile()
    assert rep["leases_release_failed"] == 3
    assert {r[0] for r in env.conn.execute("SELECT status FROM leases")} == {"RELEASE_FAILED"}


def test_mcp_auth_failure_lockout_and_rate_limit(env, tmp_path, monkeypatch):
    from scenesafe import mcp_http
    app = build_act_app(env.core, {TOK: "executor"}, 0, tmp_path / "m.sha")
    (tmp_path / "m.sha").write_text(catalog_sha256(app.tools))
    srv = app.serve()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    def post(tok):
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
        c.request("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
                  {"Authorization": f"Bearer {tok}", "MCP-Protocol-Version": config.SUPPORTED_MCP_VERSIONS[0]})
        r = c.getresponse(); r.read(); c.close(); return r.status
    assert [post("guess") for _ in range(10)] == [401] * 10
    assert post("guess") == 429 and post(TOK) == 429           # brute force locks the client out, even good tokens
    app.fails = mcp_http._Window()
    monkeypatch.setattr(mcp_http, "RATE_PER_MIN", 5)
    assert [post(TOK) for _ in range(6)] == [200] * 5 + [429]
    srv.shutdown(); srv.server_close()


def test_target_admin_rejects_malformed_bodies(env):
    import urllib.request, urllib.error
    def raw(url, data):
        req = urllib.request.Request(url, data=data, method="POST",
                                     headers={"Authorization": "Bearer test-admin-token", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=3) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
    assert raw(env.shop_url + "/admin/rollback", b"[1,2]") == 400
    assert raw(env.shop_url + "/admin/revoke_sessions", b'{"session_ids":"sess_x"}') == 400
    assert raw(env.waf_url + "/admin/rules", b'{"kind":"ip_block","rule_id":"r","subject":"1.2.3.4/32","ttl_minutes":"9"}') == 400
    assert raw(env.waf_url + "/admin/rules", b"not json") == 400
    assert env.mutations() == 0


def test_act_private_ledger_blocks_replay_even_if_shared_db_is_tampered(env):
    iid, a, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    rid = env.approve(pid)
    assert env.execute(pid, rid)["ok"]
    # attacker with write access to the SHARED db tries to revive the receipt
    env.conn.execute("DELETE FROM consumed_receipts")
    env.conn.execute("UPDATE plans SET status='APPROVED' WHERE plan_id=?", (pid,))
    env.conn.execute("DELETE FROM actions")
    env.shop.shop.s["current_deployment_id"] = "dep_0042"
    r = env.execute(pid, rid)
    assert r["http_status"] == 403 and r["error"] == "receipt_replayed"
    assert env.mutations() == 1


def test_read_token_cannot_mutate_target(env):
    from scenesafe.adapters import TargetRejected
    iid, a, plans = env.load("S1", 1)
    args = plans[0]["args"]
    assert env.read_adapter.get_state()["current_deployment_id"] == "dep_0042"     # reads work
    with pytest.raises(TargetRejected) as e:
        env.read_adapter.rollback(args)
    assert e.value.status == 403
    with pytest.raises(TargetRejected):
        env.read_adapter.apply_rule({"kind": "ip_block", "rule_id": "x", "subject": "203.0.113.7/32", "ttl_minutes": 5})
    assert env.mutations() == 0


def test_isolation_self_check_detects_readable_secret(tmp_path, monkeypatch):
    from scenesafe import isolation
    secret = tmp_path / "k"
    secret.write_text("x")
    monkeypatch.setenv("SCENESAFE_FORBIDDEN_READ", str(secret))
    assert isolation.violations() == [f"can read {secret}"]
    monkeypatch.setenv("SCENESAFE_ISOLATED", "1")
    with pytest.raises(SystemExit) as e:
        isolation.self_check("act")
    assert e.value.code == 3


def test_single_act_instance_lock(tmp_path):
    from scenesafe.act_core import InstanceLock
    a = InstanceLock(tmp_path / "ledger")
    with pytest.raises(RuntimeError):
        InstanceLock(tmp_path / "ledger")
    a.f.close()
    InstanceLock(tmp_path / "ledger")


def test_startup_reconcile_of_crashed_action_keeps_its_new_canary(env):
    iid, a, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    simulate_crash_after_consume(env, pid, env.approve(pid), apply_first=True)
    rep = env.core.reconcile(stuck_after=0, at_startup=True)
    assert rep["actions"][f"act_{pid}"] == "SUCCEEDED" and rep["canaries_failed"] == 0
    assert env.conn.execute("SELECT status FROM canary WHERE incident_id=?", (iid,)).fetchone()[0] == "REMEDIATED_PENDING_CANARY"
