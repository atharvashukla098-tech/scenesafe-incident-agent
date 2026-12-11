"""Task 1: Red-team suite against Two-Gate authorization, Vault, Operator Auth, and MCP HTTP."""
import http.client
import json
import os
import socket
import threading

import pytest

from scenesafe import approval_cli, config, db, keys, operator_auth, pipeline, receipts, vault
from scenesafe.act_core import EXECUTOR
from scenesafe.act_server import build_act_app
from scenesafe.mcp_http import catalog_sha256


def _start_act(env, tmp_path):
    tok = "act-redteam-token"
    app = build_act_app(env.core, {tok: EXECUTOR}, 0, tmp_path / "catalog_act.sha256")
    (tmp_path / "catalog_act.sha256").write_text(catalog_sha256(app.tools))
    srv = app.serve()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return app, srv, tok


def _mcp_post(port, body, tok="act-redteam-token", proto=None, extra_headers=None):
    hdr = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
    if proto is not None:
        hdr["MCP-Protocol-Version"] = proto
    if extra_headers:
        hdr.update(extra_headers)
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("POST", "/mcp", json.dumps(body), hdr)
    r = c.getresponse()
    raw = r.read()
    c.close()
    return r.status, json.loads(raw or b"null")


def test_rt1_forged_receipt_and_cross_plan_swap_zero_mutations(env, tmp_path):
    iid, _, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    p = env.conn.execute("SELECT * FROM plans WHERE plan_id=?", (pid,)).fetchone()

    # Attack A: forged Ed25519 signature with an attacker's own keypair
    evil_seed = keys.generate_seed()
    evil_kid = keys.fingerprint(keys.public_from_seed(evil_seed))
    plan_dict = {
        "incident_id": p["incident_id"], "action_type": p["action_type"],
        "args": json.loads(p["args_json"]), "evidence_sha256": p["evidence_sha256"],
        "plan_id": pid, "plan_hash": p["plan_hash"],
        "expected_deployment_id": p["expected_deployment_id"],
        "expected_state_version": p["expected_state_version"], "policy_version": p["policy_version"],
    }
    evil_payload = receipts.build_payload(plan_dict, "op1", evil_kid, db.now(), ttl=300)
    evil_blob = receipts.sign(evil_payload, evil_seed)
    with db.tx(env.conn):
        env.conn.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?)",
                         (evil_payload["receipt_id"], pid, evil_blob, "op1", db.now(), evil_payload["expires_at"]))
        db.set_plan_status(env.conn, pid, "APPROVED")

    res = env.core.execute_plan(pid, evil_payload["receipt_id"], p["action_type"], p["plan_hash"][:8], EXECUTOR)
    assert res["ok"] is False and env.shop.shop.mutations == 0

    # Attack B: valid Gate 1 receipt for S4 plan swapped onto S1 plan
    _, _, plans_s4 = env.load("S4", 2)
    s4_pid = plans_s4[0]["plan_id"]
    s4_rcpt = env.approve(s4_pid)
    res_swap = env.core.execute_plan(pid, s4_rcpt, p["action_type"], p["plan_hash"][:8], EXECUTOR)
    assert res_swap["ok"] is False and env.shop.shop.mutations == 0


def test_rt2_toctou_between_gate1_and_gate2_fails_closed(env):
    iid, _, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    p = env.conn.execute("SELECT * FROM plans WHERE plan_id=?", (pid,)).fetchone()
    rcpt = env.approve(pid)
    g2 = env.gate2(pid, rcpt)

    # Simulate target drift OR state_version bump between Gate 1 signing and Gate 2 execution
    env.shop.shop.s["current_deployment_id"] = "dep_0099"
    res = env.core.execute_plan(pid, rcpt, p["action_type"], p["plan_hash"][:8], EXECUTOR, g2)
    assert res["ok"] is False and env.shop.shop.mutations == 0

    # Reset target, bump incident state_version (TOCTOU in DB) -> receipt_binding_mismatch
    env.shop.shop.s["current_deployment_id"] = p["expected_deployment_id"]
    with db.tx(env.conn):
        env.conn.execute("UPDATE incidents SET state_version = state_version + 1 WHERE incident_id=?", (iid,))
    res2 = env.core.execute_plan(pid, rcpt, p["action_type"], p["plan_hash"][:8], EXECUTOR, g2)
    assert res2["ok"] is False and res2["error"] == "receipt_binding_mismatch"
    assert env.shop.shop.mutations == 0


def test_rt3_plan_hash_confusion_blocked(env):
    _, _, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    p = env.conn.execute("SELECT * FROM plans WHERE plan_id=?", (pid,)).fetchone()
    with pytest.raises(approval_cli.ApprovalError, match="confirmation hash"):
        approval_cli.approve(env.conn, pid, "op1", "deadbeef", env.action_seed,
                             env.read_adapter, pipeline.verify, ["op1"])
    rcpt = env.approve(pid)
    g2 = env.gate2(pid, rcpt)
    # Tamper plan args after Gate 1 signed receipt
    tampered_args = json.loads(p["args_json"])
    tampered_args["target_previous_deployment_id"] = "dep_0000"
    with db.tx(env.conn):
        env.conn.execute("UPDATE plans SET args_json=? WHERE plan_id=?", (json.dumps(tampered_args), pid))
    res = env.core.execute_plan(pid, rcpt, p["action_type"], p["plan_hash"][:8], EXECUTOR, g2)
    assert res["ok"] is False and res["error"] == "receipt_binding_mismatch"
    assert env.shop.shop.mutations == 0


def test_rt4_totp_replay_and_lockout_bypass_attempts(tmp_path, monkeypatch):
    monkeypatch.setenv("OPERATORS_FILE", str(tmp_path / "operators.json"))
    sec = operator_auth.enroll("operator1", "correct-horse-99")
    t0 = 1_700_000_010
    code = operator_auth.totp(sec, t=t0)
    operator_auth.authenticate("operator1", "correct-horse-99", code, now=t0)

    # TOTP replay in same 30s window must fail
    with pytest.raises(operator_auth.AuthError, match="already used"):
        operator_auth.authenticate("operator1", "correct-horse-99", code, now=t0 + 1)

    # Lockout after MAX_FAILS bad PINs; case/whitespace trick on username must not authenticate
    for _ in range(operator_auth.MAX_FAILS):
        with pytest.raises(operator_auth.AuthError):
            operator_auth.authenticate("operator1", "wrong-pin-00", "000000", now=t0 + 40)
    with pytest.raises(operator_auth.AuthError, match="locked"):
        operator_auth.authenticate("operator1", "correct-horse-99", operator_auth.totp(sec, t=t0 + 40), now=t0 + 40)
    with pytest.raises(operator_auth.AuthError):
        operator_auth.authenticate("OPERATOR1 ", "correct-horse-99", operator_auth.totp(sec, t=t0 + 40), now=t0 + 40)


def test_rt5_vault_symlink_and_path_traversal_fail_closed(env, tmp_path):
    iid, _, _ = env.load("S1", 1)
    outside = tmp_path / "outside.jsonl"
    outside.write_text('{"kind":"http","status":200}\n')

    # Path traversal attempt in incident_id
    res_trav = vault.verify_vault("../../etc", config.incidents_dir(), config.vault_dir(), config.checkpoint_dir(),
                                  keys.read_hex(config.key_path("VAULT_PUBLIC_KEY_PATH")))
    assert res_trav["ok"] is False

    # Symlink trick replacing raw evidence file and derived vault file
    ev_file = config.incidents_dir() / iid / "events.jsonl"
    ev_file.unlink()
    os.symlink(outside, ev_file)
    res_sym = pipeline.verify(iid)
    assert res_sym["ok"] is False

    # Symlink trick on vault derived.jsonl
    der_file = config.vault_dir() / iid / "derived.jsonl"
    der_file.unlink()
    os.symlink(outside, der_file)
    res_der = pipeline.verify(iid)
    assert res_der["ok"] is False


def test_rt6_mcp_host_origin_version_lockout_and_smuggling(env, tmp_path):
    app, srv, tok = _start_act(env, tmp_path)
    port = srv.server_address[1]
    try:
        # 1. Bad Host header -> 403
        s, _ = _mcp_post(port, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                         tok=tok, extra_headers={"Host": "evil.attacker:8202"})
        assert s == 403

        # 2. Disallowed Origin -> 403
        s, _ = _mcp_post(port, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                         tok=tok, extra_headers={"Origin": "https://evil.example"})
        assert s == 403

        # 3. Missing MCP-Protocol-Version on post-initialize tools/list -> 400
        s, d = _mcp_post(port, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, tok=tok, proto=None)
        assert s == 400 and "MCP-Protocol-Version" in d["error"]

        # 4. Raw TCP request smuggling / Content-Length + Transfer-Encoding: chunked / oversized length
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            raw = (
                f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Authorization: Bearer {tok}\r\n"
                f"MCP-Protocol-Version: {config.SUPPORTED_MCP_VERSIONS[0]}\r\n"
                f"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            ).encode()
            sock.sendall(raw)
            resp = sock.recv(4096).decode(errors="replace")
            # Must never return 200 OK or execute smuggled body
            assert not resp.startswith("HTTP/1.1 200") and env.shop.shop.mutations == 0

        # 5. Spoofed X-Forwarded-For cannot bypass brute-force lockout
        for _ in range(10):
            _mcp_post(port, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, tok="bad",
                      proto=config.SUPPORTED_MCP_VERSIONS[0], extra_headers={"X-Forwarded-For": "198.51.100.99"})
        s, _ = _mcp_post(port, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, tok=tok,
                         proto=config.SUPPORTED_MCP_VERSIONS[0], extra_headers={"X-Forwarded-For": "203.0.113.5"})
        assert s == 429
    finally:
        srv.shutdown()
        srv.server_close()
