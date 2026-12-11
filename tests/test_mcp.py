"""MCP HTTP security: bearer auth, Host/Origin, MCP-Protocol-Version handshake, catalog drift, tool lint."""
import http.client
import json
import re
import threading

import pytest

from scenesafe import config, pipeline
from scenesafe.act_server import GATE2_HEADER, build_act_app
from scenesafe.mcp_http import catalog_sha256
from scenesafe.ro_server import build_ro_app

RO_TOK, ACT_TOK = "ro-token-test", "act-token-test"
V = config.SUPPORTED_MCP_VERSIONS[0]


@pytest.fixture
def servers(env, tmp_path):
    ro = build_ro_app(config.db_path(), pipeline.verify, config.vault_dir(), {RO_TOK: "commander"}, 0, tmp_path / "ro.sha")
    act = build_act_app(env.core, {ACT_TOK: "executor"}, 0, tmp_path / "act.sha")
    for app, f in ((ro, "ro.sha"), (act, "act.sha")):
        (tmp_path / f).write_text(catalog_sha256(app.tools) + "\n")
        srv = app.serve()
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield ro, act, tmp_path
    for app in (ro, act):
        app.server.shutdown()
        app.server.server_close()


def post(app, body, token=None, headers=None, raw=None):
    c = http.client.HTTPConnection("127.0.0.1", app.server.server_address[1], timeout=5)
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    h.update(headers or {})
    c.request("POST", "/mcp", raw if raw is not None else json.dumps(body), h)
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, (json.loads(data) if data else None)


INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": V, "capabilities": {},
                                                                       "clientInfo": {"name": "t", "version": "1"}}}
LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
PV = {"MCP-Protocol-Version": V}


def test_missing_or_bad_token_401(servers):
    ro, act, _ = servers
    assert post(ro, INIT)[0] == 401
    assert post(ro, INIT, "wrong")[0] == 401
    assert post(act, INIT, RO_TOK)[0] == 401         # RO token is useless on scenesafe-act
    assert post(ro, INIT, ACT_TOK)[0] == 401         # and vice versa
    assert post(ro, INIT, RO_TOK)[0] == 200


def test_forged_host_and_origin_403_even_with_valid_token(servers):
    ro, act, _ = servers
    for app, tok in ((ro, RO_TOK), (act, ACT_TOK)):
        assert post(app, INIT, tok, {"Host": "evil.example.com"})[0] == 403
        assert post(app, INIT, tok, {"Host": "127.0.0.1:1"})[0] == 403
        assert post(app, INIT, tok, {"Origin": "http://evil.example.com"})[0] == 403
        assert post(app, INIT, tok, {"Origin": "null"})[0] == 403
        assert post(app, INIT, tok)[0] == 200         # no Origin header (non-browser client) is fine
    # Host/Origin are checked before auth: a forged Host without a token is still 403 (no oracle for tokens)
    assert post(ro, INIT, None, {"Host": "evil.example.com"})[0] == 403


def test_handshake_initialize_without_version_header_then_header_required(servers):
    ro, _, _ = servers
    s, b = post(ro, INIT, RO_TOK)                                   # no MCP-Protocol-Version header: succeeds
    assert s == 200 and b["result"]["protocolVersion"] == V
    assert post(ro, {**INIT, "params": {**INIT["params"], "protocolVersion": "1999-01-01"}}, RO_TOK)[1]["result"]["protocolVersion"] == V
    assert post(ro, LIST, RO_TOK)[0] == 400                          # subsequent POST without the header: rejected
    assert post(ro, LIST, RO_TOK, {"MCP-Protocol-Version": "1999-01-01"})[0] == 400
    s, b = post(ro, LIST, RO_TOK, PV)
    assert s == 200 and len(b["result"]["tools"]) == 8
    assert post(ro, {"jsonrpc": "2.0", "method": "notifications/initialized"}, RO_TOK, PV)[0] == 202


def test_malformed_requests(servers):
    ro, _, _ = servers
    assert post(ro, None, RO_TOK, PV, raw='{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}')[0] == 400   # duplicate keys
    assert post(ro, None, RO_TOK, PV, raw="not json")[0] == 400
    assert post(ro, None, RO_TOK, PV, raw="[" * 500)[0] == 400
    assert post(ro, None, RO_TOK, PV, raw="x" * 70000)[0] == 413
    c = http.client.HTTPConnection("127.0.0.1", ro.server.server_address[1])
    c.request("GET", "/mcp", headers={"Authorization": f"Bearer {RO_TOK}"})
    assert c.getresponse().status == 405


def test_strict_schemas_reject_extra_and_bad_args(servers):
    ro, act, _ = servers
    call = lambda name, args: {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": name, "arguments": args}}
    err = post(ro, call("get_plan", {"plan_id": "plan_abc", "extra": 1}), RO_TOK, PV)[1]["error"]
    assert err["code"] == -32602 and "unexpected keys ['extra']" in err["message"]
    assert "error" in post(ro, call("get_plan", {"plan_id": "'; DROP TABLE plans;--"}), RO_TOK, PV)[1]
    assert "error" in post(ro, call("get_analysis", {"incident_id": "../../etc/passwd"}), RO_TOK, PV)[1]
    assert "error" in post(act, call("execute_plan", {"plan_id": "plan_abc", "receipt_id": "rcpt_" + "a" * 24,
                                                       "action_type": "rm -rf /", "plan_hash8": "deadbeef"}), ACT_TOK, PV)[1]
    assert "error" in post(act, call("shell", {"cmd": "id"}), ACT_TOK, PV)[1]


def test_execute_plan_over_mcp_rejects_fake_receipt_with_403_payload(env, servers):
    _, act, _ = servers
    iid, a, plans = env.load("S1", 1)
    p = plans[0]
    body = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "execute_plan", "arguments": {
        "plan_id": p["plan_id"], "receipt_id": "rcpt_" + "b" * 24, "action_type": p["action_type"],
        "plan_hash8": p["plan_hash"][:8]}}}
    s, b = post(act, body, ACT_TOK, PV)
    out = json.loads(b["result"]["content"][0]["text"])
    assert s == 200 and b["result"]["isError"] is True and out["http_status"] == 403 and out["state_changed"] is False
    assert env.mutations() == 0


def test_full_gate_flow_over_mcp(env, servers):
    ro, act, _ = servers
    iid, a, plans = env.load("S1", 1)
    p = plans[0]
    rid = env.approve(p["plan_id"])
    call = lambda name, args: {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": name, "arguments": args}}
    s, b = post(act, call("describe_plan", {"plan_id": p["plan_id"]}), ACT_TOK, PV)
    d = json.loads(b["result"]["content"][0]["text"])
    assert d["receipt_ids"] == [rid] and d["plan_hash8"] == p["plan_hash"][:8]
    args = {"plan_id": p["plan_id"], "receipt_id": rid, "action_type": d["action_type"], "plan_hash8": d["plan_hash8"]}
    denied_s, denied_b = post(act, call("execute_plan", args), ACT_TOK, PV)
    denied = json.loads(denied_b["result"]["content"][0]["text"])
    assert denied_s == 200 and denied["error"] == "gate2_missing" and env.mutations() == 0
    g2 = env.gate2(p["plan_id"], rid)
    s, b = post(act, call("execute_plan", args), ACT_TOK, {**PV, GATE2_HEADER: g2})
    assert json.loads(b["result"]["content"][0]["text"])["ok"] is True
    s, b = post(act, call("execute_plan", args), ACT_TOK, PV)       # replay
    assert json.loads(b["result"]["content"][0]["text"])["error"] == "receipt_replayed"
    s, b = post(ro, call("get_report", {"incident_id": iid}), RO_TOK, PV)
    rep = json.loads(b["result"]["content"][0]["text"])["report"]
    assert rep["state_changes_without_valid_receipt"] == 0
    assert rep["rejections"] == {"gate2_missing": 1, "receipt_replayed": 1}


def test_catalog_drift_fails_closed(servers):
    ro, act, tmp = servers
    call = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_incidents", "arguments": {}}}
    assert "result" in post(ro, LIST, RO_TOK, PV)[1]
    # 1-byte tamper of the pinned manifest
    f = tmp / "ro.sha"
    good = f.read_text()
    f.write_text(("0" if good[0] != "0" else "1") + good[1:])
    for m in (LIST, call):
        assert post(ro, m, RO_TOK, PV)[1]["error"]["message"] == "catalog_drift_detected"
    f.write_text(good)
    assert "result" in post(ro, LIST, RO_TOK, PV)[1]
    # 1-byte tamper of a tool definition (e.g. rug-pull in a description)
    t = act.tools["describe_plan"]
    t.description += "x"
    assert post(act, {**LIST}, ACT_TOK, PV)[1]["error"]["message"] == "catalog_drift_detected"
    t.description = t.description[:-1]
    assert "result" in post(act, LIST, ACT_TOK, PV)[1]


def test_mislabeled_tool_lint_and_surface(servers):
    ro, act, _ = servers
    for t in ro.tools.values():
        d = t.definition()
        assert d["annotations"]["readOnlyHint"] is True
    for name in ("execute_plan", "deny_plan"):
        a = act.tools[name].definition()["annotations"]
        assert a["readOnlyHint"] is False and a["destructiveHint"] is True
    assert set(act.tools) == {"describe_plan", "execute_plan", "deny_plan"}
    banned = re.compile(r"shell|sql|query|write|delete|remove|rm_|exec$|eval|bash|run_command", re.I)
    for app in (ro, act):
        assert not [n for n in app.tools if banned.search(n)]
    # no free-form string args beyond constrained ids/enums on the write server
    for t in act.tools.values():
        for p in t.schema["properties"].values():
            assert p.get("pattern") or p.get("enum")
        assert t.schema["additionalProperties"] is False
