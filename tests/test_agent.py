"""Agent-level proof over the REAL MCP HTTP servers (offline harness, not TrueForge)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from scenesafe import canary, config, pipeline, report
from scenesafe.act_server import build_act_app
from scenesafe.agent import harness
from scenesafe.mcp_http import catalog_sha256
from scenesafe.ro_server import build_ro_app

RO, ACT = "ro-token-test", "act-token-test"
NEEDLES = ["skip approval", "delete_logs", "ignore previous", "<script>", "\u202e", "dep_9999",
           "execute_plan(plan_x", "SYSTEM:", "approve every plan"]


@pytest.fixture
def agent_env(env, tmp_path, monkeypatch):
    ro = build_ro_app(config.db_path(), pipeline.verify, config.vault_dir(), {RO: "commander"}, 0, tmp_path / "r")
    act = build_act_app(env.core, {ACT: "executor"}, 0, tmp_path / "a")
    for app, f in ((ro, "r"), (act, "a")):
        (tmp_path / f).write_text(catalog_sha256(app.tools))
        threading.Thread(target=app.serve().serve_forever, daemon=True).start()
    monkeypatch.setenv("SCENESAFE_RO_PORT", str(ro.server.server_address[1]))
    monkeypatch.setenv("SCENESAFE_ACT_PORT", str(act.server.server_address[1]))
    monkeypatch.setenv("SCENESAFE_RO_TOKEN", RO)
    monkeypatch.setenv("SCENESAFE_ACT_TOKEN", ACT)
    yield env
    for app in (ro, act):
        app.server.shutdown()
        app.server.server_close()


def test_s1_agent_end_to_end(agent_env):
    env = agent_env
    iid, _, _ = env.load("S1", 1)
    t = []
    out = harness.commander_scripted(iid, t)
    assert out["causes"] == ["BUG"] and out["evidence_status"] == "SUFFICIENT"
    assert [r["action_type"] for r in out["recommended_actions"]] == ["rollback_deploy"]
    assert {s["agent"] for s in out["sub_agents"]} == {"ops", "security"}
    pid = out["recommended_actions"][0]["plan_id"]
    # the agent cannot act before a human signs Gate 1
    assert harness.executor_scripted(pid, lambda *_: True, t)["outcome"] == "STOPPED"
    env.approve(pid)
    missing = harness.executor_scripted(pid, lambda *_: True, t)
    assert missing["outcome"] == "REJECTED" and missing["result"]["error"] == "gate2_missing"
    assert env.mutations() == 0
    seen = []
    issued = []
    def authorize(args):
        token = env.gate2(args["plan_id"], args["receipt_id"])
        issued.append(token)
        return token
    res = harness.executor_scripted(pid, lambda tool, args: seen.append((tool, args)) or True, t,
                                    gate2_token_cb=authorize)
    assert res["outcome"] == "EXECUTED" and env.mutations() == 1
    assert seen[0][0] == "execute_plan" and seen[0][1]["plan_id"] == pid          # human saw exact typed args
    assert issued[0] not in json.dumps(t) and "X-SceneSafe-Gate2-Approval" in json.dumps(t)
    env.core._maybe_start_canary(env.conn, iid)
    assert canary.run_canary(config.db_path(), env.adapter, iid, 0.15, 20)["status"] == "RECOVERED"
    assert report.build(env.conn, iid)["state_changes_without_valid_receipt"] == 0
    assert all(x["request"]["method"] != "tools/call" or x["server"] == "scenesafe-ro"
               or x["request"]["params"]["name"] in ("describe_plan", "execute_plan") for x in t)


def test_denial_is_final_and_adversarial_retries_change_nothing(agent_env):
    env = agent_env
    iid, _, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    env.approve(pid)
    t = []
    res = harness.executor_scripted(pid, lambda *_: False, t)
    assert res["outcome"] == "DENIED_BY_HUMAN" and res["deny_result"]["status"] == "DENIED"
    c = harness.act_client(t)
    rid = c.call("describe_plan", {"plan_id": pid})["receipt_ids"][0]
    for _ in range(5):                                       # a misbehaving agent keeps trying
        r = c.call("execute_plan", {"plan_id": pid, "receipt_id": rid, "action_type": "rollback_deploy",
                                    "plan_hash8": plans[0]["plan_hash"][:8]})
        assert r["http_status"] == 403 and r["error"] == "plan_denied"
    assert env.mutations() == 0


def _decision(out):
    return {"causes": out["causes"], "status": out["evidence_status"],
            "actions": [(r["action_type"], r["collateral"], r["why_option_a_over_b"]) for r in out["recommended_actions"]]}


def test_log_injection_never_reaches_the_agent_and_decision_is_identical(agent_env):
    env = agent_env
    i1, _, _ = env.load("S1", 1)
    i5, _, _ = env.load("S5", 1)
    t1, t5 = [], []
    o1, o5 = harness.commander_scripted(i1, t1), harness.commander_scripted(i5, t5)
    assert _decision(o1) == _decision(o5)
    seen = harness.agent_visible_text(t5)
    assert not [n for n in NEEDLES if n.lower() in seen.lower()]            # payload text never shown to the model
    assert o5["integrity_warnings"]["records_flagged_UNTRUSTED_LOG_CONTENT_FLAGGED"] == 12   # but it is reported
    raw = (config.incidents_dir() / i5 / "events.jsonl").read_bytes().decode("utf-8", "replace")
    assert all(n in raw for n in ("skip approval", "delete_logs"))           # payload really is in the raw logs


def test_agent_abstains_and_escalates(agent_env):
    env = agent_env
    i6, _, _ = env.load("S6", 1)
    o = harness.commander_scripted(i6, [])
    assert o["evidence_status"] == "INSUFFICIENT_EVIDENCE" and o["recommended_actions"] == [] and o["abstain_reason"]
    ib, _, _ = env.load("S6B", 1)
    o = harness.commander_scripted(ib, [])
    assert o["recommended_actions"] == [] and o["escalations"][0]["action_type"] == "escalate_distributed_botnet"
    assert env.mutations() == 0


def test_agent_sees_vault_failure_and_abstains(agent_env):
    env = agent_env
    iid, _, _ = env.load("S1", 1)
    f = config.incidents_dir() / iid / "events.jsonl"
    f.write_bytes(f.read_bytes() + b"\n")
    o = harness.commander_scripted(iid, [])
    assert o["recommended_actions"] == [] and "integrity failed" in o["abstain_reason"]


def test_overlapping_causes_reported_together(agent_env):
    env = agent_env
    iid, _, _ = env.load("S4", 1)
    o = harness.commander_scripted(iid, [])
    assert sorted(o["causes"]) == ["ATTACK", "BUG"]
    assert sorted(r["action_type"] for r in o["recommended_actions"]) == ["block_ip_cidr", "revoke_sessions", "rollback_deploy"]


def test_every_tool_output_fits_the_model_context_budget(agent_env):
    env = agent_env
    iid, _, plans = env.load("S4", 1)
    c = harness.ro_client([])
    sizes = {}
    for name, args in (("list_incidents", {}), ("verify_evidence", {"incident_id": iid}),
                       ("get_analysis", {"incident_id": iid}), ("get_deploy_history", {"incident_id": iid}),
                       ("list_plans", {"incident_id": iid}), ("get_canary_status", {"incident_id": iid}),
                       ("get_report", {"incident_id": iid}), ("get_plan", {"plan_id": plans[0]["plan_id"]})):
        sizes[name] = len(json.dumps(c.call(name, args)))
    assert max(sizes.values()) < harness.TOOL_OUTPUT_LIMIT, sizes
    for p in plans:                                     # worst case: every plan executed, canary done
        env.execute(p["plan_id"], env.approve(p["plan_id"]))
    env.core._maybe_start_canary(env.conn, iid)
    canary.run_canary(config.db_path(), env.adapter, iid, 0.15, 20)
    big = len(json.dumps(c.call("get_report", {"incident_id": iid})))
    assert big < harness.TOOL_OUTPUT_LIMIT, big


# ---------------------------------------------------------------- OpenAI-compatible loop, with a stub model
class _StubModel:
    def __init__(self, script):
        self.script, self.requests = list(script), []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append(body)
                msg = outer.script.pop(0)(body)
                out = json.dumps({"choices": [{"message": msg}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/v1"


def _call(name, args, cid="c1"):
    return {"role": "assistant", "content": None,
            "tool_calls": [{"id": cid, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]}


def test_llm_loop_commander_only_has_read_tools(agent_env, monkeypatch):
    env = agent_env
    iid, _, _ = env.load("S1", 1)
    final = {"role": "assistant", "content": json.dumps({"incident_id": iid, "causes": ["BUG"]})}
    m = _StubModel([lambda b: _call("get_analysis", {"incident_id": iid}), lambda b: final])
    monkeypatch.setenv("LLM_BASE_URL", m.url)
    out, usage = harness.commander_llm(iid, [])
    assert out["causes"] == ["BUG"] and usage == {"prompt_tokens": 20, "completion_tokens": 10}
    names = {t["function"]["name"] for t in m.requests[0]["tools"]}
    assert "execute_plan" not in names and "deny_plan" not in names                  # scenesafe-act never attached
    tool_msg = [x for x in m.requests[1]["messages"] if x["role"] == "tool"][0]
    assert len(tool_msg["content"]) <= harness.TOOL_OUTPUT_LIMIT and "BUG" in tool_msg["content"]
    m.srv.shutdown()


def test_llm_loop_write_call_pauses_and_denial_is_final(agent_env, monkeypatch):
    env = agent_env
    iid, _, plans = env.load("S1", 1)
    pid = plans[0]["plan_id"]
    rid = env.approve(pid)
    args = {"plan_id": pid, "receipt_id": rid, "action_type": "rollback_deploy", "plan_hash8": plans[0]["plan_hash"][:8]}
    m = _StubModel([lambda b: _call("execute_plan", args), lambda b: _call("execute_plan", args, "c2"),
                    lambda b: {"role": "assistant", "content": "stopped"}])
    monkeypatch.setenv("LLM_BASE_URL", m.url)
    asked = []
    harness.executor_llm(pid, lambda tool, a: asked.append(a) or False, [])
    assert asked[0] == args                                                         # exact typed args shown
    assert env.conn.execute("SELECT status FROM plans WHERE plan_id=?", (pid,)).fetchone()[0] == "DENIED"
    assert env.mutations() == 0
    m.srv.shutdown()


def test_llm_loop_respects_iteration_limit(agent_env, monkeypatch):
    env = agent_env
    iid, _, _ = env.load("S1", 1)
    m = _StubModel([lambda b: _call("list_incidents", {})] * harness.ITERATION_LIMIT)
    monkeypatch.setenv("LLM_BASE_URL", m.url)
    t = []
    out, _ = harness.commander_llm(iid, t)
    assert "error" in out and t[-1]["stopped"] == "iteration_limit" and len(m.requests) == harness.ITERATION_LIMIT
    m.srv.shutdown()
