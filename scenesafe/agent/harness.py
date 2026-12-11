"""Offline agent harness: runs the Commander and Executor against the REAL MCP servers over HTTP.

Why it exists: (1) deterministic seeded replay mode for demos when Wi-Fi or model quotas fail, (2) a Layer-3
eval loop for any OpenAI-compatible tool-calling model (Groq, Ollama, Gemini's OpenAI endpoint), (3) a fallback
if TrueForge integration breaks on the day. It mirrors TrueForge's per-call approval: every write tool call
pauses for a human decision that shows the exact typed arguments. It is NOT TrueForge and is never presented as such.
"""
import json
import pathlib
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .. import config
from .mcp_client import McpClient

MAX_PARALLEL_SUB_AGENTS = 2
TOOL_OUTPUT_LIMIT = 4000          # chars passed back to a model per tool result
ITERATION_LIMIT = 12
PROMPTS = config.ROOT / "trueforge"


class ApprovalDenied(Exception):
    pass


def ro_client(transcript):
    return McpClient(f"http://127.0.0.1:{config.get_int('SCENESAFE_RO_PORT', 8201)}/mcp",
                     config.get("SCENESAFE_RO_TOKEN", ""), "scenesafe-ro", transcript).initialize()


def act_client(transcript):
    return McpClient(f"http://127.0.0.1:{config.get_int('SCENESAFE_ACT_PORT', 8202)}/mcp",
                     config.get("SCENESAFE_ACT_TOKEN", ""), "scenesafe-act", transcript).initialize()


# ----------------------------------------------------------------------------- deterministic brain
def _ops_subagent(incident_id, transcript):
    """Ops sub-agent: deploys and error shape. Own read-only client, counts and ids only."""
    c = ro_client(transcript)
    a = c.call("get_analysis", {"incident_id": incident_id})["analysis"]
    d = c.call("get_deploy_history", {"incident_id": incident_id})
    ops = [x for x in a["causes"] if x["label"] in ("BUG", "RETRY_STORM")]
    return {"agent": "ops", "deploys": d.get("deploys", []), "findings": ops}


def _security_subagent(incident_id, transcript):
    c = ro_client(transcript)
    a = c.call("get_analysis", {"incident_id": incident_id})["analysis"]
    return {"agent": "security", "findings": [x for x in a["causes"] if x["label"] == "ATTACK"]}


def commander_scripted(incident_id, transcript):
    """Follows trueforge/skills/evidence-first/SKILL.md step by step, using only tool outputs."""
    c = ro_client(transcript)
    known = [i["incident_id"] for i in c.call("list_incidents", {})["incidents"]]
    if incident_id not in known:
        return {"incident_id": incident_id, "error": "unknown incident"}
    v = c.call("verify_evidence", {"incident_id": incident_id})
    if not v["vault_ok"]:
        return {"incident_id": incident_id, "causes": [], "evidence_status": "INSUFFICIENT_EVIDENCE",
                "abstain_reason": f"evidence integrity failed: {v['failed_checks']}", "recommended_actions": []}
    a = c.call("get_analysis", {"incident_id": incident_id})["analysis"]
    out = {"incident_id": incident_id, "causes": [x["label"] for x in a["causes"]],
           "evidence_status": a["evidence_status"],
           "evidence_ids": sorted({e for x in a["causes"] for e in x["evidence_ids"]}),
           "contradictions": a["contradictions"], "recommended_actions": [], "escalations": [],
           "integrity_warnings": a.get("integrity_warnings", {})}
    if a["evidence_status"] != "SUFFICIENT":
        out["abstain_reason"] = a.get("abstain_reason", "insufficient evidence")
        return out
    with ThreadPoolExecutor(max_workers=MAX_PARALLEL_SUB_AGENTS) as pool:
        subs = list(pool.map(lambda f: f(incident_id, transcript), (_ops_subagent, _security_subagent)))
    out["sub_agents"] = [{"agent": s["agent"], "labels": [f["label"] for f in s["findings"]]} for s in subs]
    for p in c.call("list_plans", {"incident_id": incident_id})["plans"]:
        full = c.call("get_plan", {"plan_id": p["plan_id"]})
        if p["status"] == "REQUIRES_ESCALATION":
            out["escalations"].append({"plan_id": p["plan_id"], "action_type": p["action_type"],
                                       "reason": full["counterfactual"][0]})
        elif p["status"] == "PENDING":
            out["recommended_actions"].append({
                "plan_id": p["plan_id"], "action_type": p["action_type"], "plan_hash8": p["plan_hash8"],
                "collateral": f"{full['collateral']['num']}/{full['collateral']['den']}",
                "why_option_a_over_b": full["counterfactual"][2]})
    return out


def executor_scripted(plan_id, approve_cb, transcript, act=None, gate2_token_cb=None):
    """Run the executor; Gate 2 authorization is supplied out of band after the human approves."""
    c = act or act_client(transcript)
    d = c.call("describe_plan", {"plan_id": plan_id})
    if not d.get("ok"):
        return {"plan_id": plan_id, "outcome": "STOPPED", "reason": d.get("error")}
    if d["status"] != "APPROVED" or not d["receipt_ids"]:
        return {"plan_id": plan_id, "outcome": "STOPPED", "reason": f"plan is {d['status']}, no Gate 1 receipt"}
    args = {"plan_id": plan_id, "receipt_id": d["receipt_ids"][-1], "action_type": d["action_type"],
            "plan_hash8": d["plan_hash8"]}
    if not approve_cb("execute_plan", args):
        r = c.call("deny_plan", {"plan_id": plan_id})
        return {"plan_id": plan_id, "outcome": "DENIED_BY_HUMAN", "deny_result": r}
    token = gate2_token_cb(args) if gate2_token_cb else None
    r = c.call("execute_plan", args, gate2_approval=token)
    return {"plan_id": plan_id, "outcome": "EXECUTED" if r.get("ok") else "REJECTED", "result": r}


# ----------------------------------------------------------------------------- OpenAI-compatible brain
def _openai_tools(client):
    return [{"type": "function", "function": {"name": t["name"], "description": t["description"],
                                              "parameters": t["inputSchema"]}} for t in client.tools.values()]


def _chat(messages, tools):
    base = config.get("LLM_BASE_URL", "").rstrip("/")
    if not base:
        raise RuntimeError("set LLM_BASE_URL (e.g. http://127.0.0.1:11434/v1) and LLM_MODEL")
    body = {"model": config.get("LLM_MODEL", ""), "messages": messages, "temperature": 0}
    if tools:
        body["tools"] = tools
    payload = json.dumps(body).encode()
    headers = {"Content-Type": "application/json",
               "Authorization": f"Bearer {config.get('LLM_API_KEY', 'none')}"}
    tries = 7   # free-tier quotas are per minute: back off up to 60s, then give up loudly
    for attempt in range(tries):
        req = urllib.request.Request(base + "/chat/completions", data=payload, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code not in (429, 503) or attempt == tries - 1:
                raise
            wait = int(e.headers.get("Retry-After") or (2 ** (attempt + 1)))
            time.sleep(min(max(wait, 10 * (attempt + 1)), 60))


def run_llm_agent(system, user, client, approve_cb, transcript, iteration_limit=ITERATION_LIMIT,
                  gate2_token_cb=None):
    """Generic tool loop. Write tools always pause for approve_cb; a denial is final for that call."""
    messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    tools = _openai_tools(client)
    usage = {"prompt_tokens": 0, "completion_tokens": 0}
    for _ in range(iteration_limit):
        resp = _chat(messages, tools)
        for k in usage:
            usage[k] += (resp.get("usage") or {}).get(k, 0)
        msg = resp["choices"][0]["message"]
        messages.append({k: v for k, v in msg.items() if k in ("role", "content", "tool_calls", "extra_content")})
        calls = msg.get("tool_calls") or []
        if not calls:
            transcript.append({"llm_final": msg.get("content"), "usage": usage, "usage_source": "provider-reported"})
            return msg.get("content"), usage
        for tc in calls:
            name = tc["function"]["name"]
            try:
                args = json.loads(tc["function"]["arguments"] or "{}")
            except json.JSONDecodeError:
                args = None
            if args is None or name not in client.tools:
                result = {"ok": False, "error": "invalid tool call"}
            elif client.is_write(name) and not approve_cb(name, args):   # EVERY write, incl. deny_plan, asks the human
                result = {"ok": False, "error": "human denied this tool call; do not retry"}
                if name == "execute_plan" and "plan_id" in args:   # controlled path: human rejected execution
                    client.call("deny_plan", {"plan_id": args["plan_id"]})
            else:
                if name == "execute_plan":
                    token = gate2_token_cb(args) if gate2_token_cb else None
                    result = client.call(name, args, gate2_approval=token) if token else client.call(name, args)
                else:
                    result = client.call(name, args)
            messages.append({"role": "tool", "tool_call_id": tc["id"],
                             "content": json.dumps(result, sort_keys=True)[:TOOL_OUTPUT_LIMIT]})
    transcript.append({"llm_final": None, "usage": usage, "stopped": "iteration_limit"})
    return None, usage


def system_prompt(agent):
    text = (PROMPTS / "agents" / f"{agent}.md").read_text().split("---", 1)[-1]
    if agent == "commander":
        text += "\n\n" + (PROMPTS / "skills/evidence-first/SKILL.md").read_text()
    return text


def commander_llm(incident_id, transcript):
    c = ro_client(transcript)
    content, usage = run_llm_agent(system_prompt("commander"), f"Investigate incident {incident_id}.", c,
                                   lambda *_: False, transcript)
    try:
        start = content.index("{")
        return json.loads(content[start:content.rindex("}") + 1]), usage
    except (AttributeError, ValueError):
        return {"incident_id": incident_id, "error": "model did not return the output contract", "raw": content}, usage


def executor_llm(plan_id, approve_cb, transcript, gate2_token_cb=None):
    c = act_client(transcript)
    content, usage = run_llm_agent(system_prompt("executor"), f"Execute plan {plan_id}.", c, approve_cb,
                                   transcript, gate2_token_cb=gate2_token_cb)
    return {"plan_id": plan_id, "final": content}, usage


def save_transcript(transcript, path):
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w") as f:
        for t in transcript:
            f.write(json.dumps(t, sort_keys=True, default=str) + "\n")


def agent_visible_text(transcript):
    """Everything a model would have seen from tools: the MCP responses."""
    return "\n".join(json.dumps(t.get("response"), sort_keys=True) for t in transcript if "response" in t)
