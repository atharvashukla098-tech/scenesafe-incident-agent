"""scenesafe-ro: read-only typed MCP tools. Holds no keys. Opens scenesafe.db read-only."""
import json
import pathlib
import sys

from . import config, db, report as report_mod
from .mcp_http import McpApp, Tool
from .schemas import obj, S

INC = S(r"^inc_[a-z0-9]{3,32}$")
PLAN = S(r"^plan_[a-z0-9_]{3,48}$")


def build_ro_app(db_path, verify_evidence, vault_dir, tokens, port, manifest_path):
    def ro():
        return db.connect(db_path, readonly=True)

    def list_incidents(a, c):
        with ro() as conn:
            rows = conn.execute("SELECT incident_id,state,evidence_status FROM incidents ORDER BY created_at").fetchall()
        return {"ok": True, "incidents": [dict(r) for r in rows]}

    def verify_ev(a, c):
        v = verify_evidence(a["incident_id"])
        return {"ok": True, "vault_ok": v["ok"], "raw_sha256": v.get("raw_sha256"),
                "failed_checks": [k for k, x in v["checks"].items() if not x["ok"]]}

    def get_analysis(a, c):
        with ro() as conn:
            r = conn.execute("SELECT analysis_json,state,state_version FROM incidents WHERE incident_id=?", (a["incident_id"],)).fetchone()
        if r is None:
            return {"ok": False, "error": "unknown_incident"}
        an = json.loads(r["analysis_json"])
        an.pop("vault", None)
        return {"ok": True, "state": r["state"], "state_version": r["state_version"], "analysis": an}

    def deploy_history(a, c):
        # Enforce verify-before-read on the server (not just in the prompt): read the bytes, verify the signed vault,
        # re-read, and serve only bytes that were identical on both sides of a successful verification.
        p = pathlib.Path(vault_dir) / a["incident_id"] / "derived.jsonl"
        try:
            before = p.read_bytes()
            v = verify_evidence(a["incident_id"])
            after = p.read_bytes()
        except OSError:
            return {"ok": False, "error": "unknown_incident"}
        if not v["ok"] or before != after:
            return {"ok": False, "error": "evidence_integrity_failed",
                    "failed_checks": [k for k, x in v["checks"].items() if not x["ok"]] or ["changed_during_read"]}
        recs = [x for x in (json.loads(ln) for ln in before.decode().splitlines() if ln) if x["kind"] == "deploy"]
        return {"ok": True, "deploys": [{k: x[k] for k in ("deployment_id", "prev_deployment_id", "ts", "migration_reversible")}
                                        | {"evidence_id": f"L{x['_line']}"} for x in recs]}

    def list_plans(a, c):
        with ro() as conn:
            rows = conn.execute("SELECT plan_id,action_type,status,plan_hash FROM plans WHERE incident_id=? ORDER BY seq", (a["incident_id"],)).fetchall()
        return {"ok": True, "plans": [{"plan_id": r["plan_id"], "action_type": r["action_type"], "status": r["status"],
                                       "plan_hash8": r["plan_hash"][:8]} for r in rows]}

    def get_plan(a, c):
        with ro() as conn:
            p = conn.execute("SELECT * FROM plans WHERE plan_id=?", (a["plan_id"],)).fetchone()
        if p is None:
            return {"ok": False, "error": "unknown_plan"}
        return {"ok": True, "plan_id": p["plan_id"], "action_type": p["action_type"], "status": p["status"],
                "plan_hash8": p["plan_hash"][:8], "args": json.loads(p["args_json"]),
                "counterfactual": json.loads(p["counterfactual_json"]), "collateral": json.loads(p["collateral_json"])}

    def canary_status(a, c):
        with ro() as conn:
            r = report_mod.build(conn, a["incident_id"])
        return {"ok": r is not None, "canary": (r or {}).get("canary"), "state": (r or {}).get("state")}

    def get_report(a, c):
        """Markdown (what a human reads) + the safety numbers. Kept under the model's tool-output budget."""
        with ro() as conn:
            r = report_mod.build(conn, a["incident_id"])
        if r is None:
            return {"ok": False, "error": "unknown_incident"}
        keep = ("state", "causes", "evidence_status", "receipts_issued", "receipts_consumed", "actions_executed",
                "state_changes_without_valid_receipt", "rejections", "canary", "abstained")
        return {"ok": True, "report": {k: r[k] for k in keep}, "markdown": report_mod.to_markdown(r)}

    inc_schema = obj({"incident_id": INC})
    tools = [
        Tool("list_incidents", "List ingested incidents with state and evidence status.", obj({}), list_incidents, True),
        Tool("verify_evidence", "Verify the signed evidence vault for an incident (signature, hashes, chain, checkpoint).",
             inc_schema, verify_ev, True),
        Tool("get_analysis", "Get the deterministic multi-label analysis: causes, evidence ids, contradictions, evidence status.",
             inc_schema, get_analysis, True),
        Tool("get_deploy_history", "Get deploy events for an incident (ids and timestamps only).", inc_schema, deploy_history, True),
        Tool("list_plans", "List ActionPlans (id, type, status, short hash) for an incident.", inc_schema, list_plans, True),
        Tool("get_plan", "Get one ActionPlan with its 3-line counterfactual diff and collateral num/den.",
             obj({"plan_id": PLAN}), get_plan, True),
        Tool("get_canary_status", "Get fresh-window synthetic-probe canary status for an incident.", inc_schema, canary_status, True),
        Tool("get_report", "Get the deterministic executive report computed from scenesafe.db.", inc_schema, get_report, True),
    ]
    return McpApp("scenesafe-ro", tools, tokens, port, manifest_path)


def main():
    config.load_env()
    from . import pipeline
    from . import isolation
    isolation.self_check("ro")
    port = config.get_int("SCENESAFE_RO_PORT", 8201)
    app = build_ro_app(config.db_path(), pipeline.verify, config.vault_dir(),
                       {config.get("SCENESAFE_RO_TOKEN", ""): "commander"}, port,
                       config.ROOT / "manifests" / "catalog_ro.sha256")
    if not app.catalog_ok():
        print("catalog manifest mismatch; run scripts/update_manifest.py (review the diff first)", file=sys.stderr)
    srv = app.serve()
    print(f"scenesafe-ro on 127.0.0.1:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
