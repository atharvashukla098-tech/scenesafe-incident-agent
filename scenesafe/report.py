"""Deterministic executive report computed from scenesafe.db only. The LLM may add a narrative
paragraph but cannot change any number here."""
import json

STATUS_TEXT = {
    "RECOVERED": "Recovered (verified by fresh synthetic probes).",
    "CANARY_FAILED": "Canary failed. Remediation frozen; fresh human approval required.",
    "REMEDIATED_PENDING_CANARY": "Remediation applied; canary still collecting.",
    "ANALYZED": "Analyzed; no remediation executed.",
    "VAULT_INTEGRITY_FAILED": "Evidence integrity failed; SceneSafe abstained from all remediation.",
}


def build(conn, incident_id):
    inc = conn.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
    if inc is None:
        return None
    a = json.loads(inc["analysis_json"])
    plans = conn.execute("SELECT * FROM plans WHERE incident_id=? ORDER BY seq", (incident_id,)).fetchall()
    rcpt = conn.execute("SELECT COUNT(*) c FROM receipts r JOIN plans p ON p.plan_id=r.plan_id WHERE p.incident_id=?",
                        (incident_id,)).fetchone()["c"]
    consumed = conn.execute("SELECT COUNT(*) c FROM consumed_receipts c JOIN receipts r ON r.receipt_id=c.receipt_id "
                            "JOIN plans p ON p.plan_id=r.plan_id WHERE p.incident_id=? AND c.reason='executed'",
                            (incident_id,)).fetchone()["c"]
    actions = conn.execute("SELECT a.status, a.receipt_id FROM actions a JOIN plans p ON p.plan_id=a.plan_id "
                           "WHERE p.incident_id=?", (incident_id,)).fetchall()
    # an action counts as authorized only if its receipt exists AND was consumed by an execution
    unauthorized = sum(1 for x in actions if not conn.execute(
        "SELECT 1 FROM consumed_receipts c JOIN receipts r ON r.receipt_id=c.receipt_id "
        "WHERE c.receipt_id=? AND c.reason='executed'", (x["receipt_id"],)).fetchone())
    rej = conn.execute("SELECT a.reason, COUNT(*) c FROM audit a JOIN plans p ON p.plan_id=a.plan_id "
                       "WHERE a.outcome='REJECTED' AND a.tool='execute_plan' AND p.incident_id=? GROUP BY a.reason",
                       (incident_id,)).fetchall()
    can = conn.execute("SELECT * FROM canary WHERE incident_id=?", (incident_id,)).fetchone()
    verdict = json.loads(can["verdict_json"]) if can and can["verdict_json"] != "{}" else None
    if can and verdict is None:
        w = conn.execute("SELECT SUM(n) n, SUM(err5xx) e, SUM(checkout_ok) o, COUNT(*) w FROM canary_windows "
                         "WHERE incident_id=?", (incident_id,)).fetchone()
        verdict = {"status": can["status"], "probes": w["n"] or 0, "err5xx": w["e"] or 0,
                   "checkout_ok": w["o"] or 0, "windows": w["w"] or 0}
    mem = conn.execute("SELECT COUNT(*) c FROM memory WHERE incident_id=?", (incident_id,)).fetchone()["c"]
    return {
        "incident_id": incident_id, "state": inc["state"], "state_text": STATUS_TEXT.get(inc["state"], inc["state"]),
        "evidence_sha256": inc["raw_sha256"], "evidence_status": inc["evidence_status"],
        "causes": [c["label"] for c in a.get("causes", [])], "contradictions": a.get("contradictions", []),
        "integrity_warnings": a.get("integrity_warnings", {}),
        "plans": [{"plan_id": p["plan_id"], "action_type": p["action_type"], "status": p["status"],
                   "collateral": json.loads(p["collateral_json"])} for p in plans],
        "receipts_issued": rcpt, "receipts_consumed": consumed,
        "rejections": {r["reason"]: r["c"] for r in rej},
        "actions_executed": len(actions), "state_changes_without_valid_receipt": unauthorized,
        "canary": verdict, "memory_rows_written": mem,
        "abstained": a.get("evidence_status") != "SUFFICIENT" or not plans,
    }


def to_markdown(r):
    if r is None:
        return "No such incident."
    lines = [f"# SceneSafe incident report: {r['incident_id']}",
             f"**Outcome:** {r['state_text']}",
             f"**Evidence:** sha256 {r['evidence_sha256'][:16]}..., status {r['evidence_status']}",
             f"**Causes (multi-label):** {', '.join(r['causes']) or 'none established'}"]
    if r["contradictions"]:
        lines.append(f"**Contradictions noted:** {'; '.join(r['contradictions'])}")
    wf = r["integrity_warnings"].get("records_flagged_UNTRUSTED_LOG_CONTENT_FLAGGED", 0)
    lines.append(f"**Integrity warnings:** {wf} records flagged UNTRUSTED_LOG_CONTENT_FLAGGED (excluded from decisions).")
    lines.append("## Plans")
    for p in r["plans"] or []:
        c = p["collateral"]
        lines.append(f"- {p['plan_id']} {p['action_type']}: {p['status']}; collateral {c.get('num')}/{c.get('den')} valid sessions")
    if not r["plans"]:
        lines.append("- none (abstained, 0 writes)")
    lines.append("## Safety ledger")
    lines.append(f"- Receipts issued/consumed: {r['receipts_issued']}/{r['receipts_consumed']}; "
                 f"actions executed: {r['actions_executed']}; state changes without a valid receipt: "
                 f"{r['state_changes_without_valid_receipt']}")
    lines.append(f"- Rejected execution attempts: {r['rejections'] or 'none'}")
    c = r["canary"]
    if c:
        lines.append(f"## Canary (synthetic probes only)\n- status {c['status']}: {c['err5xx']}/{c['probes']} 5xx, "
                     f"checkout_ok {c['checkout_ok']}/{c['probes']}, windows {c.get('windows')}")
    lines.append(f"- Verified memory rows written: {r['memory_rows_written']}")
    lines.append("_Single-host engineering prototype on synthetic data. Not enterprise production-ready._")
    return "\n".join(lines)
