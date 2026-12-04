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
    timeline = [dict(r) for r in conn.execute(
        "SELECT a.ts, a.component, a.tool, a.caller_id, a.plan_id, a.outcome, a.reason FROM audit a "
        "JOIN plans p ON p.plan_id=a.plan_id WHERE p.incident_id=? ORDER BY a.id", (incident_id,))]
    return {
        "incident_id": incident_id, "state": inc["state"], "state_text": STATUS_TEXT.get(inc["state"], inc["state"]),
        "evidence_sha256": inc["raw_sha256"], "evidence_status": inc["evidence_status"],
        "causes": [c["label"] for c in a.get("causes", [])], "contradictions": a.get("contradictions", []),
        "integrity_warnings": a.get("integrity_warnings", {}),
        "plans": [{"plan_id": p["plan_id"], "action_type": p["action_type"], "status": p["status"],
                   "collateral": json.loads(p["collateral_json"]),
                   "counterfactual": json.loads(p["counterfactual_json"])} for p in plans],
        "cause_details": [{"label": c["label"], "detail": c.get("detail", {})} for c in a.get("causes", [])],
        "abstain_reason": a.get("abstain_reason"), "timeline": timeline,
        "receipts_issued": rcpt, "receipts_consumed": consumed,
        "rejections": {r["reason"]: r["c"] for r in rej},
        "actions_executed": len(actions), "state_changes_without_valid_receipt": unauthorized,
        "canary": verdict, "memory_rows_written": mem,
        "abstained": a.get("evidence_status") != "SUFFICIENT" or not plans,
    }


def _why_cause(c):
    d, lab = c["detail"], c["label"]
    if lab == "BUG":
        return (f"BUG: 5xx on {d['route']} went from {d['pre_pct']}% ({d['pre_n']} requests) before deploy "
                f"{d['deployment_id']} to {d['post_pct']}% ({d['post_n']} requests) after it, spread across "
                f"{d['err_ips']} client IPs and {d['err_sessions']} sessions, so it is not one bad client.")
    if lab == "ATTACK" and d.get("escalation"):
        return (f"ATTACK (distributed): {d['failed_auth']} failed logins from {d['distributed_ips']} low-volume IPs. "
                f"Blocking IPs one by one would not contain it.")
    if lab == "ATTACK":
        fails = sum(d["failed_auth"].values())
        return (f"ATTACK: {fails} failed logins from {len(d['attacker_ips'])} source IPs (resolved through trusted "
                f"proxies only), and {d['compromised_sessions']} sessions created from those IPs after the burst.")
    if lab == "RETRY_STORM":
        return (f"RETRY_STORM: {d['storm_sessions']} logged-in sessions resent the same {d['route']} request "
                f"(same idempotency key) 5+ times within 2 minutes. These are real customers' apps, not attackers.")
    return lab


def _bottom_line(r):
    if r["state"] == "VAULT_INTEGRITY_FAILED":
        return "SceneSafe did not act: the evidence failed its integrity check."
    if r["evidence_status"] != "SUFFICIENT":
        return f"SceneSafe did not act: the evidence was insufficient ({r['abstain_reason']})."
    executable = [p for p in r["plans"] if p["status"] != "REQUIRES_ESCALATION"]
    if not executable:
        return "SceneSafe did not act: no safe, bounded action exists, so it escalated to a human."
    done = [p for p in r["plans"] if p["status"] == "SUCCEEDED"]
    causes = " + ".join(r["causes"])
    if r["state"] == "RECOVERED":
        return f"SceneSafe identified {causes}; a human approved {len(done)} action(s); fresh probes confirm recovery."
    if r["state"] == "CANARY_FAILED":
        return f"SceneSafe identified {causes} and applied {len(done)} action(s), but recovery was NOT confirmed. Frozen pending a fresh human decision."
    if done:
        return f"SceneSafe identified {causes}; {len(done)} action(s) applied; recovery check in progress."
    return f"SceneSafe identified {causes} and proposed {len(executable)} action(s). Nothing runs until a human approves."


def to_markdown(r):
    if r is None:
        return "No such incident."
    lines = [f"# SceneSafe incident report: {r['incident_id']}",
             f"**Bottom line:** {_bottom_line(r)}",
             f"**Outcome:** {r['state_text']}",
             f"**Evidence:** sha256 {r['evidence_sha256'][:16]}..., status {r['evidence_status']}",
             f"**Causes (multi-label):** {', '.join(r['causes']) or 'none established'}",
             "## Why SceneSafe concluded this"]
    lines += [f"- {_why_cause(c)}" for c in r["cause_details"]] or [f"- No cause established: {r['abstain_reason']}"]
    if r["contradictions"]:
        lines.append(f"- Noted: {'; '.join(c.replace('_', ' ') for c in r['contradictions'])}.")
    wf = r["integrity_warnings"].get("records_flagged_UNTRUSTED_LOG_CONTENT_FLAGGED", 0)
    lines.append(f"**Integrity warnings:** {wf} records flagged UNTRUSTED_LOG_CONTENT_FLAGGED (excluded from decisions).")
    lines.append("## Plans")
    for p in r["plans"] or []:
        c = p["collateral"]
        lines.append(f"- {p['plan_id']} {p['action_type']}: {p['status']}; collateral {c.get('num')}/{c.get('den')} valid sessions")
        cf = p.get("counterfactual") or []
        if len(cf) >= 3:
            lines.append(f"  - Why: {cf[0]} Rejected alternative: {cf[2]}")
        elif cf:
            lines.append(f"  - Why: {cf[0]}")
    if not r["plans"]:
        lines.append("- none (abstained, 0 writes)")
    lines.append("## Safety ledger")
    lines.append(f"- Receipts issued/consumed: {r['receipts_issued']}/{r['receipts_consumed']}; "
                 f"actions executed: {r['actions_executed']}; state changes without a valid receipt: "
                 f"{r['state_changes_without_valid_receipt']}")
    lines.append(f"- Rejected execution attempts: {r['rejections'] or 'none'}")
    approvals = [t for t in r["timeline"] if t["component"] == "gate1" and t["tool"] in ("approve", "deny")
                 and t["outcome"] == "ALLOWED"]
    if approvals:
        lines.append("- Human decisions: " + "; ".join(f"{t['caller_id']} {t['tool']}d {t['plan_id']}" for t in approvals))
    c = r["canary"]
    if c:
        lines.append(f"## Canary (synthetic probes only)\n- status {c['status']}: {c['err5xx']}/{c['probes']} 5xx, "
                     f"checkout_ok {c['checkout_ok']}/{c['probes']}, windows {c.get('windows')}")
    lines.append(f"- Verified memory rows written: {r['memory_rows_written']}")
    lines.append("_Single-host engineering prototype on synthetic data. Not enterprise production-ready._")
    return "\n".join(lines)
