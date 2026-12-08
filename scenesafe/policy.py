"""Deterministic policy service: action eligibility, counterfactual diff, immutable ActionPlans.

LLM output never reaches this module. Memory is read only as a provenance annotation and can
never relax a gate.
"""
import ipaddress
import json

from . import config, db
from .canon import canonical, sha256_hex
from .forensics import LIMIT_PER_MIN
from .schemas import SchemaError, validate_action_args
from .stats import collateral_gate

RL_TTL, RL_RETRY_AFTER, BLOCK_TTL = 30, 30, 60


def plan_hash(p):
    return sha256_hex(canonical({
        "incident_id": p["incident_id"], "action_type": p["action_type"], "args": p["args"],
        "evidence_sha256": p["evidence_sha256"], "expected_deployment_id": p["expected_deployment_id"],
        "expected_state_version": p["expected_state_version"], "policy_version": p["policy_version"]}))


def decision_digest(analysis, plans):
    """Hash of the decision-relevant output only (excludes evidence hashes and integrity warnings)."""
    return sha256_hex(canonical({
        "causes": [c["label"] for c in analysis["causes"]], "status": analysis["evidence_status"],
        "plans": [[p["action_type"], {k: v for k, v in p["args"].items() if k not in ("plan_id", "idempotency_key")}]
                  for p in plans]}))


def _pct(n, d):
    return n * 100 // d if d else 0


def signature(cause_labels, action_type):
    return "+".join(sorted(cause_labels)) + ":" + action_type


def _prior(conn, sig):
    row = conn.execute("SELECT COUNT(*) c FROM memory WHERE signature=? AND outcome='RECOVERED'", (sig,)).fetchone()
    return row["c"]


def build_plans(incident_id, analysis, ctx, evidence_sha, target_state, state_version, conn=None):
    """Returns a list of plan dicts (not yet persisted)."""
    plans = []
    legit, n_legit = ctx["legit"], len(ctx["legit"])
    cur = target_state["current_deployment_id"]

    def add(action_type, args, cf, collateral, status="PENDING", expected_dep=cur, sig=None):
        n = len(plans) + 1
        pid = f"plan_{incident_id[4:]}_{n}" if state_version == 0 else f"plan_{incident_id[4:]}_v{state_version}_{n}"
        if args is not None:
            args = {**args}
            if "plan_id" in args or action_type == "rollback_deploy":
                args["plan_id"] = pid
            args["idempotency_key"] = f"idem_{pid}"
        p = {"plan_id": pid, "incident_id": incident_id, "seq": n, "action_type": action_type, "args": args or {},
             "status": status, "counterfactual": cf, "collateral": collateral, "evidence_sha256": evidence_sha,
             "expected_deployment_id": expected_dep, "expected_state_version": state_version,
             "policy_version": config.POLICY_VERSION,
             "prior_verified_outcomes": _prior(conn, signature([c["label"] for c in analysis["causes"]], action_type))
             if conn is not None else 0}
        if status == "PENDING":
            try:
                validate_action_args(action_type, p["args"])
            except SchemaError:   # log values the executor could never accept: escalate, never crash analysis
                p.update(status="REQUIRES_ESCALATION", args={},
                         counterfactual=cf + ["Evidence values do not fit the executable action schema: escalate."])
        p["plan_hash"] = plan_hash(p)
        plans.append(p)

    if analysis["evidence_status"] != "SUFFICIENT":
        return plans  # principled abstention: zero plans

    bug, attack, storm = ctx["bug"], ctx["attack"], ctx["storm"]

    if ctx["escalation"]:
        add("escalate_distributed_botnet", None,
            ["Containment ineffective: failed logins come from many low-volume IPs; per-IP blocks do not stop it.",
             "Blocking this many sources would be unbounded and cannot clear the collateral gate.",
             "Escalate to the on-call security owner / upstream bot mitigation. SceneSafe performs 0 writes."],
            {"num": 0, "den": n_legit, "ok": False, "reason": "not applicable (no executable action)"},
            status="REQUIRES_ESCALATION", expected_dep=None)

    if bug:
        d = bug["deploy"]
        sig = f"BUG:{bug['route']}:rollback_deploy"
        ok_state = cur == d["deployment_id"]
        k = len({s for s, ip in legit.items() if ip in set(bug["err_ip_set"])})
        optb = collateral_gate(k, n_legit)
        cf = [f"Option A rollback {d['deployment_id']} -> {d['prev_deployment_id']}: 5xx on {bug['route']} was "
              f"{bug['pre_pct']}% over {bug['pre_n']} reqs before the deploy and {bug['post_pct']}% over "
              f"{bug['post_n']} after; {bug['err_ips']} distinct client IPs affected (not a failure burst).",
              f"Collateral of A: 0/{n_legit} valid sessions denied service (rollback blocks no traffic); "
              f"migration reversible={d['migration_reversible']}.",
              f"Option B block error-source IPs rejected: would deny {optb['num']}/{optb['den']} valid sessions "
              f"(Wilson95 upper {optb['wilson95_upper_bp']}bp > 500bp)."]
        coll = {"num": 0, "den": n_legit, "ok": True, "wilson95_upper_bp": collateral_gate(0, n_legit)["wilson95_upper_bp"],
                "traffic_denied": False}
        if not d["migration_reversible"] or not ok_state or n_legit < 20:
            add("rollback_deploy", None, cf + ["Rollback not offered: migration irreversible or deployment drift."],
                {**coll, "ok": False}, status="REQUIRES_ESCALATION")
        else:
            add("rollback_deploy", {
                "current_deployment_id": d["deployment_id"], "expected_current_build_sha": d["build_sha"],
                "target_previous_deployment_id": d["prev_deployment_id"],
                "target_artifact_sha256": d["prev_artifact_sha256"], "plan_id": "", "idempotency_key": ""},
                cf, coll, sig=sig)

    if attack:
        ips = attack["ips"]
        impacted = {s for s, ip in legit.items() if ip in set(ips)}
        gate = collateral_gate(len(impacted), n_legit)
        blocked = sum(attack["fails"].values())
        cf = [f"Option A block {len(ips)} IPs at their exact /32 (TTL {BLOCK_TTL}m): stops {blocked}/{attack['total_fails']} "
              f"({_pct(blocked, attack['total_fails'])}%) failed-login events.",
              f"Collateral of A: {gate['num']}/{gate['den']} valid sessions (Wilson95 upper {gate['wilson95_upper_bp']}bp, "
              f"limit 500bp, N>=20) -> {'PASS' if gate['ok'] else 'ABSTAIN'}.",
              f"Option B global login throttle rejected: would slow {n_legit}/{n_legit} valid sessions; "
              f"widening beyond /32 not needed."]
        if gate["ok"]:
            add("block_ip_cidr", {"targets": [{"ip": ip, "prefix": ipaddress.ip_address(ip).max_prefixlen} for ip in ips],
                                  "ttl_minutes": BLOCK_TTL, "idempotency_key": ""}, cf, gate,
                sig=f"ATTACK:{len(ips)}:block_ip_cidr")
        else:
            add("block_ip_cidr", None, cf + ["Collateral not proven <= 5%: abstain."], gate, status="REQUIRES_ESCALATION")
        if attack["compromised_sessions"]:
            comp = attack["compromised_sessions"][:25]
            extra = len(attack["compromised_sessions"]) - len(comp)
            rgate = collateral_gate(len(set(comp) & set(legit)), n_legit)   # computed, never assumed
            rcf = [f"Option A revoke {len(comp)} explicit session IDs first created from attacker IPs at/after their "
                   f"failure burst began; each user must reset the password (recovery path)."
                   + (f" {extra} more need a follow-up plan (max 25 per plan)." if extra else ""),
                   f"Collateral of A: {rgate['num']}/{rgate['den']} valid sessions (Wilson95 upper "
                   f"{rgate['wilson95_upper_bp']}bp, limit 500bp, N>=20) -> {'PASS' if rgate['ok'] else 'ABSTAIN'}.",
                   "Option B wildcard/global session revoke rejected: would log out every customer."]
            if rgate["ok"]:
                add("revoke_sessions", {"session_ids": comp, "user_recovery": "force_password_reset", "idempotency_key": ""},
                    rcf, rgate, sig="ATTACK:revoke_sessions")
            else:
                add("revoke_sessions", None, rcf + ["Collateral not proven <= 5%: abstain."], rgate,
                    status="REQUIRES_ESCALATION")

    if storm:
        sset = set(storm["sessions"])
        ban = collateral_gate(len([s for s, ip in legit.items() if ip in set(storm["ips"])]), n_legit)
        others = [s for s in legit if s not in sset]
        impacted = [s for s in others if max((c for (r, _), c in ctx["per_min"][s].items() if r == storm["route"]), default=0) > LIMIT_PER_MIN]
        gate = collateral_gate(len(impacted), len(others))
        cf = [f"Option A adaptive rate limit on {storm['route']} ({LIMIT_PER_MIN}/min per session, TTL {RL_TTL}m, "
              f"429 Retry-After {RL_RETRY_AFTER}s): targets {len(sset)} sessions repeating the same idempotency key >=5x.",
              f"Collateral of A: {gate['num']}/{gate['den']} other valid sessions would exceed the limit "
              f"(Wilson95 upper {gate['wilson95_upper_bp']}bp) -> {'PASS' if gate['ok'] else 'ABSTAIN'}.",
              f"Option B IP ban rejected: would deny {ban['num']}/{ban['den']} valid customers (upper {ban['wilson95_upper_bp']}bp)."]
        if gate["ok"]:
            add("enable_adaptive_rate_limit", {"route": storm["route"], "scope": "session",
                                               "limit_per_minute": LIMIT_PER_MIN, "ttl_minutes": RL_TTL,
                                               "retry_after_seconds": RL_RETRY_AFTER, "idempotency_key": ""},
                cf, gate, sig=f"RETRY_STORM:{storm['route']}:rate_limit")
        else:
            add("enable_adaptive_rate_limit", None, cf, gate, status="REQUIRES_ESCALATION")
    return plans


def propose(conn, incident_id, manifest, analysis, ctx, target_state):
    """Persist the incident decision and PENDING plans. A changed decision bumps state_version,
    which invalidates every previously signed receipt (expected_state_version mismatch)."""
    row = conn.execute("SELECT state, state_version, decision_digest, analysis_json FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
    version = row["state_version"] if row else 0
    if row and row["state"] != "ANALYZED":
        # remediation already started/finished: never re-plan from a changed target state
        existing = conn.execute("SELECT * FROM plans WHERE incident_id=? ORDER BY seq", (incident_id,)).fetchall()
        return json.loads(row["analysis_json"]), [
            {**dict(p), "args": json.loads(p["args_json"]), "counterfactual": json.loads(p["counterfactual_json"]),
             "collateral": json.loads(p["collateral_json"])} for p in existing]
    plans = build_plans(incident_id, analysis, ctx, manifest["raw_sha256"], target_state, version, conn)
    digest = decision_digest(analysis, plans)
    if row and row["decision_digest"] != digest:
        version += 1
        plans = build_plans(incident_id, analysis, ctx, manifest["raw_sha256"], target_state, version, conn)
    analysis = {**analysis, "incident_id": incident_id, "evidence_sha256": manifest["raw_sha256"],
                "recommended_actions": [{"plan_id": p["plan_id"], "action_type": p["action_type"], "status": p["status"]}
                                        for p in plans]}
    with db.tx(conn):
        if row is None:
            conn.execute("INSERT INTO incidents VALUES(?,?,?,?,?,?,?,?,?)", (
                incident_id, manifest["raw_sha256"], manifest["manifest_sha256"], analysis["evidence_status"],
                "ANALYZED", version, digest, json.dumps(analysis, sort_keys=True), db.now()))
        elif row["decision_digest"] != digest:
            conn.execute("UPDATE plans SET status='DENIED' WHERE incident_id=? AND status IN ('PENDING','APPROVED')",
                         (incident_id,))
            conn.execute("UPDATE incidents SET state_version=?, decision_digest=?, analysis_json=?, evidence_status=? "
                         "WHERE incident_id=?", (version, digest, json.dumps(analysis, sort_keys=True),
                                                 analysis["evidence_status"], incident_id))
        for p in plans:
            conn.execute("INSERT OR IGNORE INTO plans VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
                p["plan_id"], incident_id, p["seq"], p["action_type"], json.dumps(p["args"], sort_keys=True),
                p["plan_hash"], p["status"], json.dumps(p["counterfactual"]), json.dumps(p["collateral"]),
                p["evidence_sha256"], p["expected_deployment_id"], p["expected_state_version"],
                p["policy_version"], db.now()))
    return analysis, plans
