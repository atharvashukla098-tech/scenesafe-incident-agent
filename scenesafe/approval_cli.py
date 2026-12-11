"""Gate 1 and per-call Gate 2: out-of-band local approval CLI. Only this gateway holds the action private key.

Usage:
  python -m scenesafe.approval_cli list
  python -m scenesafe.approval_cli show PLAN_ID
  python -m scenesafe.approval_cli approve PLAN_ID --approver NAME [--confirm HASH8]
  python -m scenesafe.approval_cli gate2 PLAN_ID --receipt-id RCPT --approver NAME [--confirm HASH8]
  python -m scenesafe.approval_cli deny PLAN_ID --approver NAME
Typing the first 8 chars of the plan hash proves the operator saw the exact plan being signed.
"""
import argparse
import json
import os
import sys

from . import config, db, gate2, keys, receipts
from .adapters import AckLost, TargetRejected
from .operator_auth import AuthError, authenticate, enroll, otpauth_uri


class ApprovalError(Exception):
    pass


def _plan(conn, plan_id):
    p = conn.execute("SELECT * FROM plans WHERE plan_id=?", (plan_id,)).fetchone()
    if p is None:
        raise ApprovalError("unknown plan")
    return p


def render(p):
    cf = json.loads(p["counterfactual_json"])
    col = json.loads(p["collateral_json"])
    lines = [f"PLAN {p['plan_id']}  [{p['status']}]  action={p['action_type']}  hash={p['plan_hash'][:8]}",
             f"  args: {p['args_json']}"]
    lines += [f"  {i + 1}. {x}" for i, x in enumerate(cf)]
    lines.append(f"  collateral: {col.get('num')}/{col.get('den')} valid sessions, "
                 f"Wilson95 upper {col.get('wilson95_upper_bp', 'n/a')}bp (limit 500bp)")
    return "\n".join(lines)


def approve(conn, plan_id, approver, confirm, action_seed, adapter, verify_evidence, allowed_approvers, now=None, ttl=300):
    now = now or db.now()
    if approver not in allowed_approvers:
        raise ApprovalError("approver not in operator allowlist")
    p = _plan(conn, plan_id)
    if p["status"] != "PENDING":
        raise ApprovalError(f"plan is {p['status']}, only PENDING plans can be approved")
    if confirm != p["plan_hash"][:8]:
        raise ApprovalError("confirmation hash does not match the plan you were shown")
    inc = conn.execute("SELECT state_version FROM incidents WHERE incident_id=?", (p["incident_id"],)).fetchone()
    if inc["state_version"] != p["expected_state_version"]:
        raise ApprovalError("plan is stale (incident decision changed)")
    ev = verify_evidence(p["incident_id"])
    if not ev["ok"] or ev["raw_sha256"] != p["evidence_sha256"]:
        raise ApprovalError("evidence/vault integrity failed: abstaining from remediation")
    if not json.loads(p["collateral_json"]).get("ok"):
        raise ApprovalError("collateral gate not satisfied")
    if p["action_type"] == "rollback_deploy":
        try:
            if adapter.get_state()["current_deployment_id"] != p["expected_deployment_id"]:
                raise ApprovalError("deployment drift: current deployment differs from the plan")
        except AckLost:
            raise ApprovalError("target unreachable") from None
        except TargetRejected as e:
            raise ApprovalError(f"target refused state read (HTTP {e.status})") from None
    plan = {"incident_id": p["incident_id"], "action_type": p["action_type"], "args": json.loads(p["args_json"]),
            "evidence_sha256": p["evidence_sha256"], "plan_id": p["plan_id"], "plan_hash": p["plan_hash"],
            "expected_deployment_id": p["expected_deployment_id"],
            "expected_state_version": p["expected_state_version"], "policy_version": p["policy_version"]}
    kid = keys.fingerprint(keys.public_from_seed(action_seed))
    payload = receipts.build_payload(plan, approver, kid, now, ttl=ttl)
    blob = receipts.sign(payload, action_seed)
    with db.tx(conn):
        conn.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?)",
                     (payload["receipt_id"], plan_id, blob, approver, now, payload["expires_at"]))
        db.set_plan_status(conn, plan_id, "APPROVED")
        db.audit(conn, "gate1", "approve", approver, "ALLOWED", "receipt issued", plan_id)
    return payload["receipt_id"]


def deny(conn, plan_id, approver, allowed_approvers):
    if approver not in allowed_approvers:
        raise ApprovalError("approver not in operator allowlist")
    with db.tx(conn):
        db.set_plan_status(conn, plan_id, "DENIED")
        for r in conn.execute("SELECT receipt_id FROM receipts WHERE plan_id=?", (plan_id,)).fetchall():
            conn.execute("INSERT OR IGNORE INTO consumed_receipts VALUES(?,?,?)", (r["receipt_id"], db.now(), "plan_denied"))
        db.audit(conn, "gate1", "deny", approver, "ALLOWED", "denied at gate 1", plan_id)


def _login(conn, name, action, plan_id):
    """PIN + TOTP. Env overrides exist only for scripted drills/tests; never set them in a real session."""
    import getpass
    pin = config.get("SCENESAFE_OPERATOR_PIN") or getpass.getpass(f"PIN for {name}: ")
    code = config.get("SCENESAFE_OPERATOR_TOTP") or input("6-digit authenticator code: ").strip()
    try:
        authenticate(name, pin, code)
    except AuthError as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        db.audit(conn, "gate1", action, name, "REJECTED", "operator_auth_failed", plan_id)
        return False
    uid = getattr(os, "getuid", lambda: -1)()
    try:
        os_user = getpass.getuser()
    except (KeyError, OSError):
        os_user = f"uid{uid}"     # numeric service account without a passwd entry
    who = f"{name} (os_user={os_user}, uid={uid})"
    db.audit(conn, "gate2" if action == "gate2" else "gate1", "login", name, "ALLOWED", who, plan_id)
    return True


def main(argv=None):
    config.load_env()
    ap = argparse.ArgumentParser(prog="approval_cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    sp = sub.add_parser("enroll")
    sp.add_argument("operator")
    for c in ("show", "approve", "gate2", "deny"):
        s = sub.add_parser(c)
        s.add_argument("plan_id")
        if c != "show":
            s.add_argument("--approver", required=True)
        if c in ("approve", "gate2"):
            s.add_argument("--confirm")
        if c == "gate2":
            s.add_argument("--receipt-id", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "enroll":
        import getpass
        pin = getpass.getpass(f"New PIN for {a.operator} (min 8 chars): ")
        if pin != getpass.getpass("Repeat PIN: "):
            print("REFUSED: PIN mismatch", file=sys.stderr)
            return 2
        try:
            secret = enroll(a.operator, pin)
        except AuthError as e:
            print(f"REFUSED: {e}", file=sys.stderr)
            return 2
        print(f"Enrolled {a.operator}. Add this to an authenticator app now (shown once):")
        print(otpauth_uri(a.operator, secret))
        return 0
    conn = db.init(config.db_path())
    allowed = [x.strip() for x in config.get("APPROVERS", "").split(",") if x.strip()]
    if a.cmd == "list":
        for p in conn.execute("SELECT * FROM plans ORDER BY incident_id, seq"):
            print(f"{p['plan_id']}  {p['status']:<20} {p['action_type']}  hash={p['plan_hash'][:8]}")
        return 0
    if a.cmd == "show":
        print(render(_plan(conn, a.plan_id)))
        return 0
    try:
        if a.cmd == "deny":
            if not _login(conn, a.approver, "deny", a.plan_id):
                return 2
            deny(conn, a.plan_id, a.approver, allowed)
            print(f"{a.plan_id} DENIED (terminal)")
            return 0
        p = _plan(conn, a.plan_id)
        if a.cmd == "gate2":
            if a.approver not in allowed:
                raise ApprovalError("approver not in operator allowlist")
            if not _login(conn, a.approver, "gate2", a.plan_id):
                return 2
            row = conn.execute("SELECT blob FROM receipts WHERE receipt_id=? AND plan_id=?",
                               (a.receipt_id, a.plan_id)).fetchone()
            if row is None:
                raise ApprovalError("no Gate 1 receipt for this plan")
            print(render(p))
            print(f"Gate 2 request: execute_plan(plan_id={a.plan_id}, receipt_id={a.receipt_id}, "
                  f"action_type={p['action_type']}, plan_hash8={p['plan_hash'][:8]})")
            confirm = a.confirm or input("Type the 8-char plan hash to authorize this exact call: ").strip()
            seed = keys.read_secret(config.key_path("ACTION_SIGNING_KEY_PATH"))
            pub = keys.read_hex(config.key_path("ACTION_PUBLIC_KEY_PATH"))
            ttl = config.get_int("GATE2_TTL_SECONDS", gate2.DEFAULT_TTL)
            token = gate2.issue(p, a.receipt_id, row["blob"], pub, seed, a.approver, confirm, db.now(), ttl=ttl)
            db.audit(conn, "gate2", "authorize_execute_plan", a.approver, "ALLOWED",
                     f"one-call capability issued (ttl={ttl}s)", a.plan_id)
            print(f"Gate 2 capability (valid {ttl}s; send only as X-SceneSafe-Gate2-Approval):\n{token}")
            return 0
        if not _login(conn, a.approver, "approve", a.plan_id):
            return 2
        print(render(p))
        confirm = a.confirm or input(f"Type the 8-char plan hash to approve {a.plan_id}: ").strip()
        from . import pipeline
        from .adapters import from_env
        adapter = from_env()  # Gate 1 only reads target state
        seed = keys.read_secret(config.key_path("ACTION_SIGNING_KEY_PATH"))
        rid = approve(conn, a.plan_id, a.approver, confirm, seed, adapter, pipeline.verify, allowed,
                      ttl=config.get_int("RECEIPT_TTL_SECONDS", 600))
        print(f"APPROVED. receipt_id={rid}")
        return 0
    except (ApprovalError, gate2.Gate2Error, db.IllegalTransition) as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
