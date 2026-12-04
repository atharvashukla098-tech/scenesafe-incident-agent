"""Gate 1: out-of-band localhost approval CLI. The only process that holds the action private key.

Usage:
  python -m scenesafe.approval_cli list
  python -m scenesafe.approval_cli show PLAN_ID
  python -m scenesafe.approval_cli approve PLAN_ID --approver NAME [--confirm HASH8]
  python -m scenesafe.approval_cli deny PLAN_ID --approver NAME
Typing the first 8 chars of the plan hash proves the operator saw the exact plan being signed.
"""
import argparse
import json
import sys

from . import config, db, keys, receipts
from .adapters import AckLost, HttpTargetAdapter, TargetRejected


class ApprovalError(Exception):
    pass


def _operators_path():
    return config.path("OPERATORS_FILE", "data/operators.json")


def set_pin(name, pin):
    """Store a scrypt hash of the operator PIN (file mode 600). The PIN itself is never stored."""
    import hashlib, os
    path = _operators_path()
    ops = json.loads(path.read_text()) if path.exists() else {}
    salt = os.urandom(16)
    ops[name] = {"salt": salt.hex(), "hash": hashlib.scrypt(pin.encode(), salt=salt, n=2 ** 14, r=8, p=1).hex()}
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(ops, f)


def verify_operator(name, pin):
    """Fail closed: no operators file or unknown operator means no approvals."""
    import hashlib, hmac
    path = _operators_path()
    if not path.exists():
        return False
    rec = json.loads(path.read_text()).get(name)
    if not rec or not pin:
        return False
    h = hashlib.scrypt(pin.encode(), salt=bytes.fromhex(rec["salt"]), n=2 ** 14, r=8, p=1)
    return hmac.compare_digest(h, bytes.fromhex(rec["hash"]))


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
        except (AckLost, TargetRejected):
            raise ApprovalError("target unreachable") from None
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


def main(argv=None):
    config.load_env()
    ap = argparse.ArgumentParser(prog="approval_cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    sp = sub.add_parser("set-pin")
    sp.add_argument("operator")
    for c in ("show", "approve", "deny"):
        s = sub.add_parser(c)
        s.add_argument("plan_id")
        if c != "show":
            s.add_argument("--approver", required=True)
        if c == "approve":
            s.add_argument("--confirm")
    a = ap.parse_args(argv)
    if a.cmd == "set-pin":
        import getpass
        pin = getpass.getpass(f"New PIN for {a.operator} (min 8 chars): ")
        if len(pin) < 8 or pin != getpass.getpass("Repeat PIN: "):
            print("REFUSED: PIN too short or mismatch", file=sys.stderr)
            return 2
        set_pin(a.operator, pin)
        print(f"PIN stored (scrypt) for {a.operator}")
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
            import getpass
            if not verify_operator(a.approver, config.get("SCENESAFE_OPERATOR_PIN") or getpass.getpass(f"PIN for {a.approver}: ")):
                print("REFUSED: operator authentication failed", file=sys.stderr)
                return 2
            deny(conn, a.plan_id, a.approver, allowed)
            print(f"{a.plan_id} DENIED (terminal)")
            return 0
        p = _plan(conn, a.plan_id)
        import getpass
        pin = config.get("SCENESAFE_OPERATOR_PIN") or getpass.getpass(f"PIN for {a.approver}: ")
        if not verify_operator(a.approver, pin):
            print("REFUSED: operator authentication failed (run set-pin first)", file=sys.stderr)
            db.audit(conn, "gate1", "approve", a.approver, "REJECTED", "operator_auth_failed", a.plan_id)
            return 2
        print(render(p))
        confirm = a.confirm or input(f"Type the 8-char plan hash to approve {a.plan_id}: ").strip()
        from . import pipeline
        adapter = HttpTargetAdapter(config.target_url(), config.waf_url(), config.get("TARGET_ADMIN_TOKEN", ""))
        seed = keys.read_secret(config.key_path("ACTION_SIGNING_KEY_PATH"))
        rid = approve(conn, a.plan_id, a.approver, confirm, seed, adapter, pipeline.verify, allowed,
                      ttl=config.get_int("RECEIPT_TTL_SECONDS", 600))
        print(f"APPROVED. receipt_id={rid}")
        return 0
    except (ApprovalError, db.IllegalTransition) as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
