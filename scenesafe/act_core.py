"""scenesafe-act core: the only code path that mutates a target. It independently enforces Gate 1
receipts and Gate 2 per-call operator capabilities even if the LLM or approval UI misbehaves.

Order: plan lookup -> Gate 1 receipt and Gate 2 capability verification -> single-use consumption
(private ledgers plus BEGIN IMMEDIATE) -> hard caps -> CAS execution -> reconcile on unknown outcome.
"""
import ipaddress
import json

from . import canary, config, db, gate2, receipts
from .adapters import AckLost, TargetRejected
from .policy import plan_hash as compute_plan_hash
from .schemas import validate_action_args, SchemaError

MAX_ACTIVE_RULES = 10
MAX_TOTAL_ADDRESSES = 512
MAX_WRITES_PER_HOUR = 20
MAX_V4_BREADTH, MAX_V6_BREADTH = 24, 56
EXECUTOR = "executor"


def weight(net):
    """Address-budget units: IPv4 = addresses; IPv6 = /64 subnets (a /56 weighs 256, a /128 weighs 1)."""
    return net.num_addresses if net.version == 4 else max(1, 2 ** (64 - net.prefixlen))


class Reject(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status, self.code = status, code


class InstanceLock:
    """Exactly one scenesafe-act per ledger. Makes startup reconcile safe: nothing else can be mid-execution."""
    def __init__(self, ledger_path):
        import fcntl
        self.f = open(str(ledger_path) + ".lock", "a+")
        try:
            fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("another scenesafe-act instance holds the ledger lock") from None


class ActCore:
    def __init__(self, db_path, adapter, action_pub: bytes, verify_evidence, canary_window_seconds=5,
                 canary_probes=20, clock=db.now, auto_canary=True, ledger_path=None):
        self.db_path, self.adapter, self.pub = db_path, adapter, action_pub
        # Act-private single-use ledger: writable only by the act OS account. Even a process that can write the
        # shared scenesafe.db cannot revive a consumed receipt by deleting rows there.
        self.ledger_path = ledger_path or (str(db_path) + ".act_ledger")
        lc = db.connect(self.ledger_path)
        lc.execute("CREATE TABLE IF NOT EXISTS used(receipt_id TEXT PRIMARY KEY, nonce TEXT UNIQUE, "
                   "ts INTEGER NOT NULL, reason TEXT NOT NULL)")
        lc.execute("CREATE TABLE IF NOT EXISTS used_gate2(jti TEXT PRIMARY KEY, ts INTEGER NOT NULL, "
                   "plan_id TEXT NOT NULL, receipt_id TEXT NOT NULL)")
        lc.close()
        self.verify_evidence = verify_evidence
        self.window_s, self.probes = canary_window_seconds, canary_probes
        self.clock, self.auto_canary = clock, auto_canary
        self.canary_threads = []

    # ------------------------------------------------------------------ public tool entry points
    def execute_plan(self, plan_id, receipt_id, action_type, plan_hash8, caller, gate2_approval=None):
        conn = db.connect(self.db_path)
        try:
            out = self._execute(conn, plan_id, receipt_id, action_type, plan_hash8, caller, gate2_approval)
            db.audit(conn, "act", "execute_plan", caller, "ALLOWED", out["status"], plan_id)
            return out
        except Reject as r:
            db.audit(conn, "act", "execute_plan", caller, "REJECTED", r.code, plan_id)
            return {"ok": False, "http_status": r.status, "error": r.code, "state_changed": False}
        finally:
            conn.close()

    def deny_plan(self, plan_id, caller):
        conn = db.connect(self.db_path)
        try:
            with db.tx(conn):
                p = conn.execute("SELECT status FROM plans WHERE plan_id=?", (plan_id,)).fetchone()
                if p is None:
                    raise Reject(404, "unknown_plan")
                if p["status"] != "DENIED":
                    if p["status"] not in ("PENDING", "APPROVED"):
                        raise Reject(409, f"plan_not_deniable:{p['status']}")
                    db.set_plan_status(conn, plan_id, "DENIED")
                for r in conn.execute("SELECT receipt_id FROM receipts WHERE plan_id=?", (plan_id,)).fetchall():
                    conn.execute("INSERT OR IGNORE INTO consumed_receipts VALUES(?,?,?)", (r["receipt_id"], self.clock(), "plan_denied"))
                    try:
                        self._ledger_consume(r["receipt_id"], "denied:" + r["receipt_id"], self.clock(), "plan_denied")
                    except Reject:
                        pass
            db.audit(conn, "act", "deny_plan", caller, "ALLOWED", "terminal DENIED; receipts invalidated", plan_id)
            return {"ok": True, "plan_id": plan_id, "status": "DENIED", "state_changed": False}
        except Reject as r:
            db.audit(conn, "act", "deny_plan", caller, "REJECTED", r.code, plan_id)
            return {"ok": False, "http_status": r.status, "error": r.code}
        finally:
            conn.close()

    def describe_plan(self, plan_id):
        conn = db.connect(self.db_path, readonly=True)
        try:
            p = conn.execute("SELECT * FROM plans WHERE plan_id=?", (plan_id,)).fetchone()
            if p is None:
                return {"ok": False, "error": "unknown_plan"}
            return {"ok": True, "plan_id": plan_id, "action_type": p["action_type"], "status": p["status"],
                    "plan_hash8": p["plan_hash"][:8], "args": json.loads(p["args_json"]),
                    "receipt_ids": [r["receipt_id"] for r in conn.execute(
                        "SELECT receipt_id FROM receipts WHERE plan_id=? ORDER BY issued_at", (plan_id,))]}
        finally:
            conn.close()

    # ------------------------------------------------------------------ crash recovery
    def reconcile(self, stuck_after=30, at_startup=False, start_canary=True):
        """Resolve actions left EXECUTING/UNKNOWN_RECONCILING (crash, timeout) by querying REAL target state.
        Never re-applies anything: the receipt is already consumed, so a retry needs a fresh human approval."""
        conn = db.connect(self.db_path)
        now = self.clock()
        report = {"actions": {}, "leases_expired": 0, "leases_release_failed": 0, "canaries_failed": 0}
        try:
            if at_startup:  # FIRST: no canary thread can be alive in a freshly started process
                v = json.dumps({"status": "CANARY_FAILED", "reason": "interrupted_by_restart", "probes": 0,
                                "err5xx": 0, "checkout_ok": 0, "windows": 0})
                for c in conn.execute("SELECT incident_id FROM canary WHERE status='REMEDIATED_PENDING_CANARY'").fetchall():
                    with db.tx(conn):
                        conn.execute("UPDATE canary SET status='CANARY_FAILED', verdict_json=? WHERE incident_id=?",
                                     (v, c["incident_id"]))
                        conn.execute("UPDATE incidents SET state='CANARY_FAILED' WHERE incident_id=?", (c["incident_id"],))
                    report["canaries_failed"] += 1
            rows = conn.execute("SELECT a.action_id, a.plan_id, a.status FROM actions a WHERE a.status IN "
                                "('EXECUTING','UNKNOWN_RECONCILING') AND a.updated_at<=?", (now - stuck_after,)).fetchall()
            for a in rows:
                plan = conn.execute("SELECT * FROM plans WHERE plan_id=?", (a["plan_id"],)).fetchone()
                args = json.loads(plan["args_json"])
                try:
                    verdict, detail = self._observe(plan["action_type"], plan, args)
                except (AckLost, TargetRejected):
                    report["actions"][a["action_id"]] = "target_unreachable"
                    continue
                detail = {**detail, "reconciled_after_crash": True}
                new_plan = {"SUCCEEDED": "SUCCEEDED", "FAILED": "FAILED", "PARTIAL": "PARTIALLY_EXECUTED"}[verdict]
                with db.tx(conn):
                    conn.execute("UPDATE actions SET status=?, detail_json=?, updated_at=? WHERE action_id=?",
                                 ("FAILED" if verdict == "PARTIAL" else verdict, json.dumps(detail), now, a["action_id"]))
                    conn.execute("UPDATE plans SET status=? WHERE plan_id=? AND status IN ('EXECUTING','REQUIRES_ESCALATION')",
                                 (new_plan, a["plan_id"]))
                    if plan["action_type"] in ("block_ip_cidr", "enable_adaptive_rate_limit"):
                        for rid, present in detail.get("rules", {}).items():
                            conn.execute("UPDATE leases SET status=? WHERE lease_id=? AND status IN ('APPLYING','UNKNOWN')",
                                         ("ACTIVE" if present else "APPLY_FAILED", rid))
                report["actions"][a["action_id"]] = verdict
                if verdict == "SUCCEEDED" and start_canary:
                    self._maybe_start_canary(conn, plan["incident_id"])
            report["leases_expired"], report["leases_release_failed"] = self._release_expired(conn, now)
            db.audit(conn, "act", "reconcile", None, "ALLOWED", json.dumps(report, sort_keys=True))
            return report
        finally:
            conn.close()

    def _release_expired(self, conn, now):
        """Lease lifecycle ACTIVE -> EXPIRING -> EXPIRED, verified against the REAL WAF. If the rule is still
        enforced after its TTL, ask the WAF to release it once; if it is still there, RELEASE_FAILED (escalate)."""
        expired = failed = 0
        rows = conn.execute("SELECT lease_id FROM leases WHERE status IN ('ACTIVE','UNKNOWN','APPLYING','EXPIRING',"
                            "'RELEASE_FAILED') AND expires_at<=?", (now,)).fetchall()
        for r in rows:
            lid = r["lease_id"]
            conn.execute("UPDATE leases SET status='EXPIRING' WHERE lease_id=?", (lid,))
            try:
                if self.adapter.get_rule(lid):
                    self.adapter.release_rule(lid)
                still = bool(self.adapter.get_rule(lid))
            except (AckLost, TargetRejected):
                still = True
            conn.execute("UPDATE leases SET status=? WHERE lease_id=?", ("RELEASE_FAILED" if still else "EXPIRED", lid))
            failed += still
            expired += not still
        return expired, failed

    def _observe(self, action_type, plan, args):
        """Read-only: what actually happened on the target?"""
        if action_type == "rollback_deploy":
            cur = self.adapter.get_state()["current_deployment_id"]
            if cur == args["target_previous_deployment_id"]:
                return "SUCCEEDED", {"observed_deployment": cur}
            return "FAILED", {"observed_deployment": cur, "note": "not applied; fresh approval required to retry"}
        if action_type == "revoke_sessions":
            revoked = set(self.adapter.get_state().get("revoked_sessions", []))
            have = len(set(args["session_ids"]) & revoked)
            verdict = "SUCCEEDED" if have == len(set(args["session_ids"])) else ("PARTIAL" if have else "FAILED")
            return verdict, {"revoked_observed": have}
        key = args["idempotency_key"]
        ids = ([f"{key}:{i}" for i in range(len(args["targets"]))] if action_type == "block_ip_cidr" else [f"{key}:rl"])
        present = {rid: bool(self.adapter.get_rule(rid)) for rid in ids}
        n = sum(present.values())
        verdict = "SUCCEEDED" if n == len(ids) else ("PARTIAL" if n else "FAILED")
        return verdict, {"rules": present}

    # ------------------------------------------------------------------ internals
    def _execute(self, conn, plan_id, receipt_id, action_type, plan_hash8, caller, gate2_approval):
        now = self.clock()
        if caller != EXECUTOR:
            raise Reject(403, "caller_not_authorized")
        plan = conn.execute("SELECT * FROM plans WHERE plan_id=?", (plan_id,)).fetchone()
        if plan is None:
            raise Reject(404, "unknown_plan")
        if plan["status"] == "DENIED":
            raise Reject(403, "plan_denied")
        if plan["action_type"] != action_type or plan["plan_hash"][:8] != plan_hash8:
            raise Reject(403, "request_does_not_match_plan")
        row = conn.execute("SELECT blob FROM receipts WHERE receipt_id=? AND plan_id=?", (receipt_id, plan_id)).fetchone()
        if row is None:
            raise Reject(403, "no_such_receipt")
        try:
            rc = receipts.parse_and_verify(row["blob"], self.pub, now)
        except receipts.ReceiptError as e:
            raise Reject(403, f"receipt_{e.code}") from None
        if rc["receipt_id"] != receipt_id:
            raise Reject(403, "receipt_id_mismatch")
        if conn.execute("SELECT 1 FROM consumed_receipts WHERE receipt_id=?", (receipt_id,)).fetchone() \
                or self._ledger_has(receipt_id, rc["nonce"]):
            raise Reject(403, "receipt_replayed")
        args = json.loads(plan["args_json"])
        inc = conn.execute("SELECT state_version FROM incidents WHERE incident_id=?", (plan["incident_id"],)).fetchone()
        db_plan = {"incident_id": plan["incident_id"], "action_type": plan["action_type"], "args": args,
                   "evidence_sha256": plan["evidence_sha256"], "expected_deployment_id": plan["expected_deployment_id"],
                   "expected_state_version": plan["expected_state_version"], "policy_version": plan["policy_version"]}
        bindings = [
            rc["caller_id"] == caller, rc["action_plan_id"] == plan_id, rc["plan_hash"] == plan["plan_hash"],
            compute_plan_hash(db_plan) == plan["plan_hash"],  # detects post-approval tampering of plan rows
            rc["action_type"] == plan["action_type"], rc["args"] == args, rc["incident_id"] == plan["incident_id"],
            rc["evidence_sha256"] == plan["evidence_sha256"],
            rc["expected_deployment_id"] == plan["expected_deployment_id"],
            rc["policy_version"] == plan["policy_version"] == config.POLICY_VERSION,
            rc["expected_state_version"] == plan["expected_state_version"] == inc["state_version"],
        ]
        if not all(bindings):
            raise Reject(403, "receipt_binding_mismatch")
        if plan["status"] != "APPROVED":
            raise Reject(409, f"plan_not_executable:{plan['status']}")
        try:
            g2 = gate2.parse_and_verify(gate2_approval, self.pub, now)
        except gate2.Gate2Error as e:
            raise Reject(403, e.code) from None
        g2_bindings = [
            g2["plan_id"] == plan_id,
            g2["receipt_id"] == receipt_id,
            g2["action_type"] == plan["action_type"],
            g2["plan_hash"] == plan["plan_hash"],
            g2["caller_id"] == caller,
        ]
        if not all(g2_bindings):
            raise Reject(403, "gate2_binding_mismatch")
        try:
            validate_action_args(plan["action_type"], args)
        except SchemaError:
            raise Reject(403, "args_schema_violation") from None
        ev = self.verify_evidence(plan["incident_id"])
        if not ev["ok"] or ev["raw_sha256"] != rc["evidence_sha256"]:
            raise Reject(403, "evidence_integrity_failed")
        if plan["action_type"] == "rollback_deploy":
            try:
                live = self.adapter.get_state()["current_deployment_id"]
            except (AckLost, TargetRejected):
                raise Reject(503, "target_unreachable") from None
            if live != plan["expected_deployment_id"]:
                raise Reject(409, "deployment_drift")
        key = args["idempotency_key"]
        with db.tx(conn):  # single-use lock: PK insert under BEGIN IMMEDIATE
            self._check_caps(conn, plan["action_type"], args, now)
            if conn.execute("SELECT 1 FROM consumed_receipts WHERE receipt_id=?", (receipt_id,)).fetchone():
                raise Reject(403, "receipt_replayed")
            cur = conn.execute("SELECT status FROM plans WHERE plan_id=?", (plan_id,)).fetchone()["status"]
            if cur != "APPROVED":
                raise Reject(403 if cur == "DENIED" else 409, "plan_denied" if cur == "DENIED" else f"plan_not_executable:{cur}")
            # re-check inside the write lock: the incident may have changed since the unlocked check above
            sv = conn.execute("SELECT state_version FROM incidents WHERE incident_id=?", (plan["incident_id"],)).fetchone()
            if sv is None or sv["state_version"] != plan["expected_state_version"]:
                raise Reject(409, "state_version_stale")
            self._ledger_consume_gate2(g2["jti"], now, plan_id, receipt_id)
            self._ledger_consume(receipt_id, rc["nonce"], now, "executed")   # fails closed on any replay
            conn.execute("INSERT INTO consumed_receipts VALUES(?,?,?)", (receipt_id, now, "executed"))
            db.set_plan_status(conn, plan_id, "EXECUTING")
            action_id = f"act_{plan_id}"
            conn.execute("INSERT INTO actions VALUES(?,?,?,?,?,?,?,?)",
                         (action_id, plan_id, receipt_id, key, "AUTHORIZED", "{}", now, now))
            conn.execute("UPDATE actions SET status='EXECUTING' WHERE action_id=?", (action_id,))
        status, detail = self._apply(conn, plan, args, action_id, now)
        plan_status = {"SUCCEEDED": "SUCCEEDED", "FAILED": "FAILED",
                       "PARTIAL": "PARTIALLY_EXECUTED", "UNKNOWN_RECONCILING": "REQUIRES_ESCALATION"}[status]
        with db.tx(conn):
            conn.execute("UPDATE actions SET status=?, detail_json=?, updated_at=? WHERE action_id=?",
                         ("FAILED" if status == "PARTIAL" else status, json.dumps(detail), self.clock(), action_id))
            db.set_plan_status(conn, plan_id, plan_status)
        if status == "SUCCEEDED":
            self._maybe_start_canary(conn, plan["incident_id"])
        return {"ok": status == "SUCCEEDED", "http_status": 200, "status": plan_status, "action_id": action_id,
                "detail": detail, "state_changed": status in ("SUCCEEDED", "PARTIAL")}

    def _ledger_has(self, receipt_id, nonce):
        lc = db.connect(self.ledger_path)
        try:
            return lc.execute("SELECT 1 FROM used WHERE receipt_id=? OR nonce=?", (receipt_id, nonce)).fetchone() is not None
        finally:
            lc.close()

    def _ledger_consume(self, receipt_id, nonce, now, reason):
        import sqlite3
        lc = db.connect(self.ledger_path)
        try:
            lc.execute("INSERT INTO used VALUES(?,?,?,?)", (receipt_id, nonce, now, reason))
        except sqlite3.IntegrityError:
            raise Reject(403, "receipt_replayed") from None
        finally:
            lc.close()

    def _ledger_consume_gate2(self, jti, now, plan_id, receipt_id):
        import sqlite3
        lc = db.connect(self.ledger_path)
        try:
            lc.execute("INSERT INTO used_gate2 VALUES(?,?,?,?)", (jti, now, plan_id, receipt_id))
        except sqlite3.IntegrityError:
            raise Reject(403, "gate2_replayed") from None
        finally:
            lc.close()

    def _check_caps(self, conn, action_type, args, now):
        n_writes = conn.execute("SELECT COUNT(*) c FROM actions WHERE created_at>?", (now - 3600,)).fetchone()["c"]
        if n_writes >= MAX_WRITES_PER_HOUR:
            raise Reject(403, "cap_writes_per_hour")
        if action_type not in ("block_ip_cidr", "enable_adaptive_rate_limit"):
            return
        # the active-rule cap is shared by EVERY WAF rule kind (blocks and rate limits)
        rules = conn.execute("SELECT COUNT(*) c FROM leases WHERE status IN ('APPLYING','ACTIVE','UNKNOWN') "
                             "AND expires_at>?", (now,)).fetchone()["c"]
        if action_type == "enable_adaptive_rate_limit":
            if rules + 1 > MAX_ACTIVE_RULES:
                raise Reject(403, "cap_active_rules")
            return
        active = conn.execute("SELECT COUNT(*) c, COALESCE(SUM(addresses),0) a FROM leases WHERE kind='ip_block' "
                              "AND status IN ('APPLYING','ACTIVE','UNKNOWN') AND expires_at>?", (now,)).fetchone()
        total_new = 0
        for t in args["targets"]:
            try:
                net = ipaddress.ip_network(f"{t['ip']}/{t['prefix']}", strict=True)
            except ValueError:
                raise Reject(403, "cap_invalid_or_unaligned_cidr") from None
            if net.version == 4 and t["prefix"] < MAX_V4_BREADTH or net.version == 6 and t["prefix"] < MAX_V6_BREADTH:
                raise Reject(403, "cap_cidr_too_broad")
            total_new += weight(net)
        if rules + len(args["targets"]) > MAX_ACTIVE_RULES:
            raise Reject(403, "cap_active_rules")
        if active["a"] + total_new > MAX_TOTAL_ADDRESSES:
            raise Reject(403, "cap_total_addresses")

    def _apply(self, conn, plan, args, action_id, now):
        t = plan["action_type"]
        try:
            if t == "rollback_deploy":
                return self._rollback(args)
            if t == "revoke_sessions":
                return self._revoke(args)
            return self._rules(conn, t, args, action_id, now)
        except Exception as e:  # noqa: BLE001 - never leave an action in EXECUTING
            return "UNKNOWN_RECONCILING", {"error": type(e).__name__}

    def _rollback(self, args):
        for attempt in (1, 2):
            try:
                self.adapter.rollback(args)
                return "SUCCEEDED", {"attempt": attempt}
            except TargetRejected as e:
                return "FAILED", {"target_status": e.status, "body": e.body}
            except AckLost:
                try:  # unknown outcome: query REAL target state before retrying
                    if self.adapter.get_state()["current_deployment_id"] == args["target_previous_deployment_id"]:
                        return "SUCCEEDED", {"reconciled": "ack_lost_but_applied", "attempt": attempt}
                except (AckLost, TargetRejected):
                    return "UNKNOWN_RECONCILING", {"reason": "target_unreachable_during_reconcile"}
        return "UNKNOWN_RECONCILING", {"reason": "outcome_unverified_after_retry"}

    def _revoke(self, args):
        payload = {"session_ids": args["session_ids"], "user_recovery": args["user_recovery"]}
        for attempt in (1, 2):
            try:
                self.adapter.revoke_sessions(payload)
                return "SUCCEEDED", {"attempt": attempt, "revoked": len(args["session_ids"])}
            except TargetRejected as e:
                return "FAILED", {"target_status": e.status}
            except AckLost:
                try:
                    revoked = set(self.adapter.get_state().get("revoked_sessions", []))
                    if set(args["session_ids"]) <= revoked:
                        return "SUCCEEDED", {"reconciled": "ack_lost_but_applied"}
                except (AckLost, TargetRejected):
                    return "UNKNOWN_RECONCILING", {}
        return "UNKNOWN_RECONCILING", {}

    def _rules(self, conn, t, args, action_id, now):
        key = args["idempotency_key"]
        if t == "block_ip_cidr":
            rules = [{"kind": "ip_block", "rule_id": f"{key}:{i}", "subject": f"{x['ip']}/{x['prefix']}",
                      "ttl_minutes": args["ttl_minutes"]} for i, x in enumerate(args["targets"])]
        else:
            rules = [{"kind": "rate_limit", "rule_id": f"{key}:rl", "subject": args["route"], "scope": args["scope"],
                      "limit_per_minute": args["limit_per_minute"], "ttl_minutes": args["ttl_minutes"],
                      "retry_after_seconds": args["retry_after_seconds"]}]
        ok = bad = unknown = 0
        for r in rules:
            addr = weight(ipaddress.ip_network(r["subject"], strict=True)) if r["kind"] == "ip_block" else 0
            exp = now + r["ttl_minutes"] * 60
            conn.execute("INSERT INTO leases VALUES(?,?,?,?,?,?,?)",
                         (r["rule_id"], action_id, r["kind"], r["subject"], addr, "APPLYING", exp))
            state = None
            for _attempt in (1, 2):
                try:
                    self.adapter.apply_rule(r)
                    state = "ACTIVE"
                    break
                except TargetRejected:
                    state = "APPLY_FAILED"
                    break
                except AckLost:
                    try:
                        if self.adapter.get_rule(r["rule_id"]):
                            state = "ACTIVE"
                            break
                    except (AckLost, TargetRejected):
                        state = "UNKNOWN"
                        break
            state = state or "UNKNOWN"
            conn.execute("UPDATE leases SET status=? WHERE lease_id=?", (state, r["rule_id"]))
            ok += state == "ACTIVE"
            bad += state == "APPLY_FAILED"
            unknown += state == "UNKNOWN"
        detail = {"rules": len(rules), "active": ok, "failed": bad, "unknown": unknown}
        if unknown:
            return "UNKNOWN_RECONCILING", detail
        if ok == len(rules):
            return "SUCCEEDED", detail
        return ("PARTIAL" if ok else "FAILED"), detail

    def _maybe_start_canary(self, conn, incident_id):
        with db.tx(conn):
            pending = conn.execute("SELECT COUNT(*) c FROM plans WHERE incident_id=? AND status IN "
                                   "('PENDING','APPROVED','EXECUTING')", (incident_id,)).fetchone()["c"]
            if pending or conn.execute("SELECT 1 FROM canary WHERE incident_id=?", (incident_id,)).fetchone():
                return
            conn.execute("INSERT INTO canary VALUES(?,?,?,?,?)",
                         (incident_id, "REMEDIATED_PENDING_CANARY", self.clock(), self.window_s, "{}"))
            conn.execute("UPDATE incidents SET state='REMEDIATED_PENDING_CANARY' WHERE incident_id=?", (incident_id,))
        if self.auto_canary:
            self.canary_threads.append(canary.start_background(self.db_path, self.adapter, incident_id,
                                                               self.window_s, self.probes))
