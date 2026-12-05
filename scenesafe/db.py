"""scenesafe.db: SQLite (WAL, synchronous=FULL, FK ON). Separate from TrueForge's own DB."""
import contextlib
import hashlib
import json
import pathlib
import sqlite3
import time

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents(
  incident_id TEXT PRIMARY KEY, raw_sha256 TEXT NOT NULL, manifest_sha256 TEXT NOT NULL,
  evidence_status TEXT NOT NULL, state TEXT NOT NULL, state_version INTEGER NOT NULL DEFAULT 0,
  decision_digest TEXT, analysis_json TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS plans(
  plan_id TEXT PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
  seq INTEGER NOT NULL, action_type TEXT NOT NULL, args_json TEXT NOT NULL, plan_hash TEXT NOT NULL,
  status TEXT NOT NULL, counterfactual_json TEXT NOT NULL, collateral_json TEXT NOT NULL,
  evidence_sha256 TEXT NOT NULL, expected_deployment_id TEXT, expected_state_version INTEGER NOT NULL,
  policy_version TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS receipts(
  receipt_id TEXT PRIMARY KEY, plan_id TEXT NOT NULL REFERENCES plans(plan_id),
  blob TEXT NOT NULL, approver TEXT NOT NULL, issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS consumed_receipts(
  receipt_id TEXT PRIMARY KEY, consumed_at INTEGER NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS actions(
  action_id TEXT PRIMARY KEY, plan_id TEXT NOT NULL REFERENCES plans(plan_id),
  receipt_id TEXT NOT NULL, idempotency_key TEXT NOT NULL UNIQUE, status TEXT NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS leases(
  lease_id TEXT PRIMARY KEY, action_id TEXT NOT NULL REFERENCES actions(action_id), kind TEXT NOT NULL,
  subject TEXT NOT NULL, addresses INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS canary(
  incident_id TEXT PRIMARY KEY REFERENCES incidents(incident_id), status TEXT NOT NULL,
  started_at INTEGER NOT NULL, window_seconds INTEGER NOT NULL, verdict_json TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS canary_windows(
  incident_id TEXT NOT NULL REFERENCES incidents(incident_id), idx INTEGER NOT NULL, ts INTEGER NOT NULL,
  n INTEGER NOT NULL, err5xx INTEGER NOT NULL, checkout_ok INTEGER NOT NULL, latencies_json TEXT NOT NULL,
  PRIMARY KEY(incident_id, idx));
CREATE TABLE IF NOT EXISTS memory(
  id INTEGER PRIMARY KEY AUTOINCREMENT, signature TEXT NOT NULL, outcome TEXT NOT NULL,
  incident_id TEXT NOT NULL, provenance_json TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, component TEXT NOT NULL, tool TEXT NOT NULL,
  caller_id TEXT, plan_id TEXT, outcome TEXT NOT NULL, reason TEXT,
  prev_hash TEXT NOT NULL DEFAULT '', row_hash TEXT NOT NULL DEFAULT '');
"""

PLAN_TRANSITIONS = {
    "PENDING": {"APPROVED", "DENIED", "REQUIRES_ESCALATION"},
    "APPROVED": {"EXECUTING", "DENIED"},
    "EXECUTING": {"SUCCEEDED", "PARTIALLY_EXECUTED", "FAILED", "REQUIRES_ESCALATION"},
    "SUCCEEDED": set(), "PARTIALLY_EXECUTED": set(), "FAILED": set(),
    "REQUIRES_ESCALATION": set(), "DENIED": set(),
}
ACTION_STATUSES = {"AUTHORIZED", "EXECUTING", "SUCCEEDED", "FAILED", "UNKNOWN_RECONCILING"}


class IllegalTransition(Exception):
    pass


def connect(path, readonly=False):
    path = str(path)
    if readonly:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, isolation_level=None, timeout=5)
    else:
        pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(path, isolation_level=None, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    if not readonly:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")  # connection-level; applies to this writer
    return conn


def migrate(conn):
    ver = conn.execute("PRAGMA user_version").fetchone()[0]
    if ver < 1:
        conn.executescript(SCHEMA)
        conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
    elif ver < 2:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(audit)").fetchall()}
        if "prev_hash" not in cols:
            conn.execute("ALTER TABLE audit ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''")
        if "row_hash" not in cols:
            conn.execute("ALTER TABLE audit ADD COLUMN row_hash TEXT NOT NULL DEFAULT ''")
        conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")


def init(path):
    conn = connect(path)
    migrate(conn)
    return conn


@contextlib.contextmanager
def tx(conn):
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")


def now():
    return int(time.time())


def set_plan_status(conn, plan_id, new):
    row = conn.execute("SELECT status FROM plans WHERE plan_id=?", (plan_id,)).fetchone()
    if row is None:
        raise KeyError(plan_id)
    if new not in PLAN_TRANSITIONS[row["status"]]:
        raise IllegalTransition(f"{row['status']} -> {new}")
    conn.execute("UPDATE plans SET status=? WHERE plan_id=?", (new, plan_id))


def backup(conn, dest_path):
    """Consistent online copy using SQLite's backup API (safe while writers are active)."""
    import sqlite3
    pathlib.Path(dest_path).parent.mkdir(parents=True, exist_ok=True)
    dst = sqlite3.connect(str(dest_path))
    try:
        conn.backup(dst)
    finally:
        dst.close()


def integrity_ok(conn):
    return conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok" and not conn.execute(
        "PRAGMA foreign_key_check").fetchall()


GENESIS_AUDIT_HASH = "0" * 64


def _audit_hash(prev_hash, seq, ts, component, tool, caller_id, plan_id, outcome, reason):
    payload = json.dumps(
        {"prev_hash": prev_hash, "seq": seq, "ts": ts, "component": component, "tool": tool,
         "caller_id": caller_id, "plan_id": plan_id, "outcome": outcome, "reason": reason},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def audit(conn, component, tool, caller_id, outcome, reason=None, plan_id=None):
    ts = now()
    need_tx = not conn.in_transaction
    if need_tx:
        conn.execute("BEGIN IMMEDIATE")
    try:
        last = conn.execute("SELECT id, row_hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        next_id = (last["id"] + 1) if last else 1
        prev_hash = last["row_hash"] if (last and last["row_hash"]) else GENESIS_AUDIT_HASH
        row_hash = _audit_hash(prev_hash, next_id, ts, component, tool, caller_id, plan_id, outcome, reason)
        conn.execute(
            "INSERT INTO audit(id,ts,component,tool,caller_id,plan_id,outcome,reason,prev_hash,row_hash) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (next_id, ts, component, tool, caller_id, plan_id, outcome, reason, prev_hash, row_hash),
        )
        if need_tx:
            conn.execute("COMMIT")
    except BaseException:
        if need_tx and conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def verify_audit_chain(conn):
    rows = conn.execute(
        "SELECT id,ts,component,tool,caller_id,plan_id,outcome,reason,prev_hash,row_hash FROM audit ORDER BY id ASC"
    ).fetchall()
    prev = GENESIS_AUDIT_HASH
    expected_id = 1
    for r in rows:
        if r["id"] != expected_id:
            return False, len(rows), f"audit gap or deletion before id={r['id']} (expected {expected_id})"
        if r["prev_hash"] != prev:
            return False, len(rows), f"prev_hash mismatch at audit id={r['id']}"
        expect = _audit_hash(prev, r["id"], r["ts"], r["component"], r["tool"],
                             r["caller_id"], r["plan_id"], r["outcome"], r["reason"])
        if r["row_hash"] != expect:
            return False, len(rows), f"row_hash tamper detected at audit id={r['id']}"
        prev = r["row_hash"]
        expected_id += 1
    return True, len(rows), None
