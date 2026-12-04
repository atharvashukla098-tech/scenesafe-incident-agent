"""Fresh-window canary: dedicated synthetic probes after remediation (never a trailing average)."""
import json
import threading
import time

from . import db
from .adapters import AckLost, TargetRejected
from .stats import evaluate_canary, CANARY_TIMEOUT_S


def run_canary(db_path, adapter, incident_id, window_seconds, probes_per_window, clock=time.time, sleep=time.sleep):
    conn = db.connect(db_path)
    started = clock()
    idx = 0
    while True:
        w_start = clock()
        n = err = ok = 0
        lats = []
        for _ in range(probes_per_window):
            try:
                r = adapter.probe()
                n += 1
                err += 1 if r["status"] >= 500 else 0
                ok += 1 if r.get("checkout_ok") else 0
                lats.append(int(r["latency_ms"]))
            except (AckLost, TargetRejected):
                n += 1
                err += 1
                lats.append(5000)
            sleep(window_seconds / probes_per_window)
        conn.execute("INSERT OR REPLACE INTO canary_windows VALUES(?,?,?,?,?,?,?)",
                     (incident_id, idx, clock(), n, err, ok, json.dumps(lats)))
        idx += 1
        windows = [{"idx": r["idx"], "ts": r["ts"], "n": r["n"], "err5xx": r["err5xx"], "checkout_ok": r["checkout_ok"],
                    "latencies": json.loads(r["latencies_json"])}
                   for r in conn.execute("SELECT * FROM canary_windows WHERE incident_id=?", (incident_id,))]
        verdict = evaluate_canary(windows, window_seconds, clock(), started)
        if verdict["status"] != "REMEDIATED_PENDING_CANARY":
            verdict["window_seconds"] = window_seconds
            with db.tx(conn):
                conn.execute("UPDATE canary SET status=?, verdict_json=? WHERE incident_id=?",
                             (verdict["status"], json.dumps(verdict), incident_id))
                conn.execute("UPDATE incidents SET state=? WHERE incident_id=?", (verdict["status"], incident_id))
                if verdict["status"] == "RECOVERED":
                    _write_memory(conn, incident_id, verdict)
            return verdict
        if clock() - started > CANARY_TIMEOUT_S:
            return verdict


def _write_memory(conn, incident_id, verdict):
    """Memory holds ONLY verified post-canary outcomes with provenance (never LLM-authored rules)."""
    from .policy import signature
    inc = conn.execute("SELECT analysis_json, raw_sha256 FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
    causes = [c["label"] for c in json.loads(inc["analysis_json"])["causes"]]
    for p in conn.execute("SELECT plan_id, action_type FROM plans WHERE incident_id=? AND status='SUCCEEDED'", (incident_id,)):
        conn.execute("INSERT INTO memory(signature,outcome,incident_id,provenance_json,created_at) VALUES(?,?,?,?,?)",
                     (signature(causes, p["action_type"]), "RECOVERED", incident_id,
                      json.dumps({"plan_id": p["plan_id"], "evidence_sha256": inc["raw_sha256"],
                                  "canary_probes": verdict["probes"], "criteria": "synthetic probes"}), db.now()))


def _safe_run(db_path, adapter, incident_id, window_seconds, probes_per_window):
    try:
        run_canary(db_path, adapter, incident_id, window_seconds, probes_per_window)
    except Exception as e:  # noqa: BLE001 - fail safe: an errored canary is a failed canary
        conn = db.connect(db_path)
        v = {"status": "CANARY_FAILED", "reason": f"canary_error:{type(e).__name__}", "probes": 0, "err5xx": 0,
             "checkout_ok": 0, "windows": 0}
        with db.tx(conn):
            conn.execute("UPDATE canary SET status='CANARY_FAILED', verdict_json=? WHERE incident_id=?",
                         (json.dumps(v), incident_id))
            conn.execute("UPDATE incidents SET state='CANARY_FAILED' WHERE incident_id=?", (incident_id,))
        conn.close()


def start_background(db_path, adapter, incident_id, window_seconds, probes_per_window):
    t = threading.Thread(target=_safe_run, args=(db_path, adapter, incident_id, window_seconds, probes_per_window),
                         daemon=True, name=f"canary-{incident_id}")
    t.start()
    return t
