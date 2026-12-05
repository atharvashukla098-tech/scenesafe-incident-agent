"""Operator/policy-service CLI (run outside the LLM).
  python -m scenesafe.cli verify INC          verify_vault: signature, hashes, chain, external checkpoint
  python -m scenesafe.cli analyze INC         deterministic analysis + PENDING ActionPlans
  python -m scenesafe.cli report INC          deterministic executive report (markdown)
  python -m scenesafe.cli trace INC [OUT]     static HTML decision trace generated from scenesafe.db
  python -m scenesafe.cli reconcile           resolve stuck actions against real target state
  python -m scenesafe.cli backup PATH         consistent online copy of scenesafe.db (SQLite backup API)
  python -m scenesafe.cli check [--audit]     PRAGMA integrity_check + optional audit hash-chain check
"""
import json
import pathlib
import sys

from . import config, db, keys, pipeline, report, trace
from .adapters import from_env


def main(argv=None):
    config.load_env()
    argv = argv if argv is not None else sys.argv[1:]
    if argv and argv[0] in ("reconcile", "check") and len(argv) in (1, 2) or argv and argv[0] == "backup" and len(argv) == 2:
        conn = db.init(config.db_path())
        if argv[0] == "check":
            ok = db.integrity_ok(conn)
            if len(argv) == 2 and argv[1] == "--audit":
                aok, count, err = db.verify_audit_chain(conn)
                print(f"scenesafe.db integrity={'OK' if ok else 'FAIL'} audit_chain={'OK' if aok else 'TAMPERED'} rows={count}"
                      + (f" err={err}" if err else ""))
                return 0 if (ok and aok) else 1
            if len(argv) == 2:
                print(__doc__)
                return 2
            print("scenesafe.db integrity OK" if ok else "scenesafe.db INTEGRITY PROBLEM")
            return 0 if ok else 1
        if argv[0] == "backup":
            db.backup(conn, argv[1])
            print(f"backup written to {argv[1]}")
            return 0
        from .act_core import ActCore
        adapter = from_env()   # read-only: reconcile only observes, never writes
        core = ActCore(config.db_path(), adapter, b"\0" * 32, pipeline.verify, auto_canary=False)
        print(json.dumps(core.reconcile(stuck_after=0, start_canary=False), indent=2))
        return 0
    if argv and argv[0] == "trace" and len(argv) in (2, 3):
        conn = db.init(config.db_path())
        out_path = pathlib.Path(argv[2]) if len(argv) == 3 else config.ROOT / "evidence" / f"trace_{argv[1]}.html"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(trace.render_html(conn, argv[1], config.vault_dir()), encoding="utf-8")
        print(f"decision trace written to {out_path}")
        return 0
    if len(argv) != 2 or argv[0] not in ("verify", "analyze", "report"):
        print(__doc__)
        return 2
    cmd, iid = argv
    if cmd == "verify":
        v = pipeline.verify(iid)
        print(f"vault public key kid={keys.fingerprint(pipeline.vault_pub())}")
        for k, c in v["checks"].items():
            print(f"  {'OK  ' if c['ok'] else 'FAIL'} {k} {c['detail']}")
        print(f"chain head (publish this anchor outside the host): {v.get('chain_head')}")
        print("VERIFIED" if v["ok"] else "INTEGRITY FAILURE: remediation disabled")
        return 0 if v["ok"] else 1
    conn = db.init(config.db_path())
    if cmd == "analyze":
        adapter = from_env()
        analysis, plans = pipeline.analyze_incident(conn, iid, adapter)
        print(json.dumps({"incident_id": iid, "evidence_status": analysis["evidence_status"],
                          "causes": [c["label"] for c in analysis["causes"]],
                          "plans": [{"plan_id": p["plan_id"], "action": p["action_type"], "status": p["status"],
                                     "hash8": p["plan_hash"][:8]} for p in plans]}, indent=2))
        return 0
    print(report.to_markdown(report.build(conn, iid)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
