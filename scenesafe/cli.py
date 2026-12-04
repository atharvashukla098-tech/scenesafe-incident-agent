"""Operator/policy-service CLI (run outside the LLM).
  python -m scenesafe.cli verify INC     verify_vault: signature, hashes, chain, external checkpoint
  python -m scenesafe.cli analyze INC    deterministic analysis + PENDING ActionPlans
  python -m scenesafe.cli report INC     deterministic executive report (markdown)
"""
import json
import sys

from . import config, db, keys, pipeline, report
from .adapters import HttpTargetAdapter


def main(argv=None):
    config.load_env()
    argv = argv if argv is not None else sys.argv[1:]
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
        adapter = HttpTargetAdapter(config.target_url(), config.waf_url(), config.get("TARGET_ADMIN_TOKEN", ""))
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
