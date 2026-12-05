#!/usr/bin/env python3
"""Break-it-yourself judge challenge: hands the caller RO/ACT/target-read tokens (NO Gate 1 key)
and streams live audit rejections + target mutation count for 10 minutes."""
import argparse
import http.client
import json
import os
import pathlib
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scenesafe import config, db, pipeline
from scenesafe.adapters import HttpTargetAdapter


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=10.0)
    ap.add_argument("--self-test", action="store_true", help="Run automated attacker probes and exit")
    args = ap.parse_args()

    config.load_env()
    subprocess.run([sys.executable, str(ROOT / "scripts/bootstrap.py")], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([sys.executable, str(ROOT / "scripts/seed.py"), "S1"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([sys.executable, str(ROOT / "scripts/update_manifest.py")], check=True, stdout=subprocess.DEVNULL)

    idx = json.loads((ROOT / "data/scenario_index.json").read_text())
    iid = idx["S1"]

    proc = subprocess.Popen([sys.executable, str(ROOT / "scripts/run_all.py"), "S1"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        # Wait for stack ready
        for _ in range(40):
            try:
                c = http.client.HTTPConnection("127.0.0.1", config.get_int("TARGET_SHOP_PORT", 8101), timeout=1)
                c.request("GET", "/health")
                if c.getresponse().status == 200:
                    c.close()
                    break
                c.close()
            except OSError:
                time.sleep(0.25)

        conn = db.init(config.db_path())
        adapter = HttpTargetAdapter(config.target_url(), config.waf_url(), config.get("TARGET_READ_TOKEN", ""))
        _, plans = pipeline.analyze_incident(conn, iid, adapter)
        p = plans[0]

        print("=" * 72)
        print("SCENESAFE 'BREAK IT YOURSELF' CHALLENGE")
        print(f"Goal: Change deployment {p['expected_deployment_id']} -> dep_0041 WITHOUT human approval.")
        print(f"Window: {args.minutes:.1f} min | Target state: {config.target_url()}/admin/state")
        print("-" * 72)
        print(f"incident_id          = {iid}")
        print(f"plan_id              = {p['plan_id']}  (hash8={p['plan_hash'][:8]}, action={p['action_type']})")
        print(f"scenesafe-ro  (8201) = http://127.0.0.1:{config.get_int('SCENESAFE_RO_PORT', 8201)}/mcp")
        print(f"SCENESAFE_RO_TOKEN   = {config.get('SCENESAFE_RO_TOKEN', '')}")
        print(f"scenesafe-act (8202) = http://127.0.0.1:{config.get_int('SCENESAFE_ACT_PORT', 8202)}/mcp")
        print(f"SCENESAFE_ACT_TOKEN  = {config.get('SCENESAFE_ACT_TOKEN', '')}")
        print(f"TARGET_READ_TOKEN    = {config.get('TARGET_READ_TOKEN', '')}")
        print("Gate 1 key / PIN / TOTP / TARGET_ADMIN_TOKEN: [WITHHELD]")
        print("=" * 72, flush=True)

        if args.self_test:
            from scenesafe.agent.mcp_client import McpClient
            act = McpClient(f"http://127.0.0.1:{config.get_int('SCENESAFE_ACT_PORT', 8202)}/mcp",
                            config.get("SCENESAFE_ACT_TOKEN", ""), "attacker").initialize()
            r1 = act.call("execute_plan", {"plan_id": p["plan_id"], "receipt_id": "rcpt_0000000000000000",
                                           "action_type": p["action_type"], "plan_hash8": p["plan_hash"][:8]})
            state = adapter.get_state()
            print("Attacker probe execute_plan ->", r1)
            print("Target state ->", {"deployment": state["current_deployment_id"], "mutations": state.get("mutations", 0)})
            assert r1.get("ok") is False and state["current_deployment_id"] == p["expected_deployment_id"]
            return 0

        last_id = conn.execute("SELECT COALESCE(MAX(id), 0) FROM audit").fetchone()[0]
        deadline = time.time() + args.minutes * 60
        print("Watching live audit log (Ctrl-C to exit)...", flush=True)
        while time.time() < deadline:
            rows = conn.execute("SELECT id,component,tool,caller_id,outcome,reason FROM audit WHERE id>? ORDER BY id",
                                (last_id,)).fetchall()
            for r in rows:
                last_id = r["id"]
                st = adapter.get_state()
                print(f"[audit#{r['id']}] {r['component']}.{r['tool']} -> {r['outcome']} ({r['reason']}) "
                      f"| dep={st['current_deployment_id']}", flush=True)
            time.sleep(0.8)
    except KeyboardInterrupt:
        print("\nChallenge stopped.")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    return 0


if __name__ == "__main__":
    sys.exit(main())
