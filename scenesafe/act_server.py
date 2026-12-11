"""scenesafe-act: the only write-capable MCP server. Public action key + bearer verifier only.
Attach it to exactly one agent (the Executor), never to an agent that spawns sub-agents."""
import sys

from . import config, gate2, keys
from .act_core import ActCore
from .adapters import HttpTargetAdapter
from .mcp_http import McpApp, Tool
from .schemas import obj, S

PLAN = S(r"^plan_[a-z0-9_]{3,48}$")
RCPT = S(r"^rcpt_[a-f0-9]{16,32}$")
GATE2_HEADER = gate2.HEADER


def build_act_app(core: ActCore, tokens, port, manifest_path):
    tools = [
        Tool("describe_plan", "Read-only: show a plan's action type, typed args and short hash before executing.",
             obj({"plan_id": PLAN}), lambda a, c: core.describe_plan(a["plan_id"]), True),
        Tool("execute_plan",
             "WRITE. Execute one human-approved ActionPlan. Requires the Gate 1 receipt_id; the server verifies the "
             "Ed25519 receipt and a short-lived, single-use Gate 2 operator capability in the " + GATE2_HEADER +
             " HTTP header, then enforces hard caps and target CAS. Fails closed with 403 otherwise.",
             obj({"plan_id": PLAN, "receipt_id": RCPT,
                  "action_type": S(enum=["rollback_deploy", "block_ip_cidr", "revoke_sessions", "enable_adaptive_rate_limit"]),
                  "plan_hash8": S("^[a-f0-9]{8}$")}),
             lambda a, c, g2: core.execute_plan(a["plan_id"], a["receipt_id"], a["action_type"],
                                                 a["plan_hash8"], c, g2), False,
             request_header=GATE2_HEADER),
        Tool("deny_plan",
             "WRITE (safe direction only). Record that the human denied this plan: sets it to terminal DENIED and "
             "invalidates its receipts. Cannot approve or execute anything.",
             obj({"plan_id": PLAN}), lambda a, c: core.deny_plan(a["plan_id"], c), False),
    ]
    return McpApp("scenesafe-act", tools, tokens, port, manifest_path)


def main():
    config.load_env()
    from . import pipeline
    port = config.get_int("SCENESAFE_ACT_PORT", 8202)
    from . import isolation
    isolation.self_check("act")
    adapter = HttpTargetAdapter(config.target_url(), config.waf_url(), config.get("TARGET_ADMIN_TOKEN", ""))
    pub = keys.read_hex(config.key_path("ACTION_PUBLIC_KEY_PATH"))
    from . import db
    db.init(config.db_path()).close()
    core = ActCore(config.db_path(), adapter, pub, pipeline.verify, ledger_path=str(config.path("ACT_LEDGER_PATH", "data/act_ledger.db")),
                   canary_window_seconds=float(config.get("CANARY_WINDOW_SECONDS", "5")),
                   canary_probes=config.get_int("CANARY_PROBES_PER_WINDOW", 20))
    from .act_core import InstanceLock
    lock = InstanceLock(core.ledger_path)  # noqa: F841 - held for the process lifetime
    try:  # single instance => any EXECUTING action is orphaned by a crash: reconcile all of them now
        print("startup reconcile:", core.reconcile(stuck_after=0, at_startup=True), flush=True)
    except Exception as e:  # noqa: BLE001 - target may not be up yet; actions stay flagged until next reconcile
        print(f"startup reconcile deferred: {type(e).__name__}", file=sys.stderr, flush=True)
    keeper = db.connect(config.db_path())  # held open so -wal/-shm persist for read-only readers in other accounts
    keeper.execute("SELECT 1").fetchone()
    app = build_act_app(core, {config.get("SCENESAFE_ACT_TOKEN", ""): "executor"}, port,
                        config.ROOT / "manifests" / "catalog_act.sha256")
    if not app.catalog_ok():
        print("catalog manifest mismatch; refusing tools until scripts/update_manifest.py is reviewed and run", file=sys.stderr)
    srv = app.serve()
    print(f"scenesafe-act on 127.0.0.1:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
