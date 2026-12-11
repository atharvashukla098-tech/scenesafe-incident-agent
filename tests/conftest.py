import threading

import pytest

from scenesafe import approval_cli, config, db, gate2, keys, pipeline
from scenesafe.act_core import ActCore
from scenesafe.adapters import HttpTargetAdapter
from target_shop import generator, server as shop, waf

ADMIN = "test-admin-token"
READ = "test-read-token"


class Env:
    def __init__(self, tmp, monkeypatch):
        self.tmp = tmp
        for k, v in {
            "INCIDENTS_DIR": tmp / "incidents", "VAULT_DIR": tmp / "vault", "CHECKPOINT_DIR": tmp / "checkpoints",
            "SCENESAFE_DB_PATH": tmp / "scenesafe.db", "VAULT_SIGNING_KEY_PATH": tmp / "k/vault.key",
            "VAULT_PUBLIC_KEY_PATH": tmp / "k/vault.pub", "ACTION_SIGNING_KEY_PATH": tmp / "k/action.key",
            "ACTION_PUBLIC_KEY_PATH": tmp / "k/action.pub", "APPROVERS": "op1,op2",
        }.items():
            monkeypatch.setenv(k, str(v))
        for n in ("vault", "action"):
            seed = keys.generate_seed()
            keys.write_secret(tmp / f"k/{n}.key", seed)
            keys.write_public(tmp / f"k/{n}.pub", keys.public_from_seed(seed))
        self.action_seed = keys.read_hex(tmp / "k/action.key")
        self.action_pub = keys.read_hex(tmp / "k/action.pub")
        self.waf = waf.serve(ADMIN, 0, READ)
        self.waf_url = f"http://127.0.0.1:{self.waf.server_address[1]}"
        self.shop = shop.serve(generator.target_state_for("S1"), ADMIN, 0, self.waf_url, READ)
        for s in (self.waf, self.shop):
            threading.Thread(target=s.serve_forever, daemon=True).start()
        self.shop_url = f"http://127.0.0.1:{self.shop.server_address[1]}"
        self.adapter = HttpTargetAdapter(self.shop_url, self.waf_url, ADMIN, timeout=3)
        self.read_adapter = HttpTargetAdapter(self.shop_url, self.waf_url, READ, timeout=3)
        self.conn = db.init(config.db_path())
        self.core = ActCore(config.db_path(), self.adapter, self.action_pub, pipeline.verify,
                            canary_window_seconds=0.15, canary_probes=20, auto_canary=False)

    def close(self):
        for s in (self.waf, self.shop):
            s.shutdown()
            s.server_close()
        self.conn.close()

    def load(self, scenario, seed=1, n_users=160):
        iid = generator.write_incident(config.incidents_dir(), scenario, seed, n_users)
        self.manifest = pipeline.run_ingest(iid)
        self.shop.shop.s = generator.target_state_for(scenario)
        self.shop.shop.mutations = 0
        self.waf.waf.rules.clear()
        analysis, plans = pipeline.analyze_incident(self.conn, iid, self.read_adapter)
        return iid, analysis, plans

    def approve(self, plan_id, approver="op1", now=None, ttl=300):
        p = self.conn.execute("SELECT plan_hash FROM plans WHERE plan_id=?", (plan_id,)).fetchone()
        return approval_cli.approve(self.conn, plan_id, approver, p["plan_hash"][:8], self.action_seed, self.read_adapter,
                                    pipeline.verify, ["op1", "op2"], now=now, ttl=ttl)

    def execute(self, plan_id, receipt_id, caller="executor", **over):
        p = self.conn.execute("SELECT action_type, plan_hash FROM plans WHERE plan_id=?", (plan_id,)).fetchone()
        token = over.get("gate2_approval")
        if token is None:
            try:
                token = self.gate2(plan_id, receipt_id)
            except gate2.Gate2Error:
                token = None  # Preserve the Gate 1 failure under test; a real operator cannot mint this token.
        return self.core.execute_plan(plan_id, receipt_id, over.get("action_type", p["action_type"]),
                                      over.get("plan_hash8", p["plan_hash"][:8]), caller, token)

    def gate2(self, plan_id, receipt_id, approver="op1", now=None, ttl=60):
        p = self.conn.execute("SELECT * FROM plans WHERE plan_id=?", (plan_id,)).fetchone()
        row = self.conn.execute("SELECT blob FROM receipts WHERE receipt_id=? AND plan_id=?",
                                (receipt_id, plan_id)).fetchone()
        if p is None or row is None:
            raise gate2.Gate2Error("no_such_gate1_receipt")
        return gate2.issue(p, receipt_id, row["blob"], self.action_pub, self.action_seed, approver,
                           p["plan_hash"][:8], db.now() if now is None else now, ttl=ttl)

    def mutations(self):
        return self.adapter.mutation_count()


@pytest.fixture
def env(tmp_path, monkeypatch):
    e = Env(tmp_path, monkeypatch)
    yield e
    e.close()
