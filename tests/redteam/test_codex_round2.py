"""Regressions for Codex red-team round 2. Synthetic data only."""
import os

from scenesafe import config, forensics, operator_auth
from scenesafe.ingest import load_derived


def _attack_records(env):
    iid, analysis, _ = env.load("S4", 1)
    recs = load_derived(config.vault_dir(), iid)
    attack = next(c for c in analysis["causes"] if c["label"] == "ATTACK")
    return recs, attack["detail"]["attacker_ips"][0]


def test_session_on_shared_ip_before_failure_burst_is_not_compromised(env):
    """Codex #1: one successful login, THEN a 35-failure burst from the same (NAT) IP."""
    recs, ip = _attack_records(env)
    forensics.analyze(recs, config.trusted_proxies())          # sets eff_ip on each record
    first = min((r for r in recs if r["kind"] == "auth" and not r["ok"] and r["eff_ip"] == ip), key=lambda r: r["ts"])
    recs.append({"kind": "auth", "ts": first["ts"] - 30, "peer_ip": first["peer_ip"], "xff": first.get("xff"), "user_id": "u_nat_customer", "ok": True,
                 "session_id": "s_nat_customer", "_line": 999999})
    analysis, ctx = forensics.analyze(recs, config.trusted_proxies())
    att = next(c for c in analysis["causes"] if c["label"] == "ATTACK")
    assert "s_nat_customer" not in ctx["attack"]["compromised_sessions"]
    assert "s_nat_customer" in ctx["legit"], "pre-burst session must count as a legitimate customer"
    assert att["detail"]["compromised_sessions"] == len(ctx["attack"]["compromised_sessions"])


def test_revoke_plan_collateral_is_computed_not_assumed(env):
    _, _, plans = env.load("S4", 1)
    rv = [p for p in plans if p["action_type"] == "revoke_sessions"]
    assert rv, "S4 must still produce a revoke plan"
    row = env.conn.execute("SELECT collateral_json FROM plans WHERE action_type='revoke_sessions'").fetchone()
    if row:
        import json
        col = json.loads(row[0])
        assert col["den"] >= 20 and col["num"] == 0 and col["ok"] is True


def test_operator_store_tmp_hardlink_cannot_be_clobbered(tmp_path, monkeypatch):
    """Codex #2: planted hardlink/symlink at the old predictable .tmp path must never be written."""
    monkeypatch.setenv("OPERATORS_FILE", str(tmp_path / "operators.json"))
    victim = tmp_path / "victim.txt"
    victim.write_text("sentinel")
    os.link(victim, tmp_path / "operators.tmp")
    try:
        os.symlink(victim, tmp_path / "operators.json.tmp")
    except OSError:
        pass
    operator_auth.enroll("op_x", "long-enough-test-pin")
    assert victim.read_text() == "sentinel"
    assert not list(tmp_path.glob("operators.json.*.tmp")), "temp files must not be left behind"


def test_deploy_history_refuses_tampered_vault(env, tmp_path):
    """Codex #3: deploy_history must verify the vault itself, not trust the prompt to call verify first."""
    from scenesafe import pipeline
    from scenesafe.ro_server import build_ro_app
    iid, _, _ = env.load("S1", 1)
    app = build_ro_app(config.db_path(), pipeline.verify, config.vault_dir(), {"t": "commander"}, 0,
                       tmp_path / "none.sha256")
    fn = app.tools["get_deploy_history"].fn
    assert fn({"incident_id": iid}, "commander")["ok"] is True
    p = config.vault_dir() / iid / "derived.jsonl"
    p.write_text(p.read_text().replace("dep_0041", "dep_9999"))
    out = fn({"incident_id": iid}, "commander")
    assert out["ok"] is False and out["error"] == "evidence_integrity_failed"
    assert "dep_9999" not in str(out)
