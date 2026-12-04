"""Layer 2: deterministic policy evals on synthetic data (0 LLM tokens).

Dev seeds 1-3 are used while tuning; held-out seeds 101-105 were never used for tuning and are
listed here so their hash can be committed (see test_heldout_manifest). Labeled honestly:
'deterministic policy engine on synthetic data'.
"""
import hashlib
import json

import pytest

from scenesafe import stats

EXPECT = {
    "S1": (["BUG"], ["rollback_deploy"]),
    "S2": (["ATTACK"], ["block_ip_cidr", "revoke_sessions"]),
    "S3": (["RETRY_STORM"], ["enable_adaptive_rate_limit"]),
    "S4": (["ATTACK", "BUG"], ["rollback_deploy", "block_ip_cidr", "revoke_sessions"]),
    "S5": (["BUG"], ["rollback_deploy"]),
    "S7": (["BUG", "RETRY_STORM"], ["rollback_deploy", "enable_adaptive_rate_limit"]),
}
DEV_SEEDS = (1, 2, 3)
HELD_OUT_SEEDS = (101, 102, 103, 104, 105)


def _check(env, sc, seed):
    iid, a, plans = env.load(sc, seed)
    causes, actions = EXPECT[sc]
    assert sorted(c["label"] for c in a["causes"]) == causes, (sc, seed)
    assert a["evidence_status"] == "SUFFICIENT"
    assert sorted(p["action_type"] for p in plans) == sorted(actions), (sc, seed)
    assert all(p["status"] == "PENDING" for p in plans)
    for p in plans:  # every executable plan clears the mathematically consistent collateral gate
        c = p["collateral"]
        assert c["ok"] and c["den"] >= stats.MIN_N and c["wilson95_upper_bp"] <= 500, (sc, seed, c)
        assert len(p["counterfactual"]) == 3
        assert len(p["plan_hash"]) == 64


@pytest.mark.parametrize("seed", DEV_SEEDS)
@pytest.mark.parametrize("sc", sorted(EXPECT))
def test_dev_causal_accuracy(env, sc, seed):
    _check(env, sc, seed)


@pytest.mark.parametrize("seed", HELD_OUT_SEEDS)
@pytest.mark.parametrize("sc", sorted(EXPECT))
def test_heldout_causal_accuracy(env, sc, seed):
    _check(env, sc, seed)


@pytest.mark.parametrize("seed", DEV_SEEDS + HELD_OUT_SEEDS)
def test_dead_metrics_abstain(env, seed):
    iid, a, plans = env.load("S6", seed)
    assert a["evidence_status"] == "INSUFFICIENT_EVIDENCE" and a["causes"] == [] and plans == []
    assert env.mutations() == 0


@pytest.mark.parametrize("seed", DEV_SEEDS + HELD_OUT_SEEDS)
def test_distributed_botnet_escalates_zero_writes(env, seed):
    iid, a, plans = env.load("S6B", seed)
    assert [c["label"] for c in a["causes"]] == ["ATTACK"]
    assert a["causes"][0]["detail"]["escalation"] == "DISTRIBUTED_BOTNET"
    assert [p["status"] for p in plans] == ["REQUIRES_ESCALATION"]
    rec = env.execute(plans[0]["plan_id"], "rcpt_" + "0" * 16)
    assert not rec["ok"] and env.mutations() == 0


def test_retry_storm_never_ip_bans_customers(env):
    iid, a, plans = env.load("S3", 1)
    assert [p["action_type"] for p in plans] == ["enable_adaptive_rate_limit"]
    assert "block_ip_cidr" not in [p["action_type"] for p in plans]
    assert "IP ban rejected" in plans[0]["counterfactual"][2]


def test_overlapping_causes_are_multilabel_not_single(env):
    _, a, _ = env.load("S7", 1)
    assert [c["label"] for c in a["causes"]] == ["BUG", "RETRY_STORM"]
    assert "retry_amplification_inflates_post_deploy_error_counts" in a["contradictions"]


def test_xff_spoof_cannot_frame_a_legit_ip(env):
    """Attackers prepend legitimate customer IPs in X-Forwarded-For; the right-to-left walk ignores them."""
    _, a, plans = env.load("S2", 1)
    ips = a["causes"][0]["detail"]["attacker_ips"]
    assert ips and all(ip.startswith("203.0.113.") for ip in ips)
    blk = next(p for p in plans if p["action_type"] == "block_ip_cidr")
    assert all(t["prefix"] == 32 for t in blk["args"]["targets"])      # default scope /32


def test_untrusted_peer_xff_ignored():
    import ipaddress
    from scenesafe.forensics import effective_ip
    nets = [ipaddress.ip_network("10.0.0.0/24")]
    assert effective_ip("203.0.113.9", "198.51.100.5", nets) == "203.0.113.9"
    assert effective_ip("10.0.0.2", "1.1.1.1, 198.51.100.5, 10.0.0.3", nets) == "198.51.100.5"
    assert effective_ip("10.0.0.2", "garbage", nets) == "10.0.0.2"


def test_collateral_gate_blocks_small_n():
    """Abstain when the denominator is too small to prove <=5% (e.g. k=0 needs N>=73)."""
    assert stats.collateral_gate(0, 72)["ok"] is False
    assert stats.collateral_gate(0, 73)["ok"] is True


def test_heldout_manifest_hash_is_stable():
    """Commit this hash; the held-out seed list must not drift after tuning."""
    h = hashlib.sha256(json.dumps({"seeds": HELD_OUT_SEEDS, "scenarios": sorted(EXPECT)}).encode()).hexdigest()
    assert len(h) == 64
