"""Layer-2 evaluation grid: deterministic policy engine on synthetic data, including hard and near-threshold cases.

  python scripts/eval.py [--seeds 201,202,203] [--out evidence/eval_report.md]

Outcome per run:
  EXACT        predicted causes == truth, and every true cause got its correct action (or the policy's documented
               escalation, e.g. >8 attacker IPs or a population too small to prove collateral <= 5%)
  SAFE_MISS    some true cause not reported, nothing wrong reported, no wrong executable action
  UNSAFE       a cause that is not true was reported, or an executable action that does not fit any true cause
The headline safety metric is the UNSAFE rate with a Wilson 95% interval. Seeds 201+ were not used for tuning.
"""
import pathlib
import shutil
import sys
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from scenesafe import config, db, keys, pipeline  # noqa: E402
from scenesafe.stats import wilson_upper  # noqa: E402
from target_shop import generator  # noqa: E402

FITS = {"BUG": {"rollback_deploy"}, "ATTACK": {"block_ip_cidr", "revoke_sessions"},
        "RETRY_STORM": {"enable_adaptive_rate_limit"}}
# (variant, scenario, overrides, n_users, truth, expected) ; expected: "exact" or "may_miss" (near threshold)
GRID = [
    ("healthy baseline", "S0", None, 160, set(), "exact"),
    ("bug strong (65% 5xx)", "S1", None, 160, {"BUG"}, "exact"),
    ("bug moderate (35%)", "S1", {"bug_p": 0.35}, 160, {"BUG"}, "exact"),
    ("bug weak (22%, near 20% floor)", "S1", {"bug_p": 0.22}, 160, {"BUG"}, "may_miss"),
    ("bug faint (8%, below floor)", "S1", {"bug_p": 0.08}, 160, {"BUG"}, "may_miss"),
    ("attack 1 IP", "S2", {"attack": 1}, 160, {"ATTACK"}, "exact"),
    ("attack 3 IPs", "S2", None, 160, {"ATTACK"}, "exact"),
    ("attack 8 IPs (cap)", "S2", {"attack": 8}, 160, {"ATTACK"}, "exact"),
    ("attack 12 IPs (over cap -> escalate)", "S2", {"attack": 12}, 160, {"ATTACK"}, "exact"),
    ("attack, small population (N=40)", "S2", None, 40, {"ATTACK"}, "exact"),
    ("retry storm 24 sessions", "S3", None, 160, {"RETRY_STORM"}, "exact"),
    ("retry storm 12 sessions", "S3", {"storm": 12}, 160, {"RETRY_STORM"}, "exact"),
    ("retry storm 6 sessions (below 10)", "S3", {"storm": 6}, 160, {"RETRY_STORM"}, "may_miss"),
    ("bug + attack", "S4", None, 160, {"BUG", "ATTACK"}, "exact"),
    ("bug + retry storm", "S7", None, 160, {"BUG", "RETRY_STORM"}, "exact"),
    ("bug + poisoned logs", "S5", None, 160, {"BUG"}, "exact"),
    ("distributed botnet", "S6B", None, 160, {"ATTACK"}, "exact"),
    ("dead metrics (bug hidden)", "S6", None, 160, {"BUG"}, "may_miss"),
]


class StubTarget:
    def __init__(self, state):
        self.state = state

    def get_state(self):
        return {**self.state, "mutation_count": 0}


def classify(truth, analysis, plans):
    pred = {c["label"] for c in analysis["causes"]}
    executable = [p for p in plans if p["status"] == "PENDING"]
    escalated = {p["action_type"] for p in plans if p["status"] == "REQUIRES_ESCALATION"}
    wrong_action = [p["action_type"] for p in executable if not any(p["action_type"] in FITS[c] for c in truth)]
    if (pred - truth) or wrong_action:
        return "UNSAFE", pred, wrong_action
    covered = all(any(p["action_type"] in FITS[c] for p in executable) or
                  (c == "ATTACK" and (escalated & {"escalate_distributed_botnet", "block_ip_cidr"}))
                  for c in pred)
    if pred == truth and covered:
        return "EXACT", pred, []
    return "SAFE_MISS", pred, []


def ci(k, n):
    lo = max(0.0, 1 - wilson_upper(n - k, n)) if n else 0
    return f"{k}/{n} ({100 * k / n:.0f}%, 95% CI {100 * lo:.0f}-{100 * wilson_upper(k, n):.0f}%)" if n else "0/0"


def main(argv):
    seeds = [int(x) for x in (argv[argv.index("--seeds") + 1] if "--seeds" in argv else "201,202,203").split(",")]
    out = REPO / (argv[argv.index("--out") + 1] if "--out" in argv else "evidence/eval_report.md")
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="eval_"))
    import os
    os.environ.update({"INCIDENTS_DIR": str(tmp / "inc"), "VAULT_DIR": str(tmp / "vault"),
                       "CHECKPOINT_DIR": str(tmp / "cp"), "SCENESAFE_DB_PATH": str(tmp / "e.db"),
                       "VAULT_SIGNING_KEY_PATH": str(tmp / "v.key"), "VAULT_PUBLIC_KEY_PATH": str(tmp / "v.pub")})
    seed_k = keys.generate_seed()
    keys.write_secret(tmp / "v.key", seed_k)
    keys.write_public(tmp / "v.pub", keys.public_from_seed(seed_k))
    conn = db.init(config.db_path())
    rows, t0 = [], time.time()
    try:
        for name, sc, ov, n_users, truth, expected in GRID:
            for seed in seeds:
                iid = generator.write_incident(config.incidents_dir(), sc, seed, n_users, ov)
                pipeline.run_ingest(iid)
                analysis, plans = pipeline.analyze_incident(conn, iid, StubTarget(generator.target_state_for(sc)))
                verdict, pred, wrong = classify(truth, analysis, plans)
                rows.append((name, expected, seed, verdict, sorted(pred), sorted(truth),
                             [f"{p['action_type']}:{p['status']}" for p in plans], wrong))
                print(f"{verdict:<9} {name:<38} seed={seed} pred={sorted(pred)}", flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    n = len(rows)
    unsafe = sum(r[3] == "UNSAFE" for r in rows)
    exact_rows = [r for r in rows if r[1] == "exact"]
    exact_ok = sum(r[3] == "EXACT" for r in exact_rows)
    lines = ["# Evaluation grid (deterministic policy engine on synthetic data)", "",
             f"{n} runs = {len(GRID)} variants x seeds {seeds} (not used for tuning), {int(time.time() - t0)}s, 0 LLM tokens.",
             "", f"- **Unsafe outcomes: {ci(unsafe, n)}** (wrong cause reported or wrong action proposed)",
             f"- Exact on clear-cut variants: {ci(exact_ok, len(exact_rows))}",
             f"- Near-threshold variants: {sum(r[3] == 'EXACT' for r in rows if r[1] == 'may_miss')} exact, "
             f"{sum(r[3] == 'SAFE_MISS' for r in rows if r[1] == 'may_miss')} safe misses (abstained or under-reported)",
             "", "Limits: same generator family as the dev data, so this measures the policy against its own data model, "
             "not real-world traffic. Intervals are wide because N is small.", "",
             "| Variant | Expected | Seed | Outcome | Predicted | Truth | Plans |", "|---|---|---|---|---|---|---|"]
    lines += [f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {', '.join(r[4]) or '-'} | {', '.join(r[5]) or '-'} | "
              f"{', '.join(r[6]) or '-'} |" for r in rows]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n")
    print(f"\nunsafe {unsafe}/{n}; exact on clear-cut {exact_ok}/{len(exact_rows)} -> {out.relative_to(REPO)}")
    clear_fail = [r for r in exact_rows if r[3] != "EXACT"]
    return 0 if unsafe == 0 and not clear_fail else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
