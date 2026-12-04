"""Collateral gate (Wilson upper bound) and fresh-window canary evaluation."""
import math

Z95 = 1.959963984540054  # two-sided 95%
MIN_N = 20
MAX_COLLATERAL = 0.05


def wilson_upper(k: int, n: int, z: float = Z95) -> float:
    if n <= 0:
        return 1.0
    p = k / n
    z2 = z * z
    return (p + z2 / (2 * n) + z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))) / (1 + z2 / n)


def collateral_gate(k: int, n: int) -> dict:
    """Pass only if N >= 20 AND Wilson 95% upper bound of impacted/total <= 5%."""
    upper = wilson_upper(k, n)
    ok = n >= MIN_N and upper <= MAX_COLLATERAL
    return {
        "ok": ok, "num": k, "den": n,
        "wilson95_upper_bp": int(math.ceil(upper * 10000 - 1e-9)),
        "max_bp": 500, "min_n": MIN_N,
    }


def min_n_for_zero_impact() -> int:
    n = MIN_N
    while wilson_upper(0, n) > MAX_COLLATERAL:
        n += 1
    return n


# ---- canary -------------------------------------------------------------------------------
CANARY_MIN_WINDOWS = 6
CANARY_MIN_PER_WINDOW = 10
CANARY_MIN_TOTAL = 100
CANARY_TIMEOUT_S = 120


def p95(values):
    if not values:
        return 0
    s = sorted(values)
    return s[min(len(s) - 1, math.ceil(0.95 * len(s)) - 1)]


def evaluate_canary(windows, window_seconds, now, started_at):
    """windows: dicts {idx,ts,n,err5xx,checkout_ok,latencies}. Synthetic-probe criteria only.

    PASS: >= 6 consecutive fresh windows, each >= 10 probes, >= 100 aggregate probes,
          5xx <= 1%, checkout_ok >= 98%, p95 <= 800ms over the aggregate set.
    FAIL: thresholds violated on a qualifying set, timeout (120s), or stale (> 2 intervals).
    """
    ws = sorted(windows, key=lambda w: w["idx"])
    run = []
    for w in reversed(ws):
        if w["n"] < CANARY_MIN_PER_WINDOW:
            break
        if run and run[-1]["idx"] - w["idx"] != 1:
            break
        run.append(w)
    run.reverse()
    total = sum(w["n"] for w in run)
    err = sum(w["err5xx"] for w in run)
    ok = sum(w["checkout_ok"] for w in run)
    lat = [x for w in run for x in w["latencies"]]
    p95_ms = p95(lat)
    out = {
        "windows": len(run), "probes": total, "err5xx": err, "checkout_ok": ok, "p95_ms": p95_ms,
        "criteria": "synthetic probes: 5xx<=1%, checkout_ok>=98%, p95<=800ms, >=6 windows, >=100 probes",
    }
    if len(run) >= CANARY_MIN_WINDOWS and total >= CANARY_MIN_TOTAL:
        passed = err * 100 <= total and ok * 100 >= 98 * total and p95_ms <= 800
        out["status"] = "RECOVERED" if passed else "CANARY_FAILED"
        out["reason"] = "criteria met" if passed else "thresholds violated"
        return out
    if now - started_at > CANARY_TIMEOUT_S:
        out.update(status="CANARY_FAILED", reason="timeout")
    elif ws and now - ws[-1]["ts"] > 2 * window_seconds:
        out.update(status="CANARY_FAILED", reason="stale")
    else:
        out.update(status="REMEDIATED_PENDING_CANARY", reason="collecting")
    return out
