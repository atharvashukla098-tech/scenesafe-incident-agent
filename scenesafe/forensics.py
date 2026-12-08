"""Deterministic forensic analysis over sanitized records. Never reads free-text `msg` fields,
so injected log content cannot influence a decision (record-level flags are integrity warnings only).
"""
import ipaddress
from collections import defaultdict

BURST_FAILS = 10          # failed auths per effective IP that mark a failure burst
ATTACK_MIN_FAILS = 30
ATTACK_MAX_IPS = 8        # beyond this the attack is treated as distributed
DISTRIB_MIN_IPS = 100
DISTRIB_MIN_FAILS = 500
STORM_MIN_REPEATS = 5
STORM_MIN_SESSIONS = 10
BUG_MIN_N = 50
BUG_MAX_PRE_PCT = 2
BUG_MIN_POST_PCT = 20
BUG_MIN_SPREAD = 20
MIN_HTTP = 500
MIN_METRIC_COVERAGE_PCT = 80
LIMIT_PER_MIN = 6


def _is_err(r):
    return r["status"] >= 500 or r["status"] == 0


def effective_ip(peer, xff, trusted_nets):
    """Right-to-left X-Forwarded-For walk; XFF is ignored unless the direct peer is a trusted proxy."""
    def trusted(ip):
        a = ipaddress.ip_address(ip)
        return any(a in n for n in trusted_nets)
    if not peer or not trusted(peer) or not xff:
        return peer
    for part in reversed([p.strip() for p in xff.split(",")]):
        try:
            if not trusted(part):
                return str(ipaddress.ip_address(part))
        except ValueError:
            return peer  # malformed hop: do not trust the header at all
    return peer


def analyze(records, trusted_proxies):
    nets = [ipaddress.ip_network(x, strict=False) for x in trusted_proxies]
    for r in records:
        if r["kind"] in ("http", "auth"):
            r["eff_ip"] = effective_ip(r["peer_ip"], r.get("xff"), nets)
    http = [r for r in records if r["kind"] == "http"]
    auth = [r for r in records if r["kind"] == "auth"]
    deploys = [r for r in records if r["kind"] == "deploy"]
    metrics = [r for r in records if r["kind"] == "metric"]
    t_min = min((r["ts"] for r in http + auth), default=0)
    t_max = max((r["ts"] for r in http + auth), default=0)

    expected_windows = max(1, (t_max - t_min) // 10)
    # only metric buckets INSIDE the http/auth incident window count; metrics from another period prove nothing
    in_window = {m["ts"] // 10 for m in metrics if t_min <= m["ts"] <= t_max}
    coverage_pct = min(100, len(in_window) * 100 // expected_windows) if (http or auth) else 0
    evidence_ok = coverage_pct >= MIN_METRIC_COVERAGE_PCT and len(http) >= MIN_HTTP
    contradictions, causes = [], []

    # ---- failure bursts / legitimate sessions ------------------------------------------
    fails, oks = defaultdict(int), defaultdict(int)
    fail_lines = defaultdict(list)
    for a in auth:
        (oks if a["ok"] else fails)[a["eff_ip"]] += 1
        if not a["ok"]:
            fail_lines[a["eff_ip"]].append(a["_line"])
    burst_ips = {ip for ip, n in fails.items() if n >= BURST_FAILS}
    first_fail = {}
    for a in auth:
        if not a["ok"]:
            first_fail[a["eff_ip"]] = min(a["ts"], first_fail.get(a["eff_ip"], a["ts"]))
    # A session is judged by its own first login, not by its IP alone: a login on a shared IP (NAT) that happened
    # before that IP's first failure is a legitimate customer, never a compromise suspect.
    good_sessions = {}
    for a in sorted((x for x in auth if x["ok"] and x.get("session_id")), key=lambda x: (x["ts"], x["_line"])):
        good_sessions.setdefault(a["session_id"], (a["eff_ip"], a["ts"]))
    legit = {s: ip for s, (ip, ts) in good_sessions.items()
             if ip not in burst_ips or ts < first_fail.get(ip, float("inf"))}
    per_min = defaultdict(lambda: defaultdict(int))
    for h in http:
        if h.get("session_id") in legit:
            per_min[h["session_id"]][(h["route"], h["ts"] // 60)] += 1

    # ---- BUG ---------------------------------------------------------------------------
    bug = None
    if evidence_ok and deploys and http:
        d = max(deploys, key=lambda x: x["ts"])
        if d["ts"] >= t_min + 120:
            for route in sorted({h["route"] for h in http}):
                pre = [h for h in http if h["route"] == route and d["ts"] - 300 <= h["ts"] < d["ts"]]
                post = [h for h in http if h["route"] == route and h["ts"] >= d["ts"]]
                if len(pre) < BUG_MIN_N or len(post) < BUG_MIN_N:
                    continue
                pre_pct = sum(map(_is_err, pre)) * 100 // len(pre)
                errs = [h for h in post if _is_err(h)]
                post_pct = len(errs) * 100 // len(post)
                on_dep = sum(1 for h in errs if h.get("deployment_id") == d["deployment_id"])
                spread_s = len({h["session_id"] for h in errs if h.get("session_id")})
                spread_ip = len({h["eff_ip"] for h in errs})
                if (pre_pct <= BUG_MAX_PRE_PCT and post_pct >= BUG_MIN_POST_PCT and errs
                        and on_dep * 100 >= 90 * len(errs) and spread_s >= BUG_MIN_SPREAD
                        and spread_ip >= BUG_MIN_SPREAD):
                    bug = {"deploy": d, "route": route, "pre_pct": pre_pct, "post_pct": post_pct,
                           "pre_n": len(pre), "post_n": len(post), "err_n": len(errs),
                           "err_sessions": spread_s, "err_ips": spread_ip,
                           "err_ip_set": sorted({h["eff_ip"] for h in errs}),
                           "evidence_ids": [f"L{d['_line']}"] + [f"L{h['_line']}" for h in errs[:5]]}
                    break
        elif deploys:
            contradictions.append("deploy_outside_incident_window_or_no_healthy_baseline")
    if bug:
        causes.append({"label": "BUG", "evidence_ids": bug["evidence_ids"],
                       "detail": {k: bug[k] for k in ("route", "pre_pct", "post_pct", "pre_n", "post_n", "err_sessions", "err_ips")}
                       | {"deployment_id": bug["deploy"]["deployment_id"]}})

    # ---- ATTACK ------------------------------------------------------------------------
    attack, escalation = None, None
    if evidence_ok or auth:
        attackers = sorted((ip for ip, n in fails.items() if n >= ATTACK_MIN_FAILS and n >= 5 * max(1, oks.get(ip, 0))))
        distrib_ips = [ip for ip, n in fails.items() if n >= 2]
        total_fails = sum(fails.values())
        if len(attackers) > ATTACK_MAX_IPS or (not attackers and len(distrib_ips) >= DISTRIB_MIN_IPS
                                              and total_fails >= DISTRIB_MIN_FAILS):
            escalation = "DISTRIBUTED_BOTNET"
            causes.append({"label": "ATTACK", "evidence_ids": [f"L{fail_lines[ip][0]}" for ip in sorted(distrib_ips)[:5]],
                           "detail": {"distributed_ips": len(distrib_ips), "failed_auth": total_fails,
                                      "escalation": escalation}})
        elif attackers:
            # compromised = session first created from an attacker IP at/after that IP's failure burst began
            comp = sorted(s for s, (ip, ts) in good_sessions.items()
                          if ip in attackers and ts >= first_fail[ip] and s not in legit)
            attack = {"ips": attackers, "fails": {ip: fails[ip] for ip in attackers},
                      "total_fails": total_fails, "compromised_sessions": comp,
                      "evidence_ids": [f"L{fail_lines[ip][0]}" for ip in attackers]}
            causes.append({"label": "ATTACK", "evidence_ids": attack["evidence_ids"],
                           "detail": {"attacker_ips": attackers, "failed_auth": {ip: fails[ip] for ip in attackers},
                                      "compromised_sessions": len(comp)}})

    # ---- RETRY_STORM -------------------------------------------------------------------
    storm = None
    groups = defaultdict(list)
    for h in http:
        if h.get("idem_key") and h.get("session_id") in legit and (_is_err(h) or h["status"] == 429):
            groups[(h["session_id"], h["idem_key"])].append(h)
    stormers = {}
    for (s, _k), hs in groups.items():
        if len(hs) >= STORM_MIN_REPEATS and max(x["ts"] for x in hs) - min(x["ts"] for x in hs) <= 120:
            stormers[s] = hs
    if len(stormers) >= STORM_MIN_SESSIONS:
        routes = defaultdict(int)
        for hs in stormers.values():
            routes[hs[0]["route"]] += 1
        route = max(sorted(routes), key=lambda x: routes[x])
        storm = {"route": route, "sessions": sorted(stormers),
                 "ips": sorted({hs[0]["eff_ip"] for hs in stormers.values()}),
                 "evidence_ids": [f"L{hs[0]['_line']}" for _, hs in sorted(stormers.items())[:5]]}
        causes.append({"label": "RETRY_STORM", "evidence_ids": storm["evidence_ids"],
                       "detail": {"route": route, "storm_sessions": len(stormers)}})
    if bug and storm:
        contradictions.append("retry_amplification_inflates_post_deploy_error_counts")
    if attack and storm and set(attack["ips"]) & set(storm["ips"]):
        contradictions.append("attack_and_storm_share_source_ips")

    flagged = sum(1 for r in records if "flags" in r)
    analysis = {
        "evidence_status": "SUFFICIENT" if evidence_ok else "INSUFFICIENT_EVIDENCE",
        "coverage": {"metric_window_coverage_pct": coverage_pct, "http_events": len(http),
                     "auth_events": len(auth), "min_http": MIN_HTTP},
        "causes": causes if evidence_ok or any(c["label"] == "ATTACK" for c in causes) else [],
        "contradictions": contradictions,
        "integrity_warnings": {"records_flagged_UNTRUSTED_LOG_CONTENT_FLAGGED": flagged},
        "legit_sessions": len(legit),
    }
    if not evidence_ok:
        # dead metrics / log gap: refuse to classify even if partial signals exist
        analysis["causes"] = []
        analysis["abstain_reason"] = "metric coverage or log volume below evidence floor"
    ctx = {"bug": bug, "attack": attack, "storm": storm, "escalation": escalation, "legit": legit,
           "per_min": per_min, "burst_ips": burst_ips, "fails": dict(fails)}
    return analysis, ctx
