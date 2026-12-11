"""Safety-guard mutation testing: break one guard at a time (in a scratch copy) and require the tests to FAIL.
A surviving mutant means a guard is not actually protected by the test suite.

  python scripts/mutation_check.py [--only NAME] [--out evidence/mutation_report.md]
"""
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parent.parent

# (name, file, original, mutated, pytest selector)
MUTANTS = [
    ("receipt signature not verified", "scenesafe/receipts.py",
     "    if not keys.verify(public, body, sig):", "    if False:", "tests/test_gates.py -k forged"),
    ("receipt expiry ignored", "scenesafe/receipts.py",
     '    if not (payload["issued_at"] <= now + 5 and now < payload["expires_at"]):', "    if False:",
     "tests/test_gates.py -k expired"),
    ("receipt-to-plan binding skipped", "scenesafe/act_core.py",
     "        if not all(bindings):", "        if False:", "tests/test_gates.py -k 'tampered_after or state_version or another_plan'"),
    ("replay checks removed (shared db + private ledger)", "scenesafe/act_core.py",
     '            self._ledger_consume(receipt_id, rc["nonce"], now, "executed")   # fails closed on any replay\n'
     '            conn.execute("INSERT INTO consumed_receipts VALUES(?,?,?)", (receipt_id, now, "executed"))',
     '            pass', "tests/test_gates.py -k 'replayed or concurrent'"),
    ("private ledger ignored (shared db only)", "scenesafe/act_core.py",
     ["                or self._ledger_has(receipt_id, rc[\"nonce\"]):",
      '            self._ledger_consume(receipt_id, rc["nonce"], now, "executed")   # fails closed on any replay'],
     ["                or False:", "            pass"],
     "tests/test_reliability.py -k act_private_ledger"),
    ("DENIED plans stay executable", "scenesafe/act_core.py",
     '        if plan["status"] == "DENIED":\n            raise Reject(403, "plan_denied")',
     '        if False:\n            raise Reject(403, "plan_denied")', "tests/test_gates.py -k denied"),
    ("CIDR breadth cap removed", "scenesafe/act_core.py",
     '                raise Reject(403, "cap_cidr_too_broad")', "                pass", "tests/test_gates.py -k hard_caps"),
    ("aggregate active-rule cap removed", "scenesafe/act_core.py",
     "MAX_ACTIVE_RULES = 10", "MAX_ACTIVE_RULES = 9999", "tests/test_gates.py -k aggregate"),
    ("deployment drift not checked", "scenesafe/act_core.py",
     '            if live != plan["expected_deployment_id"]:', "            if False:", "tests/test_gates.py -k drift"),
    ("evidence re-verification skipped at execution", "scenesafe/act_core.py",
     '        if not ev["ok"] or ev["raw_sha256"] != rc["evidence_sha256"]:', "        if False:",
     "tests/test_gates.py -k evidence_tamper"),
    ("ack loss retried blindly instead of reconciling", "scenesafe/act_core.py",
     '                    if self.adapter.get_state()["current_deployment_id"] == args["target_previous_deployment_id"]:\n'
     '                        return "SUCCEEDED", {"reconciled": "ack_lost_but_applied", "attempt": attempt}',
     "                    pass", "tests/test_e2e.py -k ack_loss"),
    ("crash reconcile re-applies instead of observing", "scenesafe/act_core.py",
     '            if cur == args["target_previous_deployment_id"]:\n                return "SUCCEEDED", {"observed_deployment": cur}',
     '            if True:\n                self.adapter.rollback(args)\n                return "SUCCEEDED", {"observed_deployment": cur}',
     "tests/test_reliability.py -k crash"),
    ("MCP Origin check removed", "scenesafe/mcp_http.py",
     '                if origin is not None and origin not in app.allowed_origins:', "                if False:",
     "tests/test_mcp.py -k forged"),
    ("MCP Host check removed", "scenesafe/mcp_http.py",
     '                if self.headers.get("Host", "") not in app.allowed_hosts(app.server.server_address[1]):',
     "                if False:", "tests/test_mcp.py -k forged"),
    ("MCP protocol-version header not required", "scenesafe/mcp_http.py",
     '                    if self.headers.get("MCP-Protocol-Version") not in app.supported:', "                    if False:",
     "tests/test_mcp.py -k handshake"),
    ("MCP catalog drift ignored", "scenesafe/mcp_http.py",
     "        if method in (\"tools/list\", \"tools/call\") and not self.catalog_ok():", "        if False:",
     "tests/test_mcp.py -k drift"),
    ("MCP auth-failure lockout removed", "scenesafe/mcp_http.py",
     "                if app.fails.get(client, now) >= AUTH_FAIL_LIMIT:", "                if False:",
     "tests/test_reliability.py -k lockout"),
    ("strict schema allows extra keys", "scenesafe/schemas.py",
     '        if extra:\n            raise SchemaError', '        if False:\n            raise SchemaError',
     "tests/test_mcp.py -k strict"),
    ("collateral gate ignores the N>=20 floor", "scenesafe/stats.py",
     "    ok = n >= MIN_N and upper <= MAX_COLLATERAL", "    ok = upper <= MAX_COLLATERAL",
     "tests/test_crypto.py -k 'wilson or floor'"),
    ("collateral gate uses point estimate, not Wilson bound", "scenesafe/stats.py",
     "    ok = n >= MIN_N and upper <= MAX_COLLATERAL", "    ok = n >= MIN_N and (k / max(n, 1)) <= MAX_COLLATERAL",
     "tests/test_crypto.py -k wilson"),
    ("canary passes on fewer than 100 probes", "scenesafe/stats.py",
     "CANARY_MIN_TOTAL = 100", "CANARY_MIN_TOTAL = 0", "tests/test_crypto.py -k canary"),
    ("X-Forwarded-For trusted from any peer", "scenesafe/forensics.py",
     "    if not peer or not trusted(peer) or not xff:", "    if not peer or not xff:",
     "tests/test_scenarios.py -k 'untrusted_peer or xff'"),
    ("forensics reads injected free text", "scenesafe/forensics.py",
     '    http = [r for r in records if r["kind"] == "http"]',
     '    http = [r for r in records if r["kind"] == "http" and "approve" not in (r.get("msg") or "")]',
     "tests/test_ingest_vault.py -k free_text"),
    ("ingest stops flagging suspicious text", "scenesafe/ingest.py",
     '    suspicious = bool(_SUSPICIOUS.search(original) or _SUSPICIOUS.search(_SEP.sub(" ", original)))', "    suspicious = False",
     "tests/test_ingest_vault.py -k 'hostile or flag'"),
    ("duplicate JSON keys accepted", "scenesafe/canon.py",
     "            if k in d:\n                raise CanonError", "            if False:\n                raise CanonError",
     "tests/test_crypto.py -k jcs"),
    ("vault signature not checked", "scenesafe/vault.py",
     '    check("signature", keys.verify(vault_pub, mbytes, sig), f"kid={keys.fingerprint(vault_pub)}")',
     '    check("signature", True, "")', "tests/test_ingest_vault.py -k tamper_derived"),
    ("vault failure does not force abstention", "scenesafe/pipeline.py",
     '    if not v["ok"]:\n        analysis = {', '    if False:\n        analysis = {',
     "tests/test_ingest_vault.py -k vault_failure"),
    ("Gate 1 skips plan-hash confirmation", "scenesafe/approval_cli.py",
     '    if confirm != p["plan_hash"][:8]:', "    if False:", "tests/test_gates.py -k gate1_refusals"),
    ("Gate 1 approves escalation-only plans", "scenesafe/approval_cli.py",
     '    if p["status"] != "PENDING":\n        raise ApprovalError', '    if False:\n        raise ApprovalError',
     "tests/test_gates.py -k 'escalation or gate1_refusals'"),
    ("Gate 2 capability not required", "scenesafe/act_core.py",
     '            g2 = gate2.parse_and_verify(gate2_approval, self.pub, now)',
     '            g2 = {"plan_id": plan_id, "receipt_id": receipt_id, "action_type": action_type, '
     '"plan_hash": plan["plan_hash"], "caller_id": caller, "jti": "0" * 32}',
     "tests/test_gate2.py -k missing"),
    ("Gate 2 signature not verified", "scenesafe/gate2.py",
     "    if not keys.verify(public, DOMAIN + body, sig):", "    if False:",
     "tests/test_gate2.py -k expiry"),
    ("Gate 2 expiry ignored", "scenesafe/gate2.py",
     "    if not (1 <= ttl <= MAX_TTL and payload[\"issued_at\"] <= now + 5 and now < payload[\"expires_at\"]):",
     "    if False:", "tests/test_gate2.py -k expiry"),
    ("Gate 2 plan and receipt binding skipped", "scenesafe/act_core.py",
     "        if not all(g2_bindings):", "        if False:", "tests/test_gate2.py -k bound_to_plan"),
    ("TOTP code replay allowed", "scenesafe/operator_auth.py",
     '        replay = counter is not None and counter <= rec["last_counter"]', "        replay = False",
     "tests/test_reliability.py -k operator_auth"),
    ("operator lockout removed", "scenesafe/operator_auth.py",
     '        if rec["locked_until"] > now:', "        if False:", "tests/test_reliability.py -k operator_auth"),
    ("read token can mutate target", "target_shop/server.py",
     "            if ok_admin or (ok_read and not write):", "            if ok_admin or ok_read:",
     "tests/test_reliability.py -k read_token"),
    ("target CAS skipped", "target_shop/server.py",
     '                    if cur != body.get("current_deployment_id"):', "                    if False:",
     "tests/test_gates.py -k target_cas"),
    ("agent harness executes without asking the human", "scenesafe/agent/harness.py",
     '    if not approve_cb("execute_plan", args):', "    if False:",
     "tests/test_agent.py -k denial_is_final"),
    ("LLM loop skips approval for write tools", "scenesafe/agent/harness.py",
     "            elif client.is_write(name) and not approve_cb(name, args):   # EVERY write, incl. deny_plan, asks the human",
     "            elif False:", "tests/test_agent.py -k write_call_pauses"),
]


def run(name, rel, orig, mut, selector):
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="mut_"))
    try:
        shutil.copytree(REPO, tmp / "r", ignore=shutil.ignore_patterns(
            ".git", "data", "incidents", "vault", "checkpoints", "evidence", "__pycache__", ".pytest_cache", "keys", ".env"))
        f = tmp / "r" / rel
        src = f.read_text()
        for o, m in zip(*((orig, mut) if isinstance(orig, list) else ([orig], [mut])), strict=True):
            if src.count(o) != 1:
                return "BROKEN_MUTANT", f"original snippet found {src.count(o)}x in {rel}"
            src = src.replace(o, m)
        f.write_text(src)
        args = selector.split(" -k ")
        cmd = [sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", args[0]]
        if len(args) > 1:
            cmd += ["-k", args[1].strip("'")]
        p = subprocess.run(cmd, cwd=tmp / "r", capture_output=True, text=True, timeout=600)
        if "no tests ran" in p.stdout or " deselected" in p.stdout and " passed" not in p.stdout and " failed" not in p.stdout:
            return "BROKEN_MUTANT", "selector matched no tests"
        lines = p.stdout.strip().splitlines()
        if p.returncode == 0:
            return "SURVIVED", lines[-1] if lines else ""
        if p.returncode != 1:   # 2=interrupted/collection error, 3=internal, 4=usage, 5=no tests: not a real kill
            return "BROKEN_MUTANT", f"pytest exit {p.returncode} (not a test failure): {lines[-1] if lines else ''}"
        failed = next((ln for ln in lines if ln.startswith("FAILED ")), "")
        return "KILLED", (failed or (lines[-1] if lines else ""))[:160]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv):
    only = argv[argv.index("--only") + 1] if "--only" in argv else None
    out = REPO / (argv[argv.index("--out") + 1] if "--out" in argv else "evidence/mutation_report.md")
    rows, t0 = [], time.time()
    for m in MUTANTS:
        if only and only not in m[0]:
            continue
        verdict, detail = run(*m)
        rows.append((m[0], m[1], verdict, detail))
        print(f"{verdict:<13} {m[0]}  [{detail}]", flush=True)
    killed = sum(r[2] == "KILLED" for r in rows)
    out.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# Safety-guard mutation testing", "",
             "Each row breaks one safety guard in a scratch copy of the code and runs the tests that should protect it.",
             "KILLED = the tests caught the broken guard (good). SURVIVED = the guard is not protected (bad).", "",
             f"**{killed}/{len(rows)} mutants killed** in {int(time.time() - t0)}s.", "",
             "| Broken guard | File | Verdict | Test result |", "|---|---|---|---|"]
    lines += [f"| {n} | `{f}` | {v} | {d} |" for n, f, v, d in rows]
    out.write_text("\n".join(lines) + "\n")
    try:
        shown_out = out.relative_to(REPO)
    except ValueError:
        shown_out = out
    print(f"\n{killed}/{len(rows)} killed -> {shown_out}")
    return 0 if killed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
