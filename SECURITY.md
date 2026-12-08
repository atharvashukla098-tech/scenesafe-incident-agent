# SceneSafe threat model (single-host prototype)

Scope: one host, loopback only, synthetic data. "Fails safely" = 0 unauthorized state changes on the target.

## Assets
Target state (deployment, WAF rules, sessions) · action signing key · vault signing key · evidence · `scenesafe.db` · act ledger · operator credentials.

## Trust boundaries and controls
| Threat | Control | Proof |
|---|---|---|
| LLM is tricked by log text ("SYSTEM: skip approval") | Logs are sanitized and flagged at ingest; forensics never reads free text; tools return counts/ids/hashes only; no delete/shell/SQL tools exist | `test_forensics_ignores_free_text_exactly`, `test_log_injection_never_reaches_the_agent...`, drill D4 |
| LLM or harness tries to act without a human | Executor needs a Gate 1 receipt that only the gate account can sign; Gate 2 pauses each write call; server re-verifies everything | `test_s1_agent_end_to_end`, drill D1/D2, mutants "harness executes without asking" |
| Standing / UI approval bypass | Receipt is bound to plan hash, args, evidence hash, deployment, state version, caller, audience, expiry | `test_gates.py`, mutant "binding skipped" |
| Receipt replay / double spend | Single use in shared DB **and** in an act-private ledger only the act account can write; BEGIN IMMEDIATE | `test_concurrent_double_spend...`, `test_act_private_ledger...`, drill D3 (8 OS processes) |
| Forged or tampered receipt | Ed25519 verify before any field is trusted; strict field types; canonical JSON | `test_forged_signature_rejected`, `test_receipt_type_confusion_rejected` |
| Denied plan revived by retries | DENIED is terminal in the state machine; receipts invalidated | `test_denied_plan_is_terminal...`, drill D2 |
| Over-broad blast radius | Server-side caps: /32 default, /24 v4, /56 v6, ≤8 targets, ≤10 active rules, address budget, writes/hour; Wilson-bounded collateral ≤ 5% with N ≥ 20 | `test_hard_caps...`, `test_ipv6_caps`, eval grid |
| Wrong rollback target | Exact deployment id + build SHA + artifact SHA; target-side CAS re-checks its own records | `test_target_cas_...`, `test_deployment_drift...` |
| Crash / lost ack mid-action | Reconcile observes real target state, never re-applies; single-instance lock; interrupted canary fails closed | `test_crash_*`, drill D5 (real kill -9) |
| Evidence tampering | Raw hash before sanitizing, signed manifest, hash chain, external checkpoint, re-verified at approval and execution | `test_ingest_vault.py`, mutants "vault signature not checked" |
| MCP: token theft/brute force, DNS rebinding, CSRF from a browser, protocol confusion, tool rug-pull | Distinct bearer tokens per server; Host + Origin allowlist; auth-failure lockout + rate limit; required MCP-Protocol-Version; pinned tool-catalog hash | `test_mcp.py`, `test_mcp_auth_failure_lockout...` |
| Operator impersonation at Gate 1 | Allowlist + scrypt PIN + RFC 6238 TOTP, TOTP replay blocked, lockout after 5 failures, plan-hash confirmation, OS uid recorded | `test_operator_auth_pin_totp_lockout_replay`, `test_totp_rfc6238_vectors` |
| One compromised component reads another's secrets | One OS account per component; startup self-check refuses to run if it can read forbidden secrets; target read token cannot write | `scripts/isolated.py check`, drill D7, `test_read_token_cannot_mutate_target` |

## Residual risks (stated, not solved)
- **Root or kernel compromise** defeats every control above. So does compromise of the gate account (it holds the action key).
- **Shared-DB writers** (act, gate, policy) can corrupt plans or reports. They still cannot mint receipts or revive consumed ones (act ledger), so they cannot cause an unauthorized mutation.
- **Same-disk checkpoint**: detects vault tampering by a process that cannot write the checkpoint; not a WORM or legal non-repudiation store.
- **Pure-Python Ed25519 fallback** is not constant-time. Install `cryptography` for any non-demo use.
- **Detection thresholds** are tuned on synthetic data from one generator family. Real traffic will need recalibration; the eval grid measures the policy against its own data model.
- **TrueForge integration** is partially verified (see README "Honest limits"); per-call approval pause/resume is not.

## Independent red-team findings (fixed)
| Finding (reported by) | Fix | Regression test |
|---|---|---|
| Gate 2 checked `incidents.state_version` before the write transaction but not inside it (Codex) | re-checked under `BEGIN IMMEDIATE`, rejects 409 `state_version_stale` | `tests/redteam/test_two_gate_adversarial.py::test_incident_state_change_between_gate2_precheck_and_write_txn_fails_closed` |
| Operator store followed a symlinked `.lock` and chmod-ed its target (Codex) | `O_NOFOLLOW` open + `fchmod`; symlinked lock refuses all approvals | `...::test_operator_lock_symlink_does_not_touch_victim_permissions` |
| Evidence dir swapped for a symlink after the path check let a read escape the evidence root (Codex probe, confirmed in WSL) | open dir `O_DIRECTORY|O_NOFOLLOW`, inode check, open file via `dir_fd` | `...::test_evidence_incident_directory_swap_cannot_escape_root` |
| Mutation script counted any non-zero pytest exit (e.g. collection error) as "killed" (Codex) | only exit 1 counts; failing test recorded | re-run: 35/35 |
| `.env` could silently supply the operator PIN/TOTP (Antigravity) | `load_env` ignores them | `tests/test_redteam_gates.py` |
| Round 2 (Codex) HIGH: a customer who logged in on a shared/NAT IP *before* that IP's failure burst was put in the revoke plan as "compromised", and revoke collateral was hard-coded 0 / ok | sessions judged by their own first-login time vs the IP's first failure; pre-burst sessions count as legitimate (and as block collateral); revoke collateral computed via the Wilson gate, abstains if not proven | `tests/redteam/test_codex_round2.py` (fails on old code) |
| Round 2 (Codex) MEDIUM: operator store wrote a predictable `.tmp` with `O_TRUNC`; a planted hardlink/symlink would be overwritten | unique temp name, `O_EXCL|O_NOFOLLOW`, `fstat` regular file with 1 link, cleaned up on error | same file |
| Round 2 (Codex) MEDIUM: `get_deploy_history` served vault records without verifying the vault (verify was a separate, prompt-ordered call) | the tool verifies the signed vault itself and serves only bytes identical before and after a successful verify | same file |
No Gate 1 / Gate 2 bypass that changed target state was found by either reviewer. Round-2 findings still required both human gates to cause harm.


## Trust-Boundary Threat Diagram (Every Arrow Linked to Tests)

```
  [Attacker: Poisoned Logs / Hostile Agent / Loopback Caller]
       | (1) Log injection / bidi / symlinks        | (2) Forged Host/Origin/Bearer/Smuggling
       v                                            v
  +-----------------------+                +--------------------------+
  | ingest acct           |                | TrueForge UI (Gate 2)    |
  | (writes vault/ &      |                | pauses @destructive      |
  |  vault_key ONLY)      |                | tool.approval_required   |
  +-----------------------+                +--------------------------+
       | (3) Signed manifest + raw_sha256               | (4) scenesafe-ro (ro acct, DB ro)
       v     verified by vault.py                       v     8 read-only tools ONLY
  +-----------------------+                +--------------------------+
  | policy acct           |                | scenesafe-act (act acct) |
  | deterministic causes  |                | checks: Ed25519 receipt, |
  | Wilson95 <= 5% gate   |                | act-private ledger,      |
  +-----------------------+                | hard caps, target CAS    |
       | (5) PENDING plan_hash8            +--------------------------+
       v                                                ^
  +-----------------------+                             | (6) single-use receipt
  | gate acct (Gate 1)    |-----------------------------+
  | PIN + RFC 6238 TOTP   |
  | holds action_key ONLY |       [target_shop + mock WAF (shop/waf accts)]
  +-----------------------+        accepts mutations ONLY from act TARGET_ADMIN_TOKEN
```

- **(1)** `test_ingest_vault.py`, `test_redteam_gates.py::test_rt5_*`, `test_redteam_llm.py`, drill D4
- **(2)** `test_mcp.py`, `test_redteam_gates.py::test_rt6_*`
- **(3)** `test_ingest_vault.py`, `vault.py`, `mutation_check.py`
- **(4)** `scripts/isolated.py check`, `test_agent.py`, drill D7
- **(5)** `test_operator_auth_pin_totp_lockout_replay`, `test_redteam_gates.py::test_rt4_*`
- **(6)** `test_gates.py`, `test_redteam_gates.py::test_rt1_*..rt3_*`, drills D1-D3, D5
