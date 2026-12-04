# SceneSafe (single-host engineering prototype)

Two error spikes look identical on a graph. One is a bad deploy, one is an attacker, one is your own mobile app retrying.
SceneSafe tells them apart from signed evidence, rehearses the fix, needs two human approvals, executes with server-side caps, and verifies recovery with fresh probes. When evidence is missing it abstains.

Scope: synthetic data, `127.0.0.1` only, one host. Not enterprise production-ready. No WORM storage, no legal non-repudiation, no power-loss durability claim.

## What is built (this repo)
| Part | Path | Notes |
|---|---|---|
| Synthetic shop + seeded logs (10k+ lines, opaque ids) | `target_shop/` | stdlib HTTP, CAS rollback, fault injection |
| Mock WAF (separate process, leased rules) | `target_shop/waf.py` | `drop_ack_once` fault |
| Hostile-input ingestor + signed vault + `verify_vault` | `scenesafe/ingest.py`, `vault.py` | raw hash first, adapter interface for new log formats |
| Deterministic forensics + policy + counterfactual + Wilson gate | `scenesafe/forensics.py`, `policy.py`, `stats.py` | LLM never reaches this code |
| Gate 1 approval CLI (only holder of the action private key) | `scenesafe/approval_cli.py` | single-use Ed25519 receipts |
| `scenesafe-ro` / `scenesafe-act` MCP servers | `scenesafe/ro_server.py`, `act_server.py` | bearer, Host/Origin, protocol header, catalog pin |
| Canary, memory, deterministic report | `canary.py`, `report.py`, `scenesafe.db` | memory = verified post-canary outcomes only |
| TrueForge agent prompts + SKILL.md | `trueforge/` | spec export is a Phase 0 task |

No custom frontend: TrueForge's built-in Chat UI is the interface.

## Run
```
python scripts/bootstrap.py          # keys (mode 600) + .env with random tokens
python scripts/seed.py               # S1..S7 incidents -> vault
python scripts/update_manifest.py    # pin MCP tool catalogs (review diffs first)
python scripts/run_all.py S1         # waf + shop + scenesafe-ro (8201) + scenesafe-act (8202)
python -m scenesafe.cli analyze INC  # PENDING plans (INC id in data/scenario_index.json)
python -m scenesafe.approval_cli set-pin operator1                  # once: scrypt-hashed operator PIN
python -m scenesafe.approval_cli approve PLAN --approver operator1   # Gate 1 (asks PIN, then plan hash)
# Gate 2 happens in TrueForge Chat UI via tool.approval_required on execute_plan
python -m scenesafe.cli report INC
python -m scenesafe.cli reconcile    # resolve stuck actions from the REAL target state (also runs at act startup)
python -m scenesafe.cli check        # PRAGMA integrity_check + foreign_key_check
python -m scenesafe.cli backup PATH  # SQLite online backup API
python -m pytest                     # no network, 0 LLM tokens
# CI: .github/workflows/ci.yml runs ruff, the secret scan and pytest on every push
python scripts/secret_scan.py --install-hook
```
Python 3.11+. Optional `pip install cryptography` (faster Ed25519). Without it a pure-Python RFC 8032 fallback is used and verified against the RFC test vectors; it is not constant-time.

## Boundary -> automated test
| Boundary | Attack / failure | Test |
|---|---|---|
| MCP auth | missing/wrong/cross-server token -> 401 | `test_mcp::test_missing_or_bad_token_401` |
| MCP Host/Origin | forged Host or Origin -> 403 (before auth) | `test_forged_host_and_origin_403...` |
| MCP handshake | `initialize` without version header OK; later POSTs without it -> 400 | `test_handshake_...` |
| Tool catalog | 1-byte manifest or description change -> fail closed | `test_catalog_drift_fails_closed` |
| Tool surface | write tools not marked read-only; no shell/SQL/delete tools; strict schemas | `test_mislabeled_tool_lint_and_surface`, `test_strict_schemas...` |
| Gate 1 | forged / tampered / expired / wrong-plan receipt -> 403 | `test_gates::*` |
| Single use | replay -> 403; 8 concurrent spends -> exactly 1 mutation | `test_replayed_receipt...`, `test_concurrent_double_spend...` |
| Plan integrity | plan row edited after approval; state version bumped; evidence edited | `test_plan_row_tampered...`, `test_state_version...`, `test_evidence_tamper...` |
| Gate 2 deny | DENIED is terminal; 5 retries -> 0 mutations | `test_denied_plan_is_terminal...` |
| Hard caps | /16, unaligned CIDR, IPv6 /48, >8 targets, >10 active rules -> 403 | `test_hard_caps...`, `test_aggregate_active_rule_cap` |
| Target CAS | poisoned artifact hash / wrong current deployment -> 409 | `test_target_cas_...` |
| Ack loss | applied-but-unacknowledged rollback reconciled, applied once | `test_e2e::test_s1_...`, `test_waf_drop_ack...` |
| Evidence | NUL, bad UTF-8, duplicate keys, huge line, CR-only, depth bomb, ANSI/bidi/HTML, fake JSONL | `test_ingest_vault::test_hostile_lines...` |
| Injection | flagged records change nothing about the decision | `test_flag_is_integrity_warning_only...` |
| Vault | raw/derived/manifest/chain/checkpoint tamper detected; vault failure -> 0 plans | `test_ingest_vault::*` |
| Crash recovery | crash after apply -> observed, never re-applied; before apply -> FAILED, needs fresh approval; interrupted canary -> CANARY_FAILED | `test_reliability::test_crash_*`, `test_startup_fails_safe...` |
| SQLite | 4 processes writing concurrently, WAL + synchronous=FULL, FK on, integrity check, online backup | `test_multi_process_wal_writers...`, `test_integrity_check_and_online_backup` |
| Operator auth | no PIN / wrong PIN / unknown operator -> no receipt; PIN stored scrypt-hashed | `test_operator_pin_scrypt_fail_closed`, `test_cli_approve_requires_pin` |
| Key hygiene | private key with group/other access refused | `test_loose_private_key_permissions_refused` |
| Lease lifecycle | expired rule verified gone on the real WAF; WAF that keeps a rule -> RELEASE_FAILED | `test_lease_expiry_verified...`, `test_release_failure...` |
| Brute force / flooding | 10 bad tokens per minute locks the client (429); per-caller rate limit | `test_mcp_auth_failure_lockout_and_rate_limit` |
| Target admin API | malformed bodies -> 400, 0 mutations | `test_target_admin_rejects_malformed_bodies` |
| Abstention | dead metrics -> 0 plans; botnet -> escalate, 0 writes | `test_scenarios::test_dead_metrics...`, `test_distributed_botnet...` |

"Fails safely" here means: 0 unauthorized state changes on the target in these tests (`env.mutations() == 0`), plus the report's `state_changes_without_valid_receipt`.

## Honest limits
- Evaluation is a deterministic policy engine on synthetic data. Held-out seeds (101-105) were not inspected while tuning, but they come from the same generator, so this measures the policy against its own data model, not the real world.
- The canary reports synthetic-probe criteria only. `CANARY_WINDOW_SECONDS` below 5 is an accelerated demo mode and must be disclosed on screen.
- The external vault checkpoint is on the same disk; it does not defend against full host compromise.
- Gate 1 authenticates the operator with a local PIN (scrypt) plus an allowlist and a plan-hash confirmation. It is a CLI on the same host, so anyone who controls the host account that holds the action key can mint receipts. There is no web page, so no CSRF surface.
- IPv6 address budget is counted in /64 units (a /56 weighs 256).
- Reconcile never re-applies an action. After a crash the receipt stays consumed, so a retry needs a fresh human approval.
- Test suite takes minutes, not seconds, because each scenario ingests 10k+ lines.
- TrueForge integration (Gate 2 events, approval/resume sequence, sub-agent scoping, SKILL.md loading, saved-agent export) is NOT verified. See `trueforge/PHASE0.md`.
- `requirements.txt` has no hashes (no network when written). Run `pip-compile --generate-hashes` and `npm ci` from a lockfile on a networked machine.

## Round 2 hooks
Add a log format: subclass `LogAdapter` in `ingest.py`, register in `ADAPTERS`. Add a target: implement `TargetAdapter` in `adapters.py`. Policy and gates do not change.
