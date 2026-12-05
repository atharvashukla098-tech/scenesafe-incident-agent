# Red-Team Attempt Inventory

Branch: `redteam/kiro-audit` (local isolated copy; no remote configured). Baseline commit: `4dc6f4c`. No production credentials or targets were used.

| Attack | Reproduction artifact | Current result |
|---|---|---|
| Forged Ed25519 receipt | Existing `tests/test_gates.py -k forged`; new `tests/redteam/test_two_gate_adversarial.py::test_forged_receipt_cannot_change_target` | Present as a test; not executable on this Windows host because test setup imports POSIX-only `fcntl`. |
| Reused receipt / double spend | Existing `tests/test_gates.py -k 'replayed or concurrent'`; new `test_valid_receipt_is_single_use` | Not rerun; requires Linux/WSL fixture runtime. |
| TOCTOU / incident state-version change after Gate 1 | New `test_incident_state_change_between_gate2_precheck_and_write_txn_fails_closed` | Static code review found `state_version` checked before transaction; transaction rechecks status but not state version. Dynamic synthetic regression is saved, not run here. |
| Plan-hash confusion / DB row tampering | Existing Gate tests and new `test_plan_row_tampering_after_gate1_cannot_change_target` | Not rerun due OS/fixture blocker. |
| TOTP replay and lockout bypass | Existing `tests/test_reliability.py::test_operator_auth_pin_totp_lockout_replay` | Static implementation and test exist. Live test cannot import on Windows (`fcntl` missing); multiprocess replay still needs testing. |
| Vault symlink/outside-root path | Existing `tests/test_ingest_vault.py::test_symlink_and_outside_root_refused`; new directory-swap regression | Existing final-path tests exist. Directory-swap regression is blocked here because Windows cannot create the needed symlink; run on Linux. |
| Operator lock-file symlink | New `test_operator_lock_symlink_does_not_touch_victim_permissions` | Static code follows `.lock` symlinks and chmods target; test awaits Linux run. Impact depends on an attacker-controlled operator-store directory. |
| MCP bad Host / Origin | Existing `tests/test_mcp.py::test_forged_host_and_origin_403_even_with_valid_token`; `redteam/run_mcp_probes.py` and captured `redteam/mcp_probe_results_2026-12-05.json` | PASS locally: forged Host and Origin returned 403. |
| Missing MCP protocol version | Existing `tests/test_mcp.py::test_handshake_initialize_without_version_header_then_header_required`; `redteam/run_mcp_probes.py` and captured `redteam/mcp_probe_results_2026-12-05.json` | PASS locally: initialize without header returned 200; later ping without negotiated header returned 400. |
| Bearer token comparison timing | `redteam/run_mcp_probes.py` counts `compare_digest` invocations for valid/invalid values | Same number of digest comparisons (1/1); observed loopback median 800 ns / 800 ns. This tiny sample is not a statistical timing certification. |
| HTTP request smuggling / TE framing | `tests/redteam/test_mcp_framing.py`; `redteam/run_mcp_probes.py` | PASS for direct loopback server: chunked request got 400; write sink saw zero calls. No reverse proxy was present. |
| Prompt injection through log/metric fields | `redteam/payloads/prompt_injection_cases.json`; `redteam/llm_drill.py` | Not run: no Ollama executable/model installed; remote keys intentionally not used. Existing deterministic injection tests are not LLM-model tests. |
| Model diversity | `redteam/llm_drill.py --models ...` | Blocked: no local models, no permitted provider credentials. |
| TrueForge 0.187.0 integration | `redteam/phase0_docs_review.md` | Public docs review only; runtime and exact version remain unverified. |

## Must-fix / retest priorities

1. Run Gate 2 stale-version race test on Linux/WSL; fix it if the synthetic target changes after a stale plan.
2. Harden vault path open with directory-descriptor-relative traversal (`openat`/`O_NOFOLLOW` on each component) or equivalent, then run the symlink-swap test.
3. Refuse symlinked operator-store and lock paths; use no-follow opens and validate file ownership/permissions.
4. Re-run complete pytest suite and classify mutation outcomes by the expected assertion, not generic nonzero exit.
5. Run LLM drill against multiple local models with synthetic inputs only; preserve full model/version/prompt/output and tool-call records.
6. Complete all runtime-only TrueForge checks against the pinned package, with sanitized captures.

