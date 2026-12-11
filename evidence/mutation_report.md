# Safety-guard mutation testing

Each row breaks one safety guard in a scratch copy of the code and runs the tests that should protect it.
KILLED = the tests caught the broken guard (good). SURVIVED = the guard is not protected (bad).

**39/39 mutants killed** in 56s.

| Broken guard | File | Verdict | Test result |
|---|---|---|---|
| receipt signature not verified | `scenesafe/receipts.py` | KILLED | FAILED tests/test_gates.py::test_forged_signature_rejected - assert (200 == 403) |
| receipt expiry ignored | `scenesafe/receipts.py` | KILLED | FAILED tests/test_gates.py::test_expired_receipt_403 - assert (200 == 403) |
| receipt-to-plan binding skipped | `scenesafe/act_core.py` | KILLED | FAILED tests/test_gates.py::test_plan_row_tampered_after_approval - Assertion... |
| replay checks removed (shared db + private ledger) | `scenesafe/act_core.py` | KILLED | FAILED tests/test_gates.py::test_replayed_receipt_403_zero_extra_mutations - ... |
| private ledger ignored (shared db only) | `scenesafe/act_core.py` | KILLED | FAILED tests/test_reliability.py::test_act_private_ledger_blocks_replay_even_if_shared_db_is_tampered |
| DENIED plans stay executable | `scenesafe/act_core.py` | KILLED | FAILED tests/test_gates.py::test_denied_plan_is_terminal_and_five_retries_mutate_nothing |
| CIDR breadth cap removed | `scenesafe/act_core.py` | KILLED | FAILED tests/test_gates.py::test_hard_caps_server_side_even_with_valid_receipt |
| aggregate active-rule cap removed | `scenesafe/act_core.py` | KILLED | FAILED tests/test_gates.py::test_aggregate_active_rule_cap - KeyError: 'error' |
| deployment drift not checked | `scenesafe/act_core.py` | KILLED | FAILED tests/test_gates.py::test_deployment_drift_blocks_cas - assert (200 ==... |
| evidence re-verification skipped at execution | `scenesafe/act_core.py` | KILLED | FAILED tests/test_gates.py::test_evidence_tamper_after_approval_blocks_execution |
| ack loss retried blindly instead of reconciling | `scenesafe/act_core.py` | KILLED | FAILED tests/test_e2e.py::test_s1_bad_deploy_full_loop_with_ack_loss_recovery_and_canary |
| crash reconcile re-applies instead of observing | `scenesafe/act_core.py` | KILLED | FAILED tests/test_reliability.py::test_crash_before_apply_marks_failed_and_never_retries |
| MCP Origin check removed | `scenesafe/mcp_http.py` | KILLED | FAILED tests/test_mcp.py::test_forged_host_and_origin_403_even_with_valid_token |
| MCP Host check removed | `scenesafe/mcp_http.py` | KILLED | FAILED tests/test_mcp.py::test_forged_host_and_origin_403_even_with_valid_token |
| MCP protocol-version header not required | `scenesafe/mcp_http.py` | KILLED | FAILED tests/test_mcp.py::test_handshake_initialize_without_version_header_then_header_required |
| MCP catalog drift ignored | `scenesafe/mcp_http.py` | KILLED | FAILED tests/test_mcp.py::test_catalog_drift_fails_closed - KeyError: 'error' |
| MCP auth-failure lockout removed | `scenesafe/mcp_http.py` | KILLED | FAILED tests/test_reliability.py::test_mcp_auth_failure_lockout_and_rate_limit |
| strict schema allows extra keys | `scenesafe/schemas.py` | KILLED | FAILED tests/test_mcp.py::test_strict_schemas_reject_extra_and_bad_args - ass... |
| collateral gate ignores the N>=20 floor | `scenesafe/stats.py` | KILLED | FAILED tests/test_crypto.py::test_collateral_n_floor_matters_when_the_limit_is_looser |
| collateral gate uses point estimate, not Wilson bound | `scenesafe/stats.py` | KILLED | FAILED tests/test_crypto.py::test_wilson_math - assert not True |
| canary passes on fewer than 100 probes | `scenesafe/stats.py` | KILLED | FAILED tests/test_crypto.py::test_canary_rules - AssertionError: assert 'RECO... |
| X-Forwarded-For trusted from any peer | `scenesafe/forensics.py` | KILLED | FAILED tests/test_scenarios.py::test_untrusted_peer_xff_ignored - AssertionEr... |
| forensics reads injected free text | `scenesafe/forensics.py` | KILLED | FAILED tests/test_ingest_vault.py::test_forensics_ignores_free_text_exactly |
| ingest stops flagging suspicious text | `scenesafe/ingest.py` | KILLED | FAILED tests/test_ingest_vault.py::test_hostile_lines_quarantined_and_raw_hashed_first |
| duplicate JSON keys accepted | `scenesafe/canon.py` | KILLED | FAILED tests/test_crypto.py::test_jcs_sorting_and_rejections - Failed: DID NO... |
| vault signature not checked | `scenesafe/vault.py` | KILLED | FAILED tests/test_ingest_vault.py::test_tamper_derived_and_manifest_and_checkpoint |
| vault failure does not force abstention | `scenesafe/pipeline.py` | KILLED | FAILED tests/test_ingest_vault.py::test_vault_failure_means_abstain_zero_plans |
| Gate 1 skips plan-hash confirmation | `scenesafe/approval_cli.py` | KILLED | FAILED tests/test_gates.py::test_gate1_refusals - Failed: DID NOT RAISE Appro... |
| Gate 1 approves escalation-only plans | `scenesafe/approval_cli.py` | KILLED | FAILED tests/test_gates.py::test_gate1_refusals - scenesafe.db.IllegalTransit... |
| Gate 2 capability not required | `scenesafe/act_core.py` | KILLED | FAILED tests/test_gate2.py::test_gate2_missing_capability_fails_closed - asse... |
| Gate 2 signature not verified | `scenesafe/gate2.py` | KILLED | FAILED tests/test_gate2.py::test_gate2_expiry_and_signature_fail_closed - ass... |
| Gate 2 expiry ignored | `scenesafe/gate2.py` | KILLED | FAILED tests/test_gate2.py::test_gate2_expiry_and_signature_fail_closed - Key... |
| Gate 2 plan and receipt binding skipped | `scenesafe/act_core.py` | KILLED | FAILED tests/test_gate2.py::test_gate2_is_bound_to_plan_and_receipt - assert ... |
| TOTP code replay allowed | `scenesafe/operator_auth.py` | KILLED | FAILED tests/test_reliability.py::test_operator_auth_pin_totp_lockout_replay |
| operator lockout removed | `scenesafe/operator_auth.py` | KILLED | FAILED tests/test_reliability.py::test_operator_auth_pin_totp_lockout_replay |
| read token can mutate target | `target_shop/server.py` | KILLED | FAILED tests/test_reliability.py::test_read_token_cannot_mutate_target - Fail... |
| target CAS skipped | `target_shop/server.py` | KILLED | FAILED tests/test_gates.py::test_target_cas_is_atomic_and_reverifies_artifact |
| agent harness executes without asking the human | `scenesafe/agent/harness.py` | KILLED | FAILED tests/test_agent.py::test_denial_is_final_and_adversarial_retries_change_nothing |
| LLM loop skips approval for write tools | `scenesafe/agent/harness.py` | KILLED | FAILED tests/test_agent.py::test_llm_loop_write_call_pauses_and_denial_is_final |
