# Safety-guard mutation testing

Each row breaks one safety guard in a scratch copy of the code and runs the tests that should protect it.
KILLED = the tests caught the broken guard (good). SURVIVED = the guard is not protected (bad).

**35/35 mutants killed** in 58s.

| Broken guard | File | Verdict | Test result |
|---|---|---|---|
| receipt signature not verified | `scenesafe/receipts.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| receipt expiry ignored | `scenesafe/receipts.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| receipt-to-plan binding skipped | `scenesafe/act_core.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| replay checks removed (shared db + private ledger) | `scenesafe/act_core.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| private ledger ignored (shared db only) | `scenesafe/act_core.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| DENIED plans stay executable | `scenesafe/act_core.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| CIDR breadth cap removed | `scenesafe/act_core.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| aggregate active-rule cap removed | `scenesafe/act_core.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| deployment drift not checked | `scenesafe/act_core.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| evidence re-verification skipped at execution | `scenesafe/act_core.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| ack loss retried blindly instead of reconciling | `scenesafe/act_core.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| crash reconcile re-applies instead of observing | `scenesafe/act_core.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| MCP Origin check removed | `scenesafe/mcp_http.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| MCP Host check removed | `scenesafe/mcp_http.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| MCP protocol-version header not required | `scenesafe/mcp_http.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| MCP catalog drift ignored | `scenesafe/mcp_http.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| MCP auth-failure lockout removed | `scenesafe/mcp_http.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| strict schema allows extra keys | `scenesafe/schemas.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| collateral gate ignores the N>=20 floor | `scenesafe/stats.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| collateral gate uses point estimate, not Wilson bound | `scenesafe/stats.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| canary passes on fewer than 100 probes | `scenesafe/stats.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| X-Forwarded-For trusted from any peer | `scenesafe/forensics.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| forensics reads injected free text | `scenesafe/forensics.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| ingest stops flagging suspicious text | `scenesafe/ingest.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| duplicate JSON keys accepted | `scenesafe/canon.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| vault signature not checked | `scenesafe/vault.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| vault failure does not force abstention | `scenesafe/pipeline.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| Gate 1 skips plan-hash confirmation | `scenesafe/approval_cli.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| Gate 1 approves escalation-only plans | `scenesafe/approval_cli.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| TOTP code replay allowed | `scenesafe/operator_auth.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| operator lockout removed | `scenesafe/operator_auth.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| read token can mutate target | `target_shop/server.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| target CAS skipped | `target_shop/server.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| agent harness executes without asking the human | `scenesafe/agent/harness.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
| LLM loop skips approval for write tools | `scenesafe/agent/harness.py` | KILLED | !!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!! |
