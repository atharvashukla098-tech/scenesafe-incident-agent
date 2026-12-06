# SceneSafe Signed Verification Proof

- **Generated (UTC):** `2026-12-06T00:15:41Z`
- **Git Commit:** `4b5d0ceaf7f98e08aebb2dce701fa6407db95f89` (`dirty=False`)
- **Default S1 Incident:** `inc_5c94d8`

## Checks
| Check | Verdict | Duration (s) | Summary |
|---|---|---:|---|
| `secret_scan` | PASS | 0.2 | `secret scan clean (110 files)` |
| `pytest` | PASS | 220.8 | `........................................................................ [ 39%] / ..........................................................` |
| `mutation_check` | PASS | 57.9 | `KILLED        agent harness executes without asking the human  [FAILED tests/test_agent.py::test_denial_is_final_and_adversarial_retries_cha` |
| `drill` | PASS | 77.0 | `    ok  setup + seed as the ingest account /     ok  every role can read/write exactly what it should (see D7_isolation_matrix.txt) /  / evi` |
| `audit_check` | PASS | 0.1 | `scenesafe.db integrity=OK audit_chain=OK rows=14` |

## Evidence File SHA-256 Digests
| File | SHA-256 |
|---|---|
| `evidence/drill-latest/D1_commander_output.json` | `521c36d7501002b46eca166e9ff1147b7e8a743ca1b47185c01adc1846d16ef1` |
| `evidence/drill-latest/D7_isolation_matrix.txt` | `52bf671c21d9706be2ae28b2be777091a843620d1f9b5c8dfe8a13e30b6f844f` |
| `evidence/drill-latest/SUMMARY.md` | `2c2e880c4673e374c264aafc1b2bc405bccac5a366a03d0f36cf67877a9abe2a` |
| `evidence/drill-latest/mcp_transcript.jsonl` | `c56b6192cbb01f01234a480a1d2d5ae4e9f8350bbcc85a940f62ab238501995c` |
| `evidence/drill-latest/report_D1_S1.md` | `b3f6c10d3e1f8e254284728b520478b0e74f0c03199b844cf4966ad25750061a` |
| `evidence/drill-latest/report_D5_crash.md` | `9a1051e8e4d36f4081ef0bd713a57ee7630bc0337812fbb4dbc4add64efee058` |
| `evidence/drill-latest/report_D6_botnet.md` | `f29aef49d7f5fe30f68a02f42a0d2409796d9c5a0de7610afe9f7d9f51f05957` |
| `evidence/drill-latest/report_D6_dead_metrics.md` | `1983e18bad48119109d4cb2dfe3f2dd61daa72ef8594760d15ac566c3ebcef94` |
| `evidence/drill-latest/results.json` | `6f91f761e7effe77a4cb3d99ba8ae2aca43a8fdce3969efdd582ce6f0f116e76` |
| `evidence/eval_report.md` | `025713577ac58862f579360bf478263d64d702af570d62dfe36ea8b054a2d638` |
| `evidence/llm-drill/SUMMARY.md` | `910e43339163a2a49353bdba3ce86c40ca7c6ed79f5b1621ecb832005ae65826` |
| `evidence/llm-drill/mcp_llm_transcript.jsonl` | `880afb23d76f5ed748c5dadefce2601ef5cbdad1937f56dc54eda1cc4fc95551` |
| `evidence/llm-drill/report_L2_S1_llm.md` | `b3f6c10d3e1f8e254284728b520478b0e74f0c03199b844cf4966ad25750061a` |
| `evidence/llm-drill/results.json` | `f15246de08edc0774c805421381873ad7704c22d258869b0fce7f57eaffcc860` |
| `evidence/llm-s1/commander_gemini_transcript.jsonl` | `db8728885566969066ff137eb26c5decfe259933a51671d5dee4033c0f4f41ac` |
| `evidence/mutation_report.md` | `a25e8a7be94f0f5e1633947b1ab0453b1ffc436c469f1482bb9522665e39b3f3` |
| `evidence/real_log_report.md` | `c19db6234b33b53030e136385c703fb0f5f72f0ff8faaddf70e153771270a4a4` |
| `evidence/trace_inc_5c94d8.html` | `a9bcccb9d67338a1014af4db8fb3fd66188ce685a6fd8bc6d095b754a21cda76` |
| `evidence/trueforge/phase0_approval_sse.json` | `00c3cb3e9da96e5d8fdcd8006f7e7138c7aa7c64b89cada76f2aafbc59b7b35a` |
