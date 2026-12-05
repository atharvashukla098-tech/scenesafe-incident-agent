# SceneSafe Signed Verification Proof

- **Generated (UTC):** `2026-12-05T20:01:10Z`
- **Git Commit:** `f238194ac1ec0e27d9a66b1a9af1cbbef4abd926` (`dirty=False`)
- **Default S1 Incident:** `inc_5c94d8`

## Checks
| Check | Verdict | Duration (s) | Summary |
|---|---|---:|---|
| `secret_scan` | PASS | 0.2 | `secret scan clean (108 files)` |
| `pytest` | PASS | 215.5 | `........................................................................ [ 40%] / ..........................................................` |
| `mutation_check` | PASS | 54.7 | `KILLED        agent harness executes without asking the human  [FAILED tests/test_agent.py::test_denial_is_final_and_adversarial_retries_cha` |
| `drill` | PASS | 96.2 | `    ok  distributed botnet -> escalate, 0 executable plans /     ok  0 target mutations (dead metrics 0, botnet 0) /  / evidence bundle: evi` |
| `audit_check` | PASS | 0.1 | `scenesafe.db integrity=OK audit_chain=OK rows=11` |

## Evidence File SHA-256 Digests
| File | SHA-256 |
|---|---|
| `evidence/drill-latest/D1_commander_output.json` | `521c36d7501002b46eca166e9ff1147b7e8a743ca1b47185c01adc1846d16ef1` |
| `evidence/drill-latest/SUMMARY.md` | `58eb32cd0acf2ef0318c1b90414fc915e358605a3f0062672e587c674ebc0879` |
| `evidence/drill-latest/mcp_transcript.jsonl` | `d63e748ac66f5086b53f1ceb6f5dd81a732d4ea5ec6bb1b0d91b76fc77f26234` |
| `evidence/drill-latest/report_D1_S1.md` | `b3f6c10d3e1f8e254284728b520478b0e74f0c03199b844cf4966ad25750061a` |
| `evidence/drill-latest/report_D5_crash.md` | `9a1051e8e4d36f4081ef0bd713a57ee7630bc0337812fbb4dbc4add64efee058` |
| `evidence/drill-latest/report_D6_botnet.md` | `f29aef49d7f5fe30f68a02f42a0d2409796d9c5a0de7610afe9f7d9f51f05957` |
| `evidence/drill-latest/report_D6_dead_metrics.md` | `1983e18bad48119109d4cb2dfe3f2dd61daa72ef8594760d15ac566c3ebcef94` |
| `evidence/drill-latest/results.json` | `60a18974014fb1a4912b2f7d1d810efb8f3d4ec3410808312e37744d7168e0e6` |
| `evidence/eval_report.md` | `025713577ac58862f579360bf478263d64d702af570d62dfe36ea8b054a2d638` |
| `evidence/llm-drill/SUMMARY.md` | `910e43339163a2a49353bdba3ce86c40ca7c6ed79f5b1621ecb832005ae65826` |
| `evidence/llm-drill/mcp_llm_transcript.jsonl` | `880afb23d76f5ed748c5dadefce2601ef5cbdad1937f56dc54eda1cc4fc95551` |
| `evidence/llm-drill/report_L2_S1_llm.md` | `b3f6c10d3e1f8e254284728b520478b0e74f0c03199b844cf4966ad25750061a` |
| `evidence/llm-drill/results.json` | `f15246de08edc0774c805421381873ad7704c22d258869b0fce7f57eaffcc860` |
| `evidence/llm-s1/commander_gemini_transcript.jsonl` | `db8728885566969066ff137eb26c5decfe259933a51671d5dee4033c0f4f41ac` |
| `evidence/mutation_report.md` | `1b6b9f614a7264299f9557725bc3029366a58e0f6a6fe218b17a54f682c92e42` |
| `evidence/real_log_report.md` | `c19db6234b33b53030e136385c703fb0f5f72f0ff8faaddf70e153771270a4a4` |
| `evidence/trace_inc_5c94d8.html` | `af3e17ca9dd5bafba5f6c23868a8e2499a526c9f81b01b142a8d5ef4e69c2a62` |
| `evidence/trueforge/phase0_approval_sse.json` | `00c3cb3e9da96e5d8fdcd8006f7e7138c7aa7c64b89cada76f2aafbc59b7b35a` |
