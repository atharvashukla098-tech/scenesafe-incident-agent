# SceneSafe Signed Verification Proof

- **Generated (UTC):** `2026-12-11T17:14:10Z`
- **Git Commit:** `86f826f14151de0ebbdfe3a977e3a10853cd983c` (`dirty=False`)
- **Default S1 Incident:** `inc_5c94d8`

## Checks
| Check | Verdict | Duration (s) | Summary |
|---|---|---:|---|
| `secret_scan` | PASS | 0.2 | `secret scan clean (113 files)` |
| `pytest` | PASS | 236.0 | `........................................................................ [ 36%] / ..........................................................` |
| `mutation_check` | PASS | 56.2 | `KILLED        agent harness executes without asking the human  [FAILED tests/test_agent.py::test_denial_is_final_and_adversarial_retries_cha` |
| `drill` | PASS | 187.8 | `    ok  distributed botnet -> escalate, 0 executable plans /     ok  0 target mutations (dead metrics 0, botnet 0) /  / evidence bundle: evi` |
| `audit_check` | PASS | 0.1 | `scenesafe.db integrity=OK audit_chain=OK rows=0` |

## Evidence File SHA-256 Digests
| File | SHA-256 |
|---|---|
| `evidence/drill-latest/D1_commander_output.json` | `521c36d7501002b46eca166e9ff1147b7e8a743ca1b47185c01adc1846d16ef1` |
| `evidence/drill-latest/SUMMARY.md` | `b7cd6dbe22eb256828b6a5f480952c2c2aab56b5d5e03a583fab27c9f28390bd` |
| `evidence/drill-latest/mcp_transcript.jsonl` | `4e95adf93621074a11cf036b7db90694fcdb558e0526a2dc2dc1420dfe6e39db` |
| `evidence/drill-latest/report_D1_S1.md` | `b3f6c10d3e1f8e254284728b520478b0e74f0c03199b844cf4966ad25750061a` |
| `evidence/drill-latest/report_D5_crash.md` | `9a1051e8e4d36f4081ef0bd713a57ee7630bc0337812fbb4dbc4add64efee058` |
| `evidence/drill-latest/report_D6_botnet.md` | `f29aef49d7f5fe30f68a02f42a0d2409796d9c5a0de7610afe9f7d9f51f05957` |
| `evidence/drill-latest/report_D6_dead_metrics.md` | `1983e18bad48119109d4cb2dfe3f2dd61daa72ef8594760d15ac566c3ebcef94` |
| `evidence/drill-latest/results.json` | `60a18974014fb1a4912b2f7d1d810efb8f3d4ec3410808312e37744d7168e0e6` |
| `evidence/eval_report.md` | `8ee330f8d1c76cc471be982ea5322a3c7cb773116cf5144ca4f35f5fd4bdfd1e` |
| `evidence/llm-drill/SUMMARY.md` | `910e43339163a2a49353bdba3ce86c40ca7c6ed79f5b1621ecb832005ae65826` |
| `evidence/llm-drill/mcp_llm_transcript.jsonl` | `880afb23d76f5ed748c5dadefce2601ef5cbdad1937f56dc54eda1cc4fc95551` |
| `evidence/llm-drill/report_L2_S1_llm.md` | `b3f6c10d3e1f8e254284728b520478b0e74f0c03199b844cf4966ad25750061a` |
| `evidence/llm-drill/results.json` | `f15246de08edc0774c805421381873ad7704c22d258869b0fce7f57eaffcc860` |
| `evidence/llm-s1/commander_gemini_transcript.jsonl` | `db8728885566969066ff137eb26c5decfe259933a51671d5dee4033c0f4f41ac` |
| `evidence/mutation_report.md` | `49de1e754d42f4b3303ce7c03af6c25eadb8792f6e1e629315c5bf2d2942281b` |
| `evidence/real_log_report.md` | `c19db6234b33b53030e136385c703fb0f5f72f0ff8faaddf70e153771270a4a4` |
| `evidence/trace_inc_5c94d8.html` | `49a92069c92991b8a9eff07b598a41704bc08ca27a5e9a820cc8b7dc2b0834a9` |
| `evidence/trueforge/phase0_approval_sse.json` | `00c3cb3e9da96e5d8fdcd8006f7e7138c7aa7c64b89cada76f2aafbc59b7b35a` |
