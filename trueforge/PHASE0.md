# Phase 0: runtime checks that need a networked machine

The backend was built in a sandbox with no npm/pip/LLM access, so nothing below could be run there.
Everything marked UNVERIFIED must be confirmed on your machine against the installed
`@truefoundry/trueforge@0.187.0` types and docs (give your assistant TrueFoundry's `llms.txt`). Do not guess names.
Save raw output under `captures/raw/` (gitignored) and only commit sanitized copies.

## Setup
```
python scripts/bootstrap.py && python scripts/seed.py && python scripts/update_manifest.py
python scripts/run_all.py S1          # waf, target-shop, scenesafe-ro (8201), scenesafe-act (8202)
```
Node >= 22.14, loopback only, local non-NFS/non-OneDrive disk. Install with `npm ci` from a committed lockfile.
Do not add `-sdk`, `-ui`, `-core` as direct deps unless code imports them. Label any rc/pre-release pin honestly.

## Checklist (record observed output for each)
| # | Check | Status |
|---|---|---|
| 1 | `npm view @truefoundry/trueforge@0.187.0 version` exists; Node engine range | UNVERIFIED |
| 2 | Boot Chat UI on 127.0.0.1; snapshot `GET /api/v1/capabilities`; Zep memory unconfigured, auto model-routing OFF, generative_ui OFF | UNVERIFIED |
| 3 | Add both MCP servers over HTTP with distinct bearer tokens. Confirm TrueForge's MCP client sends `MCP-Protocol-Version` on every post-initialize request (our servers reject without it) | UNVERIFIED |
| 4 | Which versions TrueForge negotiates; if not in `SUPPORTED_MCP_VERSIONS` (scenesafe/config.py), add it | UNVERIFIED |
| 5 | Dummy `@destructive` tool: capture `tool.approval_required` and `turn.update` paused-state SSE shapes. Subscribe to the paused turn from the latest event id BEFORE sending `user.tool_approval`; then confirm the trusted MCP client can obtain a fresh Gate 2 capability after each approval and send `X-SceneSafe-Gate2-Approval` without placing it in model context or transcripts | UNVERIFIED |
| 6 | What the harness does on denial: confirm the agent can then call `deny_plan`; confirm `iteration_limit` stops 5 prompted retries (backend already returns 403 `plan_denied` for each) | UNVERIFIED |
| 7 | Gate 2 red-team: with a valid Gate 1 receipt and `SCENESAFE_ACT_TOKEN`, call `execute_plan` directly without the Gate 2 header and expect `gate2_missing`; then test a valid, expired, mismatched and replayed capability | UNVERIFIED |
| 8 | Does `readOnlyHint` / `destructiveHint` drive `is_approval_required`? Inspect a trace. Our annotations: RO tools readOnly=true, `execute_plan`/`deny_plan` readOnly=false destructive=true | UNVERIFIED |
| 9 | Sub-agent live tool list (dump it); confirm Ops/Security only see `scenesafe-ro`; confirm max parallelism setting name | UNVERIFIED |
| 10 | SKILL.md loading: does it require a sandbox (Daytona)? If yes, use an empty Daytona org, short-expiry key, sanitized aggregates only, zero SceneSafe keys or `scenesafe-act` tokens | UNVERIFIED |
| 11 | Saved agent spec: set compaction, truncation (4,000 tokens / 500-char preview), timeout, `skills[].preload`, `iteration_limit`; export; replace credential values with `${ENV_VAR}`; run `python scripts/secret_scan.py <file>` before committing | UNVERIFIED |
| 12 | One live free-tier LLM call with tool calling; record AI Studio limits seen on test day; test one backup model (Groq/Ollama) with tool calling | UNVERIFIED |
| 13 | Provider-reported token usage per turn (mark "estimate" until verified) | UNVERIFIED |

## Verified here (offline, `python -m pytest`)
Bearer 401, forged Host/Origin 403, initialize without version header OK and later POSTs rejected,
catalog-drift fail-closed, strict schemas, receipt forgery/tamper/expiry/replay/double-spend, DENIED terminal,
hard caps, CAS rollback with real ack loss, canary math, vault tamper detection.

## Mapping the offline harness to TrueForge (so the swap is mechanical)
| Harness (`scenesafe/agent/harness.py`) | TrueForge equivalent to configure |
|---|---|
| `commander_scripted` / `commander_llm`, attached to `scenesafe-ro` only | Commander agent, MCP server `scenesafe-ro` only, skill `evidence-first` |
| `_ops_subagent`, `_security_subagent`, `MAX_PARALLEL_SUB_AGENTS=2` | native read-only sub-agents with `scenesafe-ro` only |
| `approve_cb` before every write tool call plus local Gate 2 capability | per-call `tool.approval_required` -> one-time `user.tool_approval`; trusted MCP transport sends `X-SceneSafe-Gate2-Approval` after the pause |
| on denial: `deny_plan` once, then stop | denial handler; `iteration_limit` stops retries |
| `TOOL_OUTPUT_LIMIT = 4000` chars | truncation threshold / preview settings |
| `ITERATION_LIMIT = 12` | `iteration_limit` |
| `usage` from provider response | Metrics tab / turn events |

If TrueForge cannot be made to work on the day, the harness is the honest fallback for the demo: label it
"offline harness over the same MCP servers", never "TrueForge".
