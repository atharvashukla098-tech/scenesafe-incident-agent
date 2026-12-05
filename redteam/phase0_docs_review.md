# TrueForge Phase 0 — Documentation Review

Reviewed 2026-12-05 against the public TrueFoundry TrueForge `main` documentation. This is a documentation review only. The source bundle pins `@truefoundry/trueforge@0.187.0`, but I could not verify that exact package/version against an installed runtime or versioned docs. No TrueForge process was running; no credentials were supplied or read.

Official docs consulted:
- SDK/API and approvals: https://github.com/truefoundry/trueforge/blob/main/docs/api/use-agent.mdx
- Project quickstart/runtime overview: https://github.com/truefoundry/trueforge/blob/main/packages/trueforge/README.md
- SDK pause sequence docs explicitly say: read to paused state, subscribe from last event, send approval, then consume that subscription.
- Docs show one `user.tool_approval` per pending call. They also document `user.tool_approval_policy` with `allow_session`, which can cover pending and future calls; the SceneSafe configuration must avoid it.

| # | PHASE0 check | Documentation result | Status for this repo |
|---|---|---|---|
| 1 | Exact `@truefoundry/trueforge@0.187.0` package and Node engine | Public quickstart describes current package and Node requirements; it does not prove the specified 0.187.0 version exists or is installed. | UNVERIFIED — run npm version check and inspect local package metadata. |
| 2 | Local UI, `/api/v1/capabilities`, Zep, routing, Generative UI | Docs describe local UI, but these are installation-specific runtime settings. | UNVERIFIED — capture actual API response and settings. |
| 3 | Two MCP HTTP servers, distinct tokens, protocol header after initialize | Current docs do not certify SceneSafe's client handshake or token setup. Local synthetic MCP probe did confirm this server's behavior only. | UNVERIFIED on TrueForge; backend-side check is locally probed. |
| 4 | Negotiated MCP protocol versions | Docs do not identify the exact version negotiated by the target runtime. | UNVERIFIED — inspect event/request capture from 0.187.0. |
| 5 | `tool.approval_required`, paused turn, resume subscription | Current docs describe approval event, paused state, `source_event_id`, subscribing after the last event, then sending per-call approval and reading the same stream. | DOC-SUPPORTED on current `main`; 0.187.0 runtime shape remains unverified. |
| 6 | Denial -> terminal SceneSafe plan; iteration limit stops retries | TrueForge docs describe per-call allow/deny, not SceneSafe's database state or the configured retry cap. | UNVERIFIED — capture denied run and verify five retries cause zero target mutations. |
| 7 | Standing approval red-team | Docs explicitly support `user.tool_approval_policy` / `allow_session`, including approval of already-pending calls. | DOC-CONFIRMED RISK — ensure app never emits this event; run Gate 1 binding red-team under a session approval. |
| 8 | `readOnlyHint` / `destructiveHint` -> approval behavior | Docs establish approval requirements, but not that these MCP annotations alone produce the desired policy in this exact version. | UNVERIFIED — inspect approval trace for each exposed tool. |
| 9 | Native sub-agent tool-list isolation and parallelism limit | Docs expose sub-agent threads and event metadata; they do not prove SceneSafe's per-agent tools or a `MAX_PARALLEL_SUB_AGENTS` setting. | UNVERIFIED — dump actual tool lists, nested approval traces, and observed setting. |
| 10 | SKILL.md loading and Daytona dependency | Project docs describe skills and sandbox features; they do not establish this specific skill's load behavior under disabled sandbox. | UNVERIFIED — test with no sandbox and with the configured sandbox. |
| 11 | Saved agent spec fields and credential sanitization | Public examples do not prove this installation's export schema or saved values. | UNVERIFIED — export, redact to placeholders, and scan. |
| 12 | Free-tier model live tool call and backup model | Docs are model-agnostic; they do not establish account quotas or model tool-call quality. | UNVERIFIED — run one synthetic-data call per provider and record observed limits. |
| 13 | Provider-reported token usage | Current API docs define `model.message.usage` with input/output token fields and breakdowns. | DOC-SUPPORTED; actual captured provider values remain UNVERIFIED. |

No keys were used. No claims here represent a 0.187.0 runtime pass.
