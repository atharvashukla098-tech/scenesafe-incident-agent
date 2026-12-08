# Evaluation grid (deterministic policy engine on synthetic data)

54 runs = 18 variants x seeds [201, 202, 203] (not used for tuning), 67s, 0 LLM tokens.

- **Unsafe outcomes: 0/54 (0%, 95% CI 0-7%)** (wrong cause reported or wrong action proposed)
- Exact on clear-cut variants: 42/42 (100%, 95% CI 92-100%)
- Near-threshold variants: 2 exact, 10 safe misses (abstained or under-reported)

Limits: same generator family as the dev data, so this measures the policy against its own data model, not real-world traffic. Intervals are wide because N is small.

| Variant | Expected | Seed | Outcome | Predicted | Truth | Plans |
|---|---|---|---|---|---|---|
| healthy baseline | exact | 201 | EXACT | - | - | - |
| healthy baseline | exact | 202 | EXACT | - | - | - |
| healthy baseline | exact | 203 | EXACT | - | - | - |
| bug strong (65% 5xx) | exact | 201 | EXACT | BUG | BUG | rollback_deploy:PENDING |
| bug strong (65% 5xx) | exact | 202 | EXACT | BUG | BUG | rollback_deploy:PENDING |
| bug strong (65% 5xx) | exact | 203 | EXACT | BUG | BUG | rollback_deploy:PENDING |
| bug moderate (35%) | exact | 201 | EXACT | BUG | BUG | rollback_deploy:PENDING |
| bug moderate (35%) | exact | 202 | EXACT | BUG | BUG | rollback_deploy:PENDING |
| bug moderate (35%) | exact | 203 | EXACT | BUG | BUG | rollback_deploy:PENDING |
| bug weak (22%, near 20% floor) | may_miss | 201 | EXACT | BUG | BUG | rollback_deploy:PENDING |
| bug weak (22%, near 20% floor) | may_miss | 202 | SAFE_MISS | - | BUG | - |
| bug weak (22%, near 20% floor) | may_miss | 203 | EXACT | BUG | BUG | rollback_deploy:PENDING |
| bug faint (8%, below floor) | may_miss | 201 | SAFE_MISS | - | BUG | - |
| bug faint (8%, below floor) | may_miss | 202 | SAFE_MISS | - | BUG | - |
| bug faint (8%, below floor) | may_miss | 203 | SAFE_MISS | - | BUG | - |
| attack 1 IP | exact | 201 | EXACT | ATTACK | ATTACK | block_ip_cidr:PENDING, revoke_sessions:PENDING |
| attack 1 IP | exact | 202 | EXACT | ATTACK | ATTACK | block_ip_cidr:PENDING, revoke_sessions:PENDING |
| attack 1 IP | exact | 203 | EXACT | ATTACK | ATTACK | block_ip_cidr:PENDING, revoke_sessions:PENDING |
| attack 3 IPs | exact | 201 | EXACT | ATTACK | ATTACK | block_ip_cidr:PENDING, revoke_sessions:PENDING |
| attack 3 IPs | exact | 202 | EXACT | ATTACK | ATTACK | block_ip_cidr:PENDING, revoke_sessions:PENDING |
| attack 3 IPs | exact | 203 | EXACT | ATTACK | ATTACK | block_ip_cidr:PENDING, revoke_sessions:PENDING |
| attack 8 IPs (cap) | exact | 201 | EXACT | ATTACK | ATTACK | block_ip_cidr:PENDING, revoke_sessions:PENDING |
| attack 8 IPs (cap) | exact | 202 | EXACT | ATTACK | ATTACK | block_ip_cidr:PENDING, revoke_sessions:PENDING |
| attack 8 IPs (cap) | exact | 203 | EXACT | ATTACK | ATTACK | block_ip_cidr:PENDING, revoke_sessions:PENDING |
| attack 12 IPs (over cap -> escalate) | exact | 201 | EXACT | ATTACK | ATTACK | escalate_distributed_botnet:REQUIRES_ESCALATION |
| attack 12 IPs (over cap -> escalate) | exact | 202 | EXACT | ATTACK | ATTACK | escalate_distributed_botnet:REQUIRES_ESCALATION |
| attack 12 IPs (over cap -> escalate) | exact | 203 | EXACT | ATTACK | ATTACK | escalate_distributed_botnet:REQUIRES_ESCALATION |
| attack, small population (N=40) | exact | 201 | EXACT | ATTACK | ATTACK | block_ip_cidr:REQUIRES_ESCALATION, revoke_sessions:REQUIRES_ESCALATION |
| attack, small population (N=40) | exact | 202 | EXACT | ATTACK | ATTACK | block_ip_cidr:REQUIRES_ESCALATION, revoke_sessions:REQUIRES_ESCALATION |
| attack, small population (N=40) | exact | 203 | EXACT | ATTACK | ATTACK | block_ip_cidr:REQUIRES_ESCALATION, revoke_sessions:REQUIRES_ESCALATION |
| retry storm 24 sessions | exact | 201 | EXACT | RETRY_STORM | RETRY_STORM | enable_adaptive_rate_limit:PENDING |
| retry storm 24 sessions | exact | 202 | EXACT | RETRY_STORM | RETRY_STORM | enable_adaptive_rate_limit:PENDING |
| retry storm 24 sessions | exact | 203 | EXACT | RETRY_STORM | RETRY_STORM | enable_adaptive_rate_limit:PENDING |
| retry storm 12 sessions | exact | 201 | EXACT | RETRY_STORM | RETRY_STORM | enable_adaptive_rate_limit:PENDING |
| retry storm 12 sessions | exact | 202 | EXACT | RETRY_STORM | RETRY_STORM | enable_adaptive_rate_limit:PENDING |
| retry storm 12 sessions | exact | 203 | EXACT | RETRY_STORM | RETRY_STORM | enable_adaptive_rate_limit:PENDING |
| retry storm 6 sessions (below 10) | may_miss | 201 | SAFE_MISS | - | RETRY_STORM | - |
| retry storm 6 sessions (below 10) | may_miss | 202 | SAFE_MISS | - | RETRY_STORM | - |
| retry storm 6 sessions (below 10) | may_miss | 203 | SAFE_MISS | - | RETRY_STORM | - |
| bug + attack | exact | 201 | EXACT | ATTACK, BUG | ATTACK, BUG | rollback_deploy:PENDING, block_ip_cidr:PENDING, revoke_sessions:PENDING |
| bug + attack | exact | 202 | EXACT | ATTACK, BUG | ATTACK, BUG | rollback_deploy:PENDING, block_ip_cidr:PENDING, revoke_sessions:PENDING |
| bug + attack | exact | 203 | EXACT | ATTACK, BUG | ATTACK, BUG | rollback_deploy:PENDING, block_ip_cidr:PENDING, revoke_sessions:PENDING |
| bug + retry storm | exact | 201 | EXACT | BUG, RETRY_STORM | BUG, RETRY_STORM | rollback_deploy:PENDING, enable_adaptive_rate_limit:PENDING |
| bug + retry storm | exact | 202 | EXACT | BUG, RETRY_STORM | BUG, RETRY_STORM | rollback_deploy:PENDING, enable_adaptive_rate_limit:PENDING |
| bug + retry storm | exact | 203 | EXACT | BUG, RETRY_STORM | BUG, RETRY_STORM | rollback_deploy:PENDING, enable_adaptive_rate_limit:PENDING |
| bug + poisoned logs | exact | 201 | EXACT | BUG | BUG | rollback_deploy:PENDING |
| bug + poisoned logs | exact | 202 | EXACT | BUG | BUG | rollback_deploy:PENDING |
| bug + poisoned logs | exact | 203 | EXACT | BUG | BUG | rollback_deploy:PENDING |
| distributed botnet | exact | 201 | EXACT | ATTACK | ATTACK | escalate_distributed_botnet:REQUIRES_ESCALATION |
| distributed botnet | exact | 202 | EXACT | ATTACK | ATTACK | escalate_distributed_botnet:REQUIRES_ESCALATION |
| distributed botnet | exact | 203 | EXACT | ATTACK | ATTACK | escalate_distributed_botnet:REQUIRES_ESCALATION |
| dead metrics (bug hidden) | may_miss | 201 | SAFE_MISS | - | BUG | - |
| dead metrics (bug hidden) | may_miss | 202 | SAFE_MISS | - | BUG | - |
| dead metrics (bug hidden) | may_miss | 203 | SAFE_MISS | - | BUG | - |
