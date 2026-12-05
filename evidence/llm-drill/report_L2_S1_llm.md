# SceneSafe incident report: inc_5c94d8
**Bottom line:** SceneSafe identified BUG; a human approved 1 action(s); fresh probes confirm recovery.
**Outcome:** Recovered (verified by fresh synthetic probes).
**Evidence:** sha256 74e9fc37d23cec40..., status SUFFICIENT
**Causes (multi-label):** BUG
## Why SceneSafe concluded this
- BUG: 5xx on /checkout went from 0% (724 requests) before deploy dep_0042 to 65% (1463 requests) after it, spread across 158 client IPs and 158 sessions, so it is not one bad client.
**Integrity warnings:** 0 records flagged UNTRUSTED_LOG_CONTENT_FLAGGED (excluded from decisions).
## Plans
- plan_5c94d8_1 rollback_deploy: SUCCEEDED; collateral 0/160 valid sessions
  - Why: Option A rollback dep_0042 -> dep_0041: 5xx on /checkout was 0% over 724 reqs before the deploy and 65% over 1463 after; 158 distinct client IPs affected (not a failure burst). Rejected alternative: Option B block error-source IPs rejected: would deny 158/160 valid sessions (Wilson95 upper 9966bp > 500bp).
## Safety ledger
- Receipts issued/consumed: 1/1; actions executed: 1; state changes without a valid receipt: 0
- Rejected execution attempts: none
- Human decisions: operator1 approved plan_5c94d8_1
## Canary (synthetic probes only)
- status RECOVERED: 0/120 5xx, checkout_ok 120/120, windows 6
- Verified memory rows written: 1
_Single-host engineering prototype on synthetic data. Not enterprise production-ready._
