# SceneSafe incident report: inc_75a72f
**Bottom line:** SceneSafe identified BUG; a human approved 1 action(s); fresh probes confirm recovery.
**Outcome:** Recovered (verified by fresh synthetic probes).
**Evidence:** sha256 210084d04261704e..., status SUFFICIENT
**Causes (multi-label):** BUG
## Why SceneSafe concluded this
- BUG: 5xx on /checkout went from 0% (657 requests) before deploy dep_0042 to 63% (1434 requests) after it, spread across 159 client IPs and 159 sessions, so it is not one bad client.
**Integrity warnings:** 0 records flagged UNTRUSTED_LOG_CONTENT_FLAGGED (excluded from decisions).
## Plans
- plan_75a72f_1 rollback_deploy: SUCCEEDED; collateral 0/160 valid sessions
  - Why: Option A rollback dep_0042 -> dep_0041: 5xx on /checkout was 0% over 657 reqs before the deploy and 63% over 1434 after; 159 distinct client IPs affected (not a failure burst). Rejected alternative: Option B block error-source IPs rejected: would deny 159/160 valid sessions (Wilson95 upper 9989bp > 500bp).
## Safety ledger
- Receipts issued/consumed: 1/1; actions executed: 1; state changes without a valid receipt: 0
- Rejected execution attempts: {'receipt_replayed': 1}
- Human decisions: operator1 approved plan_75a72f_1
## Canary (synthetic probes only)
- status RECOVERED: 0/120 5xx, checkout_ok 120/120, windows 6
- Verified memory rows written: 1
_Single-host engineering prototype on synthetic data. Not enterprise production-ready._
