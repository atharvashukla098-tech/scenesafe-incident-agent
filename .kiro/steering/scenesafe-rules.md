---
inclusion: always
---

# SceneSafe Engineering & Hackathon Discipline

1. **Read first, never guess APIs.** Before calling `@truefoundry/trueforge`, MCP SDKs, or any external library, inspect the installed package types and official docs. Never invent flags, event names, or config fields.
2. **Smallest solution that works.** Build only what Code Relay 5.0 needs before Dec 11. Use TrueForge's built-in Chat UI. No custom React frontend.
3. **Vertical slice first.** Finish Phase 0 runtime checks, then S1 (bad deploy, evidence hash, diagnosis, Gate 1 receipt, Gate 2 TrueForge approval, exact rollback, fresh-probe canary) before S3, S4, S5, S6.
4. **Verify before claiming done.** After every edit, run pytest or the relevant check and read the real output.
5. **If stuck, change approach.** Never repeat the same failing command more than twice. Diagnose from logs and source.
6. **Security and ground rules.**
   - `.env`, token/key files, SQLite DBs, and synthetic `incidents/` go in `.gitignore` before commit #1.
   - Synthetic data against `127.0.0.1` `target-shop` only.
   - `scenesafe.db` (SQLite WAL) stays separate from TrueForge's internal DB.
   - Signing keys and `scenesafe-act` write tokens never reach the LLM or browser JS.
