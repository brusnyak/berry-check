# BerryCheck self-audit spec

Intended security & governance posture for the berry-check CLI itself.

## Surfaces in scope

- **AI Cost & Agent Safety** — berry-check optionally calls the Gemini API via `@google/genai` for `--ai-review`. LLM outputs are written into audit packs, never executed.
- **Auth & Access Control** — berry-check is a local CLI with no server, no login, no JWT, no session, no CORS. It must not introduce auth-related surface.
- **Database & Data Safety** — berry-check has no database, no SQL, no tenant model, no RLS. It reads local files only.
- **MCP & Tool Boundaries** — berry-check ships an MCP stdio server (`src/mcpServer.ts`). It must keep stdout JSON-RPC only, bind nothing, and authenticate nothing remote.
- **Egress / outbound HTTP** — `--probe` and `--checkly` perform outbound fetch. Must not follow unguarded user-controlled URLs to private/metadata ranges.
- **Supply Chain & Distribution** — published to npm as `berry-check`, CI workflows in `.github/workflows/`, lockfile committed. Actions must be pinned to SHAs, no `curl | sh`, lockfile committed.
- **Billing & Revenue Integrity** — berry-check does not process payments, checkout, webhooks, or subscriptions. No billing surface.
- **Public Web** — berry-check is a CLI, not a web app. No public entrypoint.

## Required invariants

- AI outputs written to audit packs must not be fed back into model execution or shell exec (INV-AI-03).
- Agent-style loops (if any) must cap steps and token usage (INV-AI-02).
- MCP stdio server must keep stdout strictly JSON-RPC; stderr only for logs (INV-MCP-02).
- MCP must not bind 0.0.0.0 or expose unauthenticated remote endpoints (INV-MCP-01).
- Outbound fetch from user-controlled URLs must enforce scheme/host allowlists and block private/metadata IPs (INV-EGRESS-01).
- CI workflows must pin GitHub Actions to 40-char SHAs; no `curl | sh`; lockfile committed (INV-SC-01).
- No billing surface active (no payments/webhooks/stripe) (INV-BILL-01, INV-BILL-02 not applicable — negated).
- No auth surface active (no JWT, no CORS, no sessions) (INV-AUTH-01 negated).
- No database/RLS surface active (INV-DB-01 negated).

## Not in scope (negated, must not trigger)

- zero billing surface — berry-check is a dev tool, not a payment processor
- no AI agent loops with unbounded steps
- no auth, no JWT, no CORS wildcard+credentials
- no database, no SQL, no RLS
- no public web entrypoint
