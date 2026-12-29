# Enterprise Readiness Assessment — berry-check

**Verdict:** I would **use berry-check in enterprise today as a complementary pre-ship gate**, alongside existing SAST/DAST and CI gates. All 6 recall gaps from the initial seeded-fixture assessment are now closed. It is **not yet suitable as the sole enterprise ship-gate** — residual recall gaps remain on indirect webhook handlers, MCP binds, and generic secrets.

## Method

Ran `npx berry-check <fixture> --strict --oss-only --format json` against a representative enterprise SaaS fixture seeded with real vulnerabilities:

- Hardcoded Stripe live key (`sk_live_...`)
- Billing webhook without `event.id` idempotency
- AI LLM route without `max_tokens` (Denial of Wallet)
- Unbounded `while(true)` agent loop
- MCP stdout pollution + `0.0.0.0` bind
- CORS `origin: '*'` + `credentials: true`
- Hardcoded JWT secret
- Dockerfile `:latest`, root user, no HEALTHCHECK

## What berry-check catches (recall ✅ — after Phase 1 fixes)

All 6 previously-missed issues are now detected after closing surface activation + native analyzer recall gaps:

| Issue | Detected by | Severity |
|---|---|---|
| Hardcoded Stripe live key | gitleaks | critical |
| Hardcoded / fallback JWT secret | berry:auth-weak-jwt-secret | critical |
| Docker root user | trivy | high |
| Docker `:latest` image tag | trivy | medium |
| No HEALTHCHECK | trivy | low |
| AI LLM without `max_tokens` | berry:ai-unbounded-tokens | medium |
| Unbounded AI `while(true)` agent loop | berry:ai-unbounded-agent-loop | medium |
| Billing webhook without `event.id` idempotency | berry:billing-missing-idempotency | high |
| MCP stdout pollution (`console.log` in stdio) | berry:mcp-stdio-stdout-pollution | high |
| CORS `origin: '*'` + `credentials: true` | berry:auth-cors-wildcard-credentials | high |
| No test infrastructure | ai-shipcheck | high |
| Dockerfile present but hadolint missing | unverifiedChecks (`UNV-MISSING-HADOLINT`) | — |

Verdict: **NO-GO, exit 1** — correctly blocks on hardcoded secrets and Docker issues.

## What berry-check still misses (recall ⚠️ — residual gaps)

| Issue | Why | Gap |
|---|---|---|
| Billing webhook unsigned (no signature verification) | Requires the webhook handler to be detected as a route handler; generic `handleWebhook` functions called indirectly may be missed | Broadened webhook detection helps but indirect handlers remain hard |
| MCP unauthenticated `0.0.0.0` bind | Requires `listen(0.0.0.0)` call pattern; string assignments like `bind = "0.0.0.0:8080"` are not flagged | Pattern-based, not runtime |
| MCP tool poisoning | Requires `<IMPORTANT>` / hidden instruction markers in tool descriptions | Only catches obvious injection markers |
| Generic secrets (non-Stripe patterns) | gitleaks pattern-based | Pattern coverage limited |

## Enterprise concerns (status)

| Concern | Status |
|---|---|
| **CI/CD integration** | ✅ `.github/workflows/berrycheck.yml` runs ship gate on push/PR, uploads SARIF to code-scanning |
| **Remediation playbook** | ✅ `--fix-plan` flag aggregates findings by root cause with remediation + PR body template |
| **Adapter version staleness** | ✅ `refresh-pins.yml` now fails CI on binary pin drift |
| **Post-deploy runtime monitoring** | ✅ `probe` command extends Checkly (uptime, TLS, webhook rejection, container restart/OOM, rollback dry-run) |
| **Honesty** | ✅ Strong: `n/a` / `not assessed` / `unverified` instead of false `clean` |
| **Determinism** | ✅ Gitleaks timeout fixed; blocking counts stable across runs |
| **License safety** | ✅ Copyleft tools isolated subprocess-only, blocked under `--oss-only` |
| **Self-sufficiency** | ✅ Runs on bare Node (no language runtimes required); binary cache + OSV native |

## Bottom line (updated)

Use berry-check in enterprise **today** as a complementary pre-ship gate (supply-chain, Docker, secrets, AI token caps, MCP, billing) alongside your existing SAST/DAST and CI gate. All 6 recall gaps from the initial assessment are now closed. The `probe`/Checkly extension closes the post-deploy runtime gap, making berry-check + Checkly a credible full dev path.

For use as the **sole** enterprise ship-gate, close the residual recall gaps (indirect webhook handlers, MCP binds, generic secrets) and add broader language coverage (Python AST depth, Go/Rust source rules).
