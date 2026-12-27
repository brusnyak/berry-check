# Enterprise Readiness Assessment — berry-check

**Verdict:** I would **not** use berry-check as the sole enterprise ship-gate today. It is a strong **complementary** pre-ship governance tool, but it has recall and integration gaps that make it unsuitable as the only gate before an enterprise deploy.

## Method

Ran `npx berry-check <fixture> --strict --oss-only --format json` against a representative enterprise SaaS fixture (`/tmp/ent-fixture`) seeded with real vulnerabilities:

- Hardcoded Stripe live key (`sk_live_...`)
- Billing webhook without `event.id` idempotency
- AI LLM route without `max_tokens` (Denial of Wallet)
- Unbounded `while(true)` agent loop
- MCP stdio pollution + `0.0.0.0` bind
- CORS `origin: '*'` + `credentials: true`
- Hardcoded JWT secret
- Dockerfile `:latest`, root user, no HEALTHCHECK

## What berry-check catches (recall ✅)

| Issue | Detected by | Severity |
|---|---|---|
| Hardcoded Stripe live key | gitleaks | critical |
| Docker `:latest` image tag | trivy | medium |
| Docker root user | trivy | high |
| No HEALTHCHECK | trivy | low |
| AI LLM without `max_tokens` | berry native (`berry:ai-unbounded-tokens`) | medium |
| No test infrastructure | ai-shipcheck | high |
| Dockerfile present but hadolint missing | unverifiedChecks (`UNV-MISSING-HADOLINT`) | — |

Verdict: **NO-GO, exit 1** — correctly blocks on the hardcoded secret and Docker issues.

## What berry-check misses (recall ❌)

These are enterprise-relevant issues berry-check did **not** flag:

| Issue | Why missed | Gap |
|---|---|---|
| Billing webhook without `event.id` idempotency | Native billing analyzer is regex-based; doesn't trace webhook handler logic | Native analyzer recall |
| Unbounded AI `while(true)` agent loop | Native AI analyzer checks `max_tokens` only, not loop bounds | Native analyzer recall |
| MCP stdio pollution (`console.log` in stdio transport) | Native MCP analyzer regex-based | Native analyzer recall |
| MCP `0.0.0.0` bind | Native MCP analyzer regex-based | Native analyzer recall |
| CORS `origin: '*'` + `credentials: true` | Native auth analyzer regex-based | Native analyzer recall |
| Hardcoded JWT secret (non-Stripe pattern) | gitleaks only matches known secret patterns | Secret pattern coverage |

## Enterprise concerns beyond recall

| Concern | Status |
|---|---|
| **CI/CD integration** | No GitHub Action / `.github/workflows/berrycheck.yml` template; no SARIF upload to code-scanning. (Noted gap in COMPETITIVE_RESEARCH.md.) |
| **Remediation playbook** | Findings have remediation text but no aggregated fix plan or PR-ready patches. |
| **Adapter version staleness** | Pinned binaries (gitleaks 8.30.1, trivy 0.77.0, etc.) go stale; `--refresh-pins` exists but isn't wired to CI by default. |
| **Post-deploy runtime monitoring** | Was entirely absent; now addressed by the new `probe` command extending Checkly (opt-in, `--checkly` gated on `CHECKLY_API_KEY`). |
| **Honesty** | Strong: `n/a` / `not assessed` / `unverified` instead of false `clean`; non-JS categories never falsely clean. Verified by regression test. |
| **Determinism** | Strong: gitleaks timeout fix (GitHub issue #2) makes blocking counts stable across runs; self-scan identical ×3. |
| **License safety** | Copyleft tools (hadolint/shellcheck/cppcheck) run only as isolated subprocesses, blocked under `--oss-only`. |
| **Self-sufficiency** | Runs on bare Node (no language runtimes required); binary cache + OSV native. Good for enterprise air-gapped/limited-runtime environments. |

## What would need to change for me to use it in enterprise

1. **Boost native analyzer recall.** Replace regex-based billing/AI/MCP/auth analyzers with AST-aware analysis (oxc-parser is already bundled) so webhook idempotency, agent loops, MCP stdio pollution, CORS misconfig, and generic secrets are caught. Until then, berry-check cannot be the sole gate for business-logic correctness.
2. **Add CI/CD integration.** A `berry-check init --ci` GitHub Action workflow that runs `npx berry-check . --strict --format sarif` and uploads to code-scanning, plus SARIF upload step.
3. **Add a remediation playbook.** Aggregate findings into a fix plan (`--fix-plan`) with per-finding remediation + PR body template.
4. **Wire adapter refresh to CI.** Run `--refresh-pins` weekly via `refresh-pins.yml` and fail CI if pinned adapters drift, so enterprise isn't running stale scanner versions.
5. **Cover the missed surfaces.** Add native rules for billing webhook `event.id` idempotency, AI unbounded loops, MCP stdio pollution/binds, CORS+credentials, and generic secret patterns beyond Stripe.

## Bottom line

Use berry-check in enterprise **today** as a complementary pre-ship gate (supply-chain, Docker, secrets, AI token caps) alongside your existing SAST/DAST and CI gate. Do **not** use it as the sole gate until native analyzer recall on business-logic issues (billing idempotency, MCP, auth CORS, agent loops) is raised and CI/CD integration + remediation playbook are added.

The `probe`/Checkly extension closes the post-deploy runtime gap, making berry-check + Checkly a credible full dev path (pre-ship static governance + post-deploy synthetic monitoring), but the pre-ship recall gaps above must be closed first.
