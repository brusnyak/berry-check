# Competitive Research: BerryCheck vs. the Ship-Gate Landscape

**Date:** 2026-12-17
**Scope:** Multi-language code governance / ship-gate / AI-MCP safety / business-readiness CLIs
**Verdict:** BerryCheck's combination is **differentiated but narrow**; no single established tool covers its full scope, but several strong adjacent tools exist in each slice.

---

## 1. Executive Summary

BerryCheck combines five capabilities in one Node CLI:

1. **Adapter orchestration** — wraps gitleaks, trivy, ruff, npm-audit, osv-scanner, opengrep, tsc, ai-shipcheck, etc. with stack-driven routing
2. **Native surface analyzers** — billing integrity (raw-body order, webhook `event.id` idempotency, client-trusted pricing), AI "Denial of Wallet" (max_tokens, unthrottled routes, unbounded agent loops), MCP hygiene (stdio stdout pollution, 0.0.0.0 binds), Auth (CORS+credentials, JWT secrets, TLS bypass)
3. **Honest category scoring** — clean/findings/not-assessed/n/a, no invented scores
4. **Bounded audit pack** + optional AI review
5. **Ship-gate exit codes** — GO / CONDITIONAL GO / NO-GO

**No existing tool covers all five.** The closest competitors each own one slice:

| Tool | Primary focus | Covers billing integrity? | Covers AI DoW? | Covers MCP hygiene? | Multi-language? | Honest scoring? | Self-sufficient on bare Node? |
|------|---------------|---------------------------|----------------|---------------------|-----------------|-----------------|-------------------------------|
| **BerryCheck** | Multi-language governance ship-gate | Yes | Yes | Yes | Yes (JS/TS/Py/Go) | Yes | Yes (binary cache + OSV native) |
| agents-shipgate (ThreeMoonsLab) | AI agent tool-surface readiness (MCP/OpenAPI/ADK/LangChain) | No | Partial | Yes | Python-centric | Yes | Yes (PyPI) |
| ai-shipcheck (sinceaihq) | JS/TS production readiness | Partial | Partial | No | JS/TS only | Yes | No (Node >=22) |
| portside-tools/shipgate | Version drift + changelog + git tag sync | No | No | No | No | N/A | No |
| Snyk / Mend / FOSSA / oss-review-toolkit | SCA + license compliance | No | No | No | Yes | Mixed | No (SCA needs runtimes) |
| Semgrep / Opengrep | SAST | No | No | No | Yes | Yes | No (needs semgrep-rules/opengrep binary) |
| Gitleaks / Secretlint | Secret scanning | No | No | No | Yes | Yes | No (needs Go/Python runtime) |
| Trivy / Grype | Container/IaC + SCA | No | No | No | Yes | Yes | No (needs Go binary) |
| promptfoo / garak | AI red-teaming | No | Yes (red-team) | No | No | Yes | No (needs Python) |

**Key finding:** BerryCheck's real differentiator is **billing integrity + AI DoW + MCP hygiene as native analyzers**, combined with honest category scoring and zero-binary self-sufficiency. `agents-shipgate` is the closest architectural neighbor (local-first, static, deterministic, MCP-aware) but targets AI *agent tool-surface readiness*, not full-stack governance. `ai-shipcheck` (already integrated as a BerryCheck adapter) targets JS/TS only and requires Node >=22.

BerryCheck fills a genuine gap: **a single, self-sufficient CLI that governs billing, AI cost/safety, MCP, auth, and supply-chain across JS/TS/Python/Go without requiring the user to install 5+ language runtimes.**

---

## 2. Closest Competitors in Detail

### agents-shipgate (ThreeMoonsLab)
- **Form:** PyPI package + CLI + GitHub Action (April 2026)
- **Scope:** MCP, OpenAPI, OpenAI Agents SDK, Anthropic Messages, Google ADK, LangChain/LangGraph, CrewAI, n8n, Conductor
- **Strengths:** Local-first, static (no LLM/network calls), deterministic Markdown/JSON/SARIF output, no signup
- **Gaps vs. BerryCheck:** No billing integrity, no AI "Denial of Wallet" cost controls (token caps, rate limits), no auth analysis (CORS/JWT/TLS), Python-centric (not self-sufficient on bare Node), no multi-language supply-chain orchestration
- **Verdict:** Adjacent, not a substitute. BerryCheck could adopt its manifest-driven tool-surface model for MCP.

### ai-shipcheck (sinceaihq)
- **Form:** npm package, Node >=22, `npx ai-shipcheck .`
- **Scope:** JS/TS, React/Next, Prisma, Supabase, Firebase, Stripe (63 rules)
- **Strengths:** Local-first, no API key, 63 production-readiness rules, already integrated as a BerryCheck adapter
- **Gaps vs. BerryCheck:** JS/TS only, Node >=22 (breaks BerryCheck's Node >=20 target), no Python/Go supply chain, no MCP hygiene, no billing-native rules beyond Stripe webhook detection
- **Verdict:** BerryCheck's best JS/TS SAST source; kept as an adapter, not a replacement.

### portside-tools/shipgate
- **Form:** CLI + MCP server + Skill
- **Scope:** Version drift, changelog sync, git tag synchronization, pre-release gate via `@saksia/proof`
- **Gaps vs. BerryCheck:** No security, no AI, no MCP hygiene, no billing, no auth
- **Verdict:** Different category (release operations, not governance)

### Snyk / Mend / FOSSA / oss-review-toolkit
- **Scope:** SCA, license compliance, container scanning
- **Gaps vs. BerryCheck:** Require language runtimes / network, no AI DoW, no MCP hygiene, no billing integrity, often score-based (not honest clean/not-assessed)
- **Verdict:** Complementary SCA sources, not substitutes

---

## 3. Is BerryCheck Reliable Enough to Enable Agents/Developers?

**Partially, with caveats.**

### What works (evidence from this session)
- `npx berry-check .` on berry-check itself: **CONDITIONAL GO, exit 0, 0 blocking, 0 unverified, 66 files** — self-sufficient on bare Node
- ShipCheck scan: **0 unverified**, all applicable static adapters ran (opengrep/trivy self-fetched via SHA-256-verified binary cache)
- Native analyzers: **15/15 unit tests pass** covering billing, AI, MCP, auth rules
- TypeScript typecheck clean; test suite 62/64 (2 pre-existing environmental failures unrelated to changes)

### Gaps to close before "shippable"
1. **No full AST parser** — analyzers use regex + brace matching. Multi-line handlers mostly handled by `extractRouteHandlers()`, but complex nested/arrow-function patterns can still false-positive or miss.
2. **osv-scanner path filtering** — fixed to honor `config.ignore`, but binary-cache downloads happen per-adapter without concurrency control.
3. **No CI/CD integration story** — no GitHub Action, no `.github/workflows` template, no SARIF upload to code-scanning.
4. **Adapter catalog drift** — pinned versions (gitleaks 8.30.1, trivy 0.77.0, etc.) will stale; needs an update mechanism.
5. **No remediation playbook output** — findings have remediation text but no aggregated fix plan.

---

## 4. Top 3 Recommended Next Features

1. **Bundle TypeScript Compiler API (or a minimal JS/TS AST) for native analyzers** — converts billing/aiLlm from regex to AST, slashing false positives on multi-line handlers. Accept the build-size cost (typescript ~30MB) since BerryCheck already depends on it as devDependency.
2. **GitHub Action + CI/CD templates** — `.github/workflows/berry-check.yml` that runs `npx berry-check . --strict --format sarif` and uploads to code-scanning; makes BerryCheck usable in unattended CI.
3. **Adapter version refresh mechanism** — a `--refresh-pins` command that re-fetches latest SHA-256 manifests from GitHub Releases for gitleaks/ruff/trivy/opengrep, keeping the binary cache current without code changes.

---

## Bottom Line

BerryCheck is **not redundant** — nothing else combines billing integrity + AI DoW + MCP hygiene + auth + multi-language adapter orchestration with honest scoring in a self-sufficient Node CLI. It is genuinely differentiated. To become "actually shippable," it needs a full AST parser, CI/CD integration, and a pin-refresh mechanism. The foundation (binary cache + OSV native + native analyzers) is solid and verified.
