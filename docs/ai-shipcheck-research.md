# Research: ai-shipcheck v1.0.1, shipcheck/barrier-check landscape, and "ideal state" scoring

**Date:** 2026-12-21
**Scope:** ai-shipcheck v1.0.1 features/differentiation; similar tools (shipcheck, barrier check, project health scanners); whether an "ideal state" scoring model exists for developer tooling.
**Method:** Primary sources only — official README/docs/source, vendor pages, GitHub repositories. Secondary write-ups (AI Indigo reviews) treated as leads, not evidence.

---

## 1. ai-shipcheck v1.0.1 (sinceaihq) — features and differentiation

### Primary sources
- README: https://github.com/sinceaihq/ai-shipcheck/blob/main/README.md
- Scoring: https://github.com/sinceaihq/ai-shipcheck/blob/main/docs/SCORING.md
- Trust model: https://github.com/sinceaihq/ai-shipcheck/blob/main/docs/trust.md
- CLI reference: https://github.com/sinceaihq/ai-shipcheck/blob/main/docs/cli.md
- Rules catalogue: https://github.com/sinceaihq/ai-shipcheck/blob/main/docs/rules/README.md
- Limitations: https://github.com/sinceaihq/ai-shipcheck/blob/main/docs/LIMITATIONS.md
- GitHub Action (confirms v1.0.1 latest): https://github.com/marketplace/actions/ai-shipcheck
- Corpus/triage validation: https://github.com/sinceaihq/ai-shipcheck/blob/main/corpus/TRIAGE.md

### What it is
Local-first production-readiness scanner for JavaScript/TypeScript projects (React/Next.js, Prisma, Supabase, Firebase, Stripe, OpenAI, Anthropic, Vercel AI SDK, LangChain, tRPC, Vitest, Jest, Playwright, Cypress). "No signup · No API key · No source-code upload · Runs locally." Requires Node.js >= 22. Distributed as npm package `ai-shipcheck`; latest tag v1.0.1. Usage: `npx ai-shipcheck .`.

### Rule coverage
63 rules across 9 categories, each scored independently:
- Security — hardcoded credentials, secrets behind `NEXT_PUBLIC_`, eval, shell injection, open redirects, permissive CORS, TLS verification disabled, weak crypto
- Auth & Authorization — unauthenticated write routes, server actions without auth, browser-only privilege checks, unverified webhooks, unsigned JWTs, exposed service-role keys
- Database & Data Safety — missing RLS, `USING (true)` policies, SQL interpolation, deletes without filter, destructive migrations
- Reliability — swallowed errors, missing timeouts, unhandled rejections, retries without backoff, builds ignoring type errors
- Testing — no tests, missing CI test/build/typecheck, committed `.only`, server code without tests
- Observability — no error monitoring, console-only server logging, no React error boundary, swallowed errors
- Performance — unbounded queries, synchronous I/O in handlers, N+1 shapes, heavy client imports
- Accessibility — missing alt, click handlers on non-interactive elements, unlabelled controls, positive tabIndex
- AI Cost & Abuse Controls — unauthenticated/unrate-limited LLM endpoints, no token cap, request-controlled model selection, provider keys in the browser

Framework-specific rules run only when the framework is detected; monorepos supported via every `package.json` in the tree.

### Scoring model (public, pinned by unit tests in `tests/unit/scoring.test.ts`, constants in `src/scoring/weights.ts`)
1. Every category starts at 100.
2. Each fired rule deducts points by severity, confidence, and repeat count:
   - Severity weights (first finding): critical 40, high 20, medium 8, low 3, info 0
   - Confidence multipliers: high 1.0, medium 0.7, low 0.4 (severity and confidence kept deliberately separate)
   - Repeats: `penalty = min(weight × (1 + 0.25 × (n − 1)), weight × 3) × confidenceMultiplier` — capped at 3× weight
3. `categoryScore = clamp(round(100 − totalPenalty), 0, 100)`
4. Overall score = weighted mean over **assessed** categories only. Category weights: Security 1.6, Auth 1.4, Database 1.3, Reliability 1.0, AI Cost 0.9, Testing 0.9, Observability 0.8, Performance 0.7, Accessibility 0.7
5. Categories that could not be assessed are **excluded** (never given a free 100). Statuses: assessed / unassessed / not-applicable. Empty directory → nothing assessed, score 0 with verdict NEEDS ATTENTION, never 100.

### Verdicts (first match wins)
| Condition | Verdict |
|---|---|
| Any blocker finding | NOT READY |
| Score < 60 | NOT READY |
| Any critical finding | NOT READY |
| Score < 85, or any high finding | NEEDS ATTENTION |
| Otherwise | READY |

Blockers (11 rules, must be critical/high severity AND high/medium confidence): hardcoded-secret, public-env-secret, unsafe-shell-exec, disabled-tls-verification, jwt-verification-bypass, supabase-service-role-exposure, supabase-missing-rls, raw-sql-interpolation, hardcoded-connection-string, ai-key-exposed-to-client, llm-route-without-rate-limit.

### CLI contract
Commands: `ai-shipcheck .`, `ai-shipcheck scan <dir>`, `ai-shipcheck rules`, `ai-shipcheck explain <rule-id>`.
Flags: `-f/--format` (pretty\|json\|markdown\|sarif), `-o/--output`, `--fail-on <severity>`, `--min-score <0-100>`, `-c/--config`, `--baseline`, `--write-baseline`, `--no-color`, `-q/--quiet`, `-h`, `-v`.
Exit codes: 0 thresholds met, 1 not met, 2 usage error, 3 internal error. Findings alone never fail — opt in via `--fail-on`/`--min-score`.
JSON carries `schemaVersion` (1.1 adds `suppressedFindingCount`); SARIF 2.1.0 with `ruleIndex`, `security-severity`, `partialFingerprints`. Baseline support (`--write-baseline`, fingerprints array, schema 1.0).

### Trust guarantees (primary source claims)
- Nothing leaves the machine: no telemetry, no network calls, no upload
- Nothing in the scanned repo is executed: no import, eval, install scripts, package resolution; files read as bytes and analysed lexically
- Secrets masked in terminal, JSON, SARIF, Markdown, job summary
- Bounded scans (file size/count/bytes/depth caps; symlink loops terminate; outside-root symlinks refused); truncation reported in the report
- One runtime dependency

### Validation & performance
Validated against 20 real public repositories pinned by commit SHA (Next.js apps, Express/Fastify services, ORMs, AI apps, monorepos). Triaging cut findings from 5,710 to 2,819 (51% reduction, none by suppressing projects by name); surfaced a lexer bug with wrong line numbers in multi-line comments; every fix has a regression test. Corpus reproducible via `npm run corpus:sync && npm run corpus:scan`.
Performance: 33,437 files / 137 MB in 18s total (~1,800 files/sec) on Apple M-series; largest repo `payloadcms/payload` (7,542 files) scans in 3.9s.

### Known limitations (primary source)
- JavaScript and TypeScript only; other languages walked, not analysed
- Lexical, not semantic: no cross-file reasoning, no type info, one-hop taint tracking; unrecognised custom auth wrappers can false-positive
- Express and Fastify routes not covered by auth rules (Next.js conventions only) — largest known gap
- Cannot see infrastructure (dashboard RLS absent from migrations → reported "unassessed", not safe)
- Static analysis, not a security certification

### Key differentiators vs. other scanners
- Honest scoring: unassessed categories excluded, never faked as 100
- Severity/confidence separation, so low-confidence guesses can't tank a healthy project
- Blocker concept: one unambiguously-unsafe finding forces NOT READY regardless of score
- JS/TS AI-app focus (Supabase service-role keys, NEXT_PUBLIC secrets, LLM rate limits/token caps)
- Bundled single-file GitHub Action (`sinceaihq/ai-shipcheck@v1`) with annotated diffs, job summary, SARIF, and `score`/`verdict`/`critical-count`/`high-count` outputs
- Already integrated into BerryCheck as its JS/TS SAST adapter (BerryCheck's `COMPETITIVE_RESEARCH.md`), though it requires Node >=22 vs BerryCheck's Node >=20 target and is JS/TS only

---

## 2. Other similar tools (shipcheck / barrier check / project health scanners)

| Tool | Form | Primary focus | Notes / source |
|---|---|---|---|
| **ShipCheck** (shipcheckhq.com) | Commercial SaaS/CLI | Production readiness scanner | Vendor site: https://shipcheckhq.com/ ; docs https://shipcheckhq.com/docs ; pricing https://shipcheckhq.com/pricing |
| **BeforeShip** (buzz39/beforeship) | npm CLI + MCP | Launch gate for vibe-coded apps: auth, payments, secrets, Supabase, pre-deploy checks | https://github.com/buzz39/beforeship ; has `.beforeshipignore` |
| **Shipcheck CLI** (Tate Programs) | CLI | Static release checks for JS, TS, MCP repos: exposed config, unsigned webhooks, missing DB-rule evidence | https://tateprograms.com/shipcheck.html |
| **shipcheck-cli** (PyPI 0.2.0) | PyPI CLI | Pre-deployment health checks for software projects | https://pypi.org/project/shipcheck-cli |
| **kujolang/shipcheck** | GitHub CLI | Release-readiness scanner for Kujo ecosystem projects; Markdown + JSON report | https://github.com/kujolang/shipcheck |
| **agents-shipgate** (ThreeMoonsLab) | PyPI + CLI + GitHub Action (Apr 2026) | AI agent tool-surface readiness: MCP, OpenAPI, ADK, LangChain/LangGraph, CrewAI, n8n, Conductor | Local-first, static, deterministic MD/JSON/SARIF, no signup; Python-centric |
| **portside-tools/shipgate** | CLI + MCP server + Skill | Version drift, changelog sync, git tag sync via `@saksia/proof` | Release operations, not governance |
| **Snyk / Mend / FOSSA / oss-review-toolkit** | Various | SCA + license compliance | Require runtimes/network; not self-sufficient |
| **Semgrep / Opengrep** | CLI | SAST | Require binary + rules |
| **Gitleaks / Secretlint** | CLI | Secret scanning | Require Go/Python runtime |
| **Trivy / Grype** | CLI | Container/IaC + SCA | Require Go binary |
| **promptfoo / garak** | CLI | AI red-teaming | Require Python |

**Assessment:** No single established tool covers BerryCheck's full combination (billing integrity + AI Denial-of-Wallet + MCP hygiene + auth + multi-language adapter orchestration + honest scoring in a self-sufficient Node CLI). `agents-shipgate` is the closest architectural neighbor (local-first, static, deterministic, MCP-aware) but targets AI agent tool-surface readiness, not full-stack governance. `ai-shipcheck` is BerryCheck's best JS/TS SAST source, kept as an adapter.

---

## 3. Does an "ideal state" scoring model exist for developer tooling?

### Existing adjacent scoring/readiness models (primary sources)
- **LFX Insights Health Score** — lifecycle state + health score for open source projects; v2 discussion proposes adding lifecycle & impact (equal-weighting and blast-radius criticism): https://insights.linuxfoundation.org/docs/metrics/health-score ; https://github.com/linuxfoundation/insights/discussions/1939
- **HealthyCode** (aboutcode-org/healthycode) — health scores for open source packages from GrimoireLab community metrics, ScanCode.io scans, PurlDB metadata; open model/methodology/data: https://github.com/aboutcode-org/healthycode
- **CNCF Project Health Measurement** — community/project health beyond stars/forks: https://contribute.cncf.io/projects/best-practices/community/project-health
- **repohealth** (spbuilds/repohealth) — offline repository health scoring, 36 deterministic checks across docs, testing, CI/CD, dependencies, security, code stats, activity, technical debt; composite 0–100: https://github.com/spbuilds/repohealth
- **selfhostindex methodology** — health score = how alive a project is (maintained, used, trending), explicitly **not** a quality score: https://selfhostindex.com/methodology
- **repo-health** (ianalloway/repo-health) — GitHub repo health scoring across README, LICENSE, CI, topics, staleness, open issues: https://github.com/ianalloway/repo-health
- **Factory Agent Readiness Model** — scores signals (structure, validation, operational signals) that let an agent work autonomously in a repository, across Droid CLI/dashboard/API: https://docs.factory.ai/web/agent-readiness/overview
- **ai-production-readiness-kit** (mihaibc/ai-production-readiness-kit) — deterministic CLI for AI workflow production readiness (governance, RAG quality, evals, observability, human review, cost, risk, business value): https://github.com/mihaibc/ai-production-readiness-kit
- **agentready** (ambient-code/agentready) — repo optimizer scoring git repositories for AI-assisted development readiness: https://github.com/ambient-code/agentready
- **harness-score** (paladini.io) — maturity model for engineering readiness: http://paladini.io/harness-score/guide/maturity-model
- **leading-intelligence-rubrics** — engineering-readiness rubric, 22 questions across Artifacts/Process/Tooling/Culture: https://github.com/leadingintelligence/leading-intelligence-rubrics/blob/main/engineering-readiness/rubric.md
- **agentlighthouse SCORING_MODEL.md**: https://github.com/Skycrafer-dev/agentlighthouse/blob/main/docs/SCORING_MODEL.md

### BerryCheck's own "ideal state" notion (local repo primary sources)
- `tests/ideal-state.test.ts` — end-to-end unit tests for ideal-state features: clean/findings/not-assessed/n/a honest category scoring, no invented scores, runtime reminders vs blocking unverified checks, capability-graph stack routing, version/packaging integrity.
- `docs/SPEC-devtime-barrier.md` — dev-time barrier/check spec: `npx berry-check . --dev` (warn-by-default, incremental, exit 0 unless new blocking findings), required-steps checklist (done/lacking/next per category/surface), `agentBriefing` (`purpose`, `state`, `lacking`, `nextSteps`, `underlyingCauses`, `userInteractionOptions`), cache layer (`.berrycheck/cache/`: briefing.json, baseline.json, stack.json, prompts/context.md), progressive gating (`--dev`/`--warn-first`/`--block`), optional `project` block (purpose/owner/businessGoal/keyUserInteractions/riskAreas).
- `COMPETITIVE_RESEARCH.md` — BerryCheck vs. ship-gate landscape verdict: BerryCheck's combination is differentiated but narrow; no existing tool covers all five capabilities (adapter orchestration, native surface analyzers, honest category scoring, bounded audit pack, ship-gate exit codes).

### Conclusion on "ideal state"
**No single dominant "ideal state" scoring model exists for developer tooling.** There are several adjacent models — project health scores (LFX, HealthyCode, repohealth, repo-health, CNCF), agent readiness (Factory, agentready, agentlighthouse), AI production readiness (ai-production-readiness-kit), and maturity rubrics (harness-score, leading-intelligence) — but each covers one slice (open-source health, agent autonomy, AI workflow, or engineering maturity) and none combines billing integrity, AI cost/safety, MCP hygiene, auth, and multi-language supply-chain governance in one self-sufficient CLI with honest clean/findings/not-assessed/n/a scoring. BerryCheck's dev-time "ideal state" (what's done vs lacking, next actions, underlying causes, progressive warn→block gating, cached agent briefing) is its own design position in this gap.

---

## 4. Queries used
1. `"ai-shipcheck" v1.0.1 features release` → GitHub repo, Marketplace listing (v1.0.1 latest), docs/rules, docs/trust, docs/cli, docs/LIMITATIONS, AI Indigo reviews
2. `"ideal state" scoring model software development readiness score tooling` → Factory Agent Readiness Model, ai-production-readiness-kit, agentready, Build-Ready Scope Grader, engineering-readiness rubric, agentlighthouse SCORING_MODEL.md
3. `"shipcheck" OR "barrier check" developer tooling scanner production readiness` → ai-shipcheck (again), shipcheckhq.com, beforeship, Tate Programs shipcheck CLI, shipcheck-cli PyPI, kujolang/shipcheck, production-readiness-checklist