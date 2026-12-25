# berry-check — Next Steps

## Release 0.3.0 (2026-12-25)

- [DONE] CI root cause fixed: `oxc-parser` was added to package.json without
  regenerating package-lock.json, so `npm ci` failed in ~2s (runs 51627380048,
  51637133604) before lint/tests ever ran. Lockfile regenerated and committed.
- [DONE] Ruff classification ported onto the new registry: S108/S603/S607 are
  medium review warnings (were critical/high); S105–S107 stay critical,
  S602/S608 stay high. Regression test in tests/adapters/auto-run.test.ts.
- [DONE] Tests serialised (`fileParallelism: false`): parallel files raced on
  shared dist/ and timed out. Full suite 127/127, lint and build clean locally.
- [DONE] Live scans on 0.3.0 build: berry-check CONDITIONAL GO (0 blockers);
  nina NO-GO (23 blockers, test-fixture secrets); nina-2.0- NO-GO (15);
  always-near-you NO-GO (14) with all 30 S108/S603/S607 findings medium.
- [PENDING] ai-shipcheck request-path false positive (server.ts module-level
  mkdirSync reported in a handler) — carried over, needs call-path analysis.
- [DONE] Ideal-state docs: VISION.md §8 sense-check/competitor protocol,
  §9 A–Z language matrix, §10 reliability & release contract.
- [PENDING] Gitleaks timeout on always-near-you; failed-adapter coverage in
  unverifiedChecks; Node 20 actions deprecation (refresh pinned SHAs).

## [DONE] Phases 1–4 Reliability, Scale, Accuracy & Agent Workflow Upgrade

### Phase 1: Noise Reduction, License Compliance & Hygiene [DONE]
- Bundled Apache-2.0 Opengrep security taint pack (`rules/taint-security.yml`).
- OSV dev-dependency filtering (`--include-dev` opt-in), cross-adapter ignore propagation, inline `berry-ignore` + `.berrycheck-baseline.json` (`--baseline` / `--write-baseline`), and binary cache `.lock` concurrency safety (`src/adapters/bin-cache.ts`).

### Phase 2: AST Cross-File Engine & OSS-Safe Adapters [DONE]
- Wired `oxc-parser` cross-file AST engine (`src/ast/jsGraph.ts`) into `billing.ts`, `aiLlm.ts`, `agentSecurity.ts`, and `auth.ts` for router mount ordering, parent-router rate-limiter tracking, 1-hop SSRF tracing, MCP tool poisoning, and false-positive elimination (`regex.exec`, separated CORS).
- Added offline-first `agents-shipgate` (`Apache-2.0`) and `cargo-audit` (`MIT OR Apache-2.0`) adapters (21 integrated adapters total).

### Phase 3: Monorepo Scale & Diff Blast Radius [DONE]
- Replaced `MAX_FILES = 5000` and `.slice(0, 250|300)` caps with git-native `git ls-files -z` discovery, 64MB memory-bounded `readCachedText`, monorepo workspace aggregation (`package.json#workspaces`, `pnpm-workspace.yaml`, `Cargo.toml`, `go.work`), and 1-hop forward/reverse-import `--diff` blast radius.
- Verified with 12,000+ file git monorepo benchmark (`tests/scale-benchmark.test.ts`).

### Phase 4: Agent Workflow, Fast Checks & Honest Plan Contract [DONE]
- Added `--format agent` compact JSON + root-cause grouping (`src/reporters.ts`).
- Added sub-second `check-files <paths...>` subcommand and `berrycheck_check_files` MCP tool (`src/index.ts`, `src/mcpServer.ts`, `src/cli.ts`).
- Upgraded `verifyPlanContract` with honest `verificationStrength` (`ast-proven`, `taint`, `heuristic`, `unverified`) based on executed adapters (`src/plan.ts`).
- Added idempotent `init --agent claude|cursor|codex|all --hooks --ci --mcp` generators (`src/workflowInit.ts`) emitting SHA-pinned CI workflows.

### Phase 5: Honesty & Precision Fixes [DONE]
- Replaced coarse `TAINT_INVARIANT_IDS` / `AST_INVARIANT_IDS` shortcuts in `src/plan.ts` with per-invariant `INVARIANT_COVERAGE` and `evaluateInvariantCoverage`, preventing false `satisfied`/`taint`/`ast-proven` verdicts on non-JS repos or rules absent from `rules/taint-security.yml`.
- Added negation/prose filtering (`stripNegatedAndCodeClauses`) and external `specFile` normalization (`normalizeSpecFileLabel`) in `src/plan.ts`; fixed `openai` → `dependency:ai` substring bug in `src/context.ts`.
- Added missing rule docs for `berry:web-robots-api-exposed` and `berry:pkg-missing-license` in `src/rules.ts` (tested across all emitted `berry:*` rules).

### Phase 6: License-Safe Tier 2 Adapters [DONE]
- Added explicit `licenseCategory` (`permissive`, `copyleft-cli-subprocess`, `source-available-local-only`) in `src/adapters/catalog.ts` and `src/adapters/registry.ts`.
- Added modular `src/adapters/tier2Extras.ts` integrating 5 file-gated Tier 2 adapters: `biome`, `clippy` (`code-exec`), `kubeconform`, `hadolint` (`GPL-3.0` subprocess-only), and `shellcheck` (`GPL-3.0` subprocess-only) — 26 total adapters.
- Added `iacContainer` plan surface (`INV-IAC-01`) mapped directly to `trivy`, `kubeconform`, and `hadolint`.

### Phase 7: Plan Roast & Live Fixture Reproduction Runner [DONE]
- Added `berry-check roast <spec.md> [--repro] [--oss-only]` (`src/roast.ts`) auditing spec hygiene, negation conflicts, truncated thresholds, ambiguous claims, orphan rules, license conflicts, verifier coverage, and optional ephemeral positive/negative live fixtures.
- Exposed read-only `berrycheck_roast_plan` over MCP (`src/mcpServer.ts`).

### Phase 8: Evidence-Derived Scaffolding Checklist [DONE]
- Added `berry-check init --checklist` (`src/checklist.ts`) emitting idempotent, strictly stack-scoped `.berrycheck/dev-checklist.md` driven only by detected capabilities, missing applicable tools, and active plan invariants.

### Phase 9: Zero-False-Clean Audit Fixes, Official `npx` Adapters & Vision [DONE]
- Gated native `assessedCategories` in `src/analyzers/index.ts` on language support (`hasJsTs`, `hasMcpManifest`, `hasComposeFile`), added `UNV-NONJS-BILLING` / `UNV-NONJS-AI` in `src/analyzers/unverified.ts`, and blocked false `clean` labels in `src/gate.ts` when language-gap `unverifiedChecks` exist.
- Added C/C++ (`c`, `cpp`, `cmake`, `make`) detection in `src/context.ts` and Tier 2 optional `clang-tidy` (`Apache-2.0`) + `cppcheck` (`GPL-3.0` subprocess-only) adapters in `src/adapters/tier2Extras.ts` (31 total adapters: 30 external + `osv-native`).
- Integrated official first-party permissive `npx` adapters: `oxlint` (`MIT`), `lockfile-lint` (`Apache-2.0`), and `secretlint` (`MIT`).
- Emitted `unverifiedChecks` when `hadolint`, `shellcheck`, `clang-tidy`, or `cppcheck` are missing on matching files (with sibling suppression between `clang-tidy` and `cppcheck`).
- Expanded `rules/taint-security.yml` Python taint sources for FastAPI and Django alongside Flask.
- Added static Docker Compose hygiene rules (`berry:compose-latest-image`, `berry:compose-missing-healthcheck`, `berry:compose-wildcard-bind`) in `src/analyzers/operations.ts` and documented them in `src/rules.ts`.
- Added compact `valueDigest` to `formatAgentReport` (`src/reporters.ts`).
- Added SHA-pinned weekly `.github/workflows/refresh-pins.yml` so maintainers never edit SHA hashes manually.
- Created `VISION.md` (only new doc file, including the 7-stage lifecycle and upstream `optionalDependencies` + OIDC `--provenance` RFC/PR blueprint), cleaned `README.md` around `npx berry-check .`, and added `VISION.md` to `package.json` `files`.

## Release / Verification Baseline

- `npm run lint` — 0 errors.
- `npm test` — 18 test files passed, 1 skipped (123 passed, 3 skipped), including `tests/roast-honesty.test.ts` and `tests/adapters/auto-run.test.ts` (31 adapters).
- `npm run build` — clean (`dist/cli.js` 529.5kb, `dist/index.js` 510.6kb).
- Live repros verified: `c-project` (`langs: ['c']`, `Security & Secrets=not assessed`, `unverifiedCount: 3`), `python-fastapi` (FastAPI `opengrep` taint fired on both SSRF & shell exec, `Billing`/`AI` = `not assessed`), `deploy-ops` (all 3 `berry:compose-*` findings + `UNV-MISSING-SHELLCHECK`), and offline self-scan (`valueDigest` present, 0 CI findings on `.github/workflows/refresh-pins.yml`).

## Remaining / Next
- Optional future work: open the upstream `optionalDependencies` + OIDC `--provenance` RFC/PRs documented in `VISION.md` starting with `opengrep/opengrep`, `gitleaks/gitleaks`, and `google/osv-scanner`.
