# BerryCheck — Expert-First Brief (ideal reliable state, entire dev path)

**Role:** Senior engineer owning berry-check. Checks first: does `npx lint`/`test`/`build` pass, is `dist/` in sync with source, is version deterministic, are GitHub issues triaged, and does a live scan on a second real repo reproduce the verdict.

**Outcome:** BerryCheck reaches an ideal reliable state where it governs the *entire dev path* (idea → spec → scaffold → inner loop → pre-ship gate → artifact hygiene → post-deploy verification) without competing with Checkly. BerryCheck owns pre-ship static governance; Checkly owns post-deploy runtime synthetic monitoring. BerryCheck extends *on* Checkly by generating/validating/driving Checkly checks at Stage 7, never rebuilding API/browser/uptime monitoring itself.

**Map:**
- People: owner (yegor), future CI users, coding agents using `--format agent`/`check-files`.
- Flows: `npx berry-check .` (full scan), `check-files <paths>` (inner loop), `init --agent all --hooks --ci --mcp --checklist` (scaffold), `roast <spec.md> --repro` (spec contract), Stage 7 `probe` (post-deploy, Checkly-driven).
- Data: ScanReport (findings/categories/adapters/unverifiedChecks), plan-contract.json, dev-checklist.md, valueDigest, SARIF.
- Dependencies: oxc-parser (AST), @google/genai (ai-review, optional), 31 external adapters via binary cache (gitleaks, trivy, ruff, opengrep, osv-scanner, tsc, oxlint, biome, lockfile-lint, secretlint, ai-shipcheck, hadolint, shellcheck, kubeconform, clang-tidy, cppcheck, etc.).
- Law/privacy: Apache-2.0 core; copyleft tools (hadolint/shellcheck/cppcheck) run only as isolated subprocesses, blocked under `--oss-only`; no secrets read; no network except adapter binary refresh.
- After launch: `v*` tag → CI test/build → npm publish; weekly `refresh-pins.yml` updates adapter SHAs.

**Today (read/run myself):**
- Branch `agent/ideal-state-p0`, 13 modified files + 2 untracked, uncommitted. Lint: clean. Tests: 129/134 pass; 5 failures in `compare-tool.test.ts` are pre-existing environmental (SHIPCHECK folder/pytest absent). P0/reliability/adapter tests: 25/25 pass. Build: clean (verified earlier). `BERRYCHECK_VERSION` now reads `package.json` (was hardcoded `0.0.0-dev` in diff).
- GitHub: 1 open issue #2 "Secret scan drops out on timeout, so blocking counts differ between runs" (gitleaks timeout → non-deterministic blocking). 1 merged PR.
- Docs: VISION.md (7-stage lifecycle, 3-ring architecture, reliability contract), COMPETITIVE_RESEARCH.md, AGENTS.md, NEXT_STEPS.md.
- Claims marked unchecked: Checkly feature/pricing comparison (no web-search tool in this harness; based on prior knowledge — verify before publishing claims).

**Alternatives:**
- Checkly: synthetic/API/browser monitoring + alerting, post-deploy. *Complementary*, not a substitute — different stage of the path. BerryCheck should integrate with, not rebuild, Checkly.
- agents-shipgate: AI agent tool-surface readiness (Python-centric) — adjacent, already conceptually adjacent to BerryCheck's MCP surface.
- ai-shipcheck: JS/TS production readiness — already integrated as a BerryCheck adapter.
- Snyk/Mend/FOSSA, Semgrep/Opengrep, Gitleaks/Secretlint, Trivy/Grype: complementary scanners BerryCheck already orchestrates as adapters.
- Decision: extend BerryCheck's Stage 7 to drive Checkly checks (generate check config, validate, optional API-key-gated execution), rather than building a competing uptime/browser monitor.

**Failure (worst first):**
1. Non-deterministic scans (issue #2: gitleaks timeout changes blocking counts between runs) → catch: run self-scan 3×, require identical verdict/exitCode.
2. Version/dist drift (0.1.5 vs 0.2.3 lessons; `npx` serving stale registry cache) → catch: `npx berry-check .` from project dir matches `node dist/cli.js .`.
3. False `clean` on non-JS repos (no analyzer ran) → catch: `c-project`/`python-fastapi` repros show `not assessed`/`unverified`, never false clean.
4. Competing with Checkly (building uptime/browser monitoring BerryCheck can't staff) → catch: Stage 7 stays Checkly-driven, optional, API-key-gated, never implicit in static `scan`.
5. Uncommitted work lost across sessions → catch: no `git commit`/`git push` without owner approval (ECC corr-bdfa0bcd8d); state logged in NEXT_STEPS.md.

**Proof (what this env cannot run/see, who verifies):**
- Cannot: web-search Checkly live, run Checkly API (no API key), publish to npm (no NPM_TOKEN), push to GitHub (owner approval required per ECC).
- Can/verifies here: `npm run lint`, `npm test` (relevant files), `npm run build`, `npx berry-check .` / `node dist/cli.js .` self-scan, live scans on this repo + at least one other project, determinism (3× identical).

**Core (smallest part that must work first, and its pass test):**
- Reliable deterministic ship-gate on this repo: `npm run lint && npm test && npm run build && node dist/cli.js . --strict --oss-only --format json` yields a stable verdict/exitCode across 3 runs, with issue #2 (gitleaks timeout) mitigated so blocking counts don't differ between runs. Pass test: `tests/reliability.test.ts` + self-scan 3× identical + `npm run lint` clean.
- Only after core is proven: Stage 7 Checkly integration (generate Checkly check config from `berry:*`/runtime-relevant findings, validate schema, optional `--checkly` execution gated on env API key).
