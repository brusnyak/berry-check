# berry-check — Next Steps

## Current state (2026-12-27)

- Branch: `agent/ideal-state-p0` (not pushed). 13 modified files + 2 untracked (`docs/SPEC-ruff-classification.md`, `tests/ideal-state-p0.test.ts`). **Uncommitted — do NOT commit or delete worktree (ECC corr-bdfa0bcd8d).**
- `npm run lint`: clean (0 errors). `npm run build`: clean. `npm test`: 129/134 pass; 5 failures in `tests/compare-tool.test.ts` are pre-existing environmental (SHIPCHECK folder/pytest absent). P0 + reliability + adapter tests: 25/25 pass.
- `BERRYCHECK_VERSION` now reads `package.json` (0.3.0) instead of hardcoded `0.0.0-dev`; `dist/` rebuilt via `npm run build`.
- GitHub (brusnyak/berry-check): 1 open issue #2 "Secret scan drops out on timeout, so blocking counts differ between runs" (gitleaks timeout → non-deterministic blocking counts). 1 merged PR (#1).
- Docs: `docs/BRIEF.md` written (expert-first brief). `VISION.md` defines 7-stage lifecycle + 3-ring architecture + reliability contract. `COMPETITIVE_RESEARCH.md` covers adjacent tools.
- Checkly: synthetic/API/browser monitoring + alerting = **post-deploy runtime monitoring** (Stage 7). Complementary, NOT competitive with berry-check pre-ship governance.

## Strategy (from docs/BRIEF.md)

BerryCheck governs the **entire dev path**:
1. IDEA & VIABILITY ROAST — `roast`/`plan` (done)
2. SPEC → CONTRACT → ROAST & REPRO — `roast --repro` (done)
3. SCAFFOLD & TOOLCHAIN — `init --agent all --hooks --ci --mcp --checklist` (done)
4. INNER DEV LOOP — `check-files --format agent` (done)
5. PRE-SHIP GATE & CI/CD — `npx berry-check . --strict --oss-only` (done, needs reliability hardening)
6. ARTIFACT & DEPLOY HYGIENE — trivy/kubeconform/hadolint/Compose (done)
7. POST-DEPLOY VERIFICATION — **NOT built** (deferred). Extend **on** Checkly: berry-check generates/validates Checkly check config, optional `--checkly` execution gated on env API key. Never rebuild uptime/browser monitoring.

## Next steps (pick top un-done item)

## Next steps (pick top un-done item)

### [DONE] 1. Fix GitHub issue #2 — deterministic gitleaks so blocking counts don't differ between runs
- Root cause 1: the uncommitted gitleaks `[allowlist] paths` config injected regex patterns (`(^|/)tests(/|$)`, etc.) into a field gitleaks compiles as regex → `panic: regexp: Compile(...)`, so gitleaks never ran (`ran: false`, `UNV-ADAPTER-FAILED-GITLEAKS`) and blocking counts varied between runs. Removed the broken allowlist block; gitleaks now runs with defaults. Ignored paths are already filtered post-parse via `isPathIgnored`, so the allowlist was redundant.
- Root cause 2: on a timed-out/failed gitleaks run, partial report findings were still emitted, so blocking counts differed between runs. Now `findings = ranOk ? parsedFindings : []` — partial results from an incomplete scan are never reported; the gap is surfaced via `UNV-GITLEAKS-TIMEOUT` (CONDITIONAL GO, never a false clean).
- Evidence: `npm run lint` clean; `npm run build` clean; `tests/reliability.test.ts` 6/6 pass (incl. real gitleaks precision/recall); self-scan `node dist/cli.js . --strict --oss-only --format json` is deterministic across 3 runs: `GO, exit 0, blocking 0, warnings 0, unverified 0, gitleaksRan=true`.
- Notes: `npm test` full suite now runs real gitleaks (~7s/scan) instead of failing fast on panic, so it's slower (>240s) — `compare-tool.test.ts` failures are pre-existing environmental (SHIPCHECK/pytest absent). `keep-going.mjs` verification battery runs `npm test`, so its pre-flight is slow; not a correctness regression.

### [ ] 2. Harden reliability contract (VISION §10)
- `npm run lint && npm test && npm run build` green on every change.
- Version/dist in sync: `package.json` version == `npm view berry-check version` before tag; `dist/` rebuilt; `npx berry-check .` from project dir == `node dist/cli.js .`.
- No false `clean`: non-JS repos show `not assessed`/`unverified`, never false clean (repro on `c-project`, `python-fastapi`).

### [ ] 3. Stage 7 post-deploy verification extending Checkly
- Add `berry-check probe <url> [--checkly]` (explicit opt-only, never implicit in static scan).
- Generate Checkly check config (API/browser check) from runtime-relevant findings; validate schema.
- `--checkly` execution gated on `CHECKLY_API_KEY` env; no key → `unverifiedChecks`, not a silent skip.
- Docs: extend VISION.md Stage 7 row; AGENTS.md pre-flight checklist.

### [ ] 4. Remaining PENDING from prior release (NEXT_STEPS.md release baseline)
- ai-shipcheck request-path false positive (server.ts module-level mkdirSync in handler) — call-path analysis.
- Gitleaks timeout on always-near-you; failed-adapter coverage in unverifiedChecks; Node 20 actions deprecation (refresh pinned SHAs).
- Upstream optionalDependencies + OIDC `--provenance` RFC/PRs (opengrep, gitleaks, osv-scanner) — owner decision, not code.

## Loop instruction
Work top item first. For each: write/reproduce the failing test or CLI call, implement the smallest fix, run lint/test/build + live self-scan on this repo + at least one other project, then log result. Do not commit without owner approval.

## Loop reflection
Core = deterministic ship-gate on this repo (issue #2 fix). Prove that first before Stage 7 Checkly integration. State saved here; git log + this file rebuild context in <30s.
