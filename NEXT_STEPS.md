# berry-check — Handoff / completion state

> **RESUME (fresh session?):** run `sh scripts/fleet-status.sh`, then read
> `docs/fleet/HANDOFF.md` (live state, wake playbooks, pitfalls) and
> `docs/fleet/LEDGER.md`. FLEET COMPLETE 2026-12-28: P1–P6 + final review
> all landed/reviewed (branch agent/ideal-state-p0, not pushed); dist
> rebuilt 3668c16; cleanup done, ticket T-20261228-05 done. Next actions
> are owner decisions: push/tag/publish. (Notch/island is orchestration-side,
> excluded from berry scope — see docs/NOTCH-RESEARCH.md header.) Berry next:
> docs/ROAST-POST-FLEET.md achievable-ideal packets.

Branch `agent/ideal-state-p0` (NOT pushed, NOT committed since 4178de4). Working tree has uncommitted changes.

## Last commit
`4178de4 feat: enterprise-grade readiness — recall gaps closed, CI/CD, fix plan, probe extended`

## Committed baseline (clean)
- All 6 recall gaps closed, Phase 2 CI/CD, Phase 3 `--fix-plan`, Phase 4 probe extended
- Zero-friction npx: `dist/cli.js` + `dist/index.js` git-tracked; `.gitignore` no longer ignores `dist/`
- `npm run lint` clean, `npm run build` clean, `npm test` 129/134 pass (5 pre-existing env failures)
- Self-scan `GO, exit 0`; enterprise fixture `NO-GO, exit 1, 11 findings`

## DONE (this session — a-z complete except owner-approved commit)

### 1. Proper in-depth roast on berry-check itself
Wrote `docs/berry-check-self.spec.md` (intended posture: aiLlm, mcp, egress, supplyChain surfaces; billing/auth/DB/publicWeb negated). Ran `npx berry-check roast docs/berry-check-self.spec.md .`:
- VERDICT: GAPS FOUND, exit 0 (no contradictions, no high hygiene issues)
- 12 verifiable invariants, 0 unverified
- 1 low hygiene issue (negation-conflict from spec negations — expected)
- Notable: berry-check's own `authDb` surface is active (rules.ts/roast.ts contain auth rule-definition patterns) — expected for a security tool whose rule files reference auth patterns; noted, not a defect.

### 2. Modulized `overview.ts` (was 647-line monolith)
Split into `src/overview/`:
- `types.ts` — all interfaces (BusinessOverview, DevelopmentOverview, MarketingOverview, OverallAssessment, OverviewReport, SurfaceOverview, BusinessRisk, TestSignal)
- `helpers.ts` — safeExec, readJsonFile, fileExists, dirExists, detectTestRunners, notableDeps, surfaceRiskLevel (all scoped to explicit `baseDir`)
- `generator.ts` — generateOverview (capability graph + native analyzers, async)
- `formatters.ts` — formatOverviewText, formatOverviewJson, formatOverviewAgent
- `index.ts` — barrel re-export
Deleted old `src/overview.ts`.

### 3. Ensured all is used
- `formatOverviewText/Json/Agent` all imported in cli.ts + exported from index.ts + exercised in regression test
- All helper functions used by generator.ts
- No stale `overview.ts` references remain
- Lint (tsc --noEmit) clean — no unused locals

### 4. Default command aligned to vision (BRIEF flow)
- `src/cli.ts`: default command changed `'scan'` → `'overview'`; `npx berry-check <target>` → overview (exit 0)
- `npx berry-check scan <target>` → governance NO-GO (exit 1, unchanged)

### 5. Verified end-to-end
- `npm run lint` → clean (LINT=0)
- `npm run build` → clean (BUILD=0), bundles dist/cli.js + dist/index.js
- `npx vitest run tests/ideal-state-p0.test.ts -t "overview produces business"` → 1 passed (TEST=0)
- `npx berry-check .` → overview, exit 0 (JS/TS, billing+ai+mcp+auth)
- `npx berry-check scan .` → NO-GO governance, exit 1
- `npx berry-check overview /tmp/final` (Python+Stripe fixture) → python, billing+ai+auth, revenue medium, no tests/CI, exit 0 (fixture trashed)

### 6. Docs updated
- `docs/BRIEF.md` — "Today" section now reflects implemented overview + default-command flow; Alternatives marked DONE
- `README.md` — added `overview` command + default-command note to Usage section
- `docs/berry-check-self.spec.md` — new self-audit spec
- `NEXT_STEPS.md` — this file

## 2026-12-28 lead audit + fleet prep (supersedes Pi's "yes, unconditionally")
- Reproduced 17/17 audit claims on seeded fixtures: `docs/AUDIT-REPRO-2026-12-28.md` (flag swallowing exit 0, config-ignore bypass, version leak 9.9.9, marketing/CI invention, floating pins 21/22, published npx has no overview). `npm run lint` clean; full `npm test` unverified (hung >2 min, killed SIGTERM).
- Reconsidered design: flag-aware default (no flags → overview; any gate flag → scan) + berry staged at every dev step (orient → check-files → plan/roast → scan → probe). See AUDIT-REPRO §Reconsidered design.
- Docs updated: `docs/BRIEF.md` hostile-audit + Today, `README.md` intro + Usage, this file. Fleet instructions: `docs/PI-FLEET.md` + packets `docs/fleet/P1.md`…`P6.md` (Pi per packet, NIM_1–NIM_6 via fnox; recipe smoke-tested OK on NIM_1; reviewer NIM_7 read-only).
- Base committed locally `e06c6e4` on `agent/ideal-state-p0` (not pushed). Orchestration Run `run_5e9b4d640038` launched via Orca low-level topology (per-worker fnox NIM key in terminal command): wave 1 = P1 task_bcaf3c715d7a dispatch ctx_b5fa4112fa50 in `~/orca/workspaces/berry-check/pkt1` (NIM_1), P2 task_b061e5f20202 dispatch ctx_0be703dba8c0 in `…/pkt2` (NIM_2). On each worker_done: review worktree diff, run its Gate, merge; then launch P3/P4 (after P2), P5 ∥, P6 last, reviewer NIM_7.
- P2 DONE: lead reviewed diff (generator.ts only + test, scoped), re-ran Gate (overview-config 2 passed, lint clean), committed `1c76f2b` on brusnyak/pkt2, fast-forward merged into agent/ideal-state-p0.
- Wave 2 launched: P3 task_e66495a36046 dispatch ctx_cb76248cc194 (pkt3, NIM_3), P4 task_81f566883414 dispatch ctx_b69062dcd6c5 (pkt4, NIM_4), both base 1c76f2b. P1 (pkt1) still running. Remaining: P5 (NIM_5), P6 (NIM_6, after merges), reviewer NIM_7; rebuild dist after all merges.
- P4 DONE: lead reviewed diff (generator marketing/CI blocks only), re-ran Gate in pkt4 (marketing+config 5 passed, lint clean), committed a12ce01 on brusnyak/pkt4, cherry-picked as 90b6466; merged-tree gate re-run green. Worker-built dist/ and worker NEXT_STEPS note excluded per fleet-lead hot-files/lead-state rules.
- P5 launched: task_0f0172565bd0 dispatch ctx_9faabbc445d5 (pkt5, NIM_5).
- Protocol upgraded (owner: use proven systems, not homemade): PI-FLEET now governs by Superpowers SDD + ECC continuous-agent-loop + Anthropic verification-subagent pattern — per-task blackbox reviewer (Spec+Quality verdicts), fix-loop cap, ledger (`docs/fleet/LEDGER.md`), ECC recovery. Standalone fleet-lead skill fork dropped (skill_mgr similarity gate vs orchestration). Cleanup rule (owner 2026-12-25) integrated into PI-FLEET: stop own workers/processes, one mktemp dir per packet, trash never rm -r, report removed/remains, ticket-log at close-out.
- P4 blackbox re-verification: PASS/PASS (pkt4v ctx_3901908caee9) — adopted reviewer protocol proven; Minors parked in LEDGER. P1/P3/P5 in flight; each landing now gets a fresh-key verifier packet before merge.
- INCIDENT 2026-12-28 ~13:20: machine rebooted (load 24/45 on 8 cores) — P1, P3, P5-verifier terminals all lost; partial work preserved in pkt1/pkt3 worktrees. PI-FLEET updated: launch load gate (uptime/load.py/agent-usage, 1-min load <2×cores, uptime >15min, max 2 writers, stagger) + enforced per-landing cleanup. Cleanup applied: pkt2/pkt4/pkt4v removed (landed). Enforcement scripts committed (`scripts/fleet-gate.sh`/`fleet-launch.sh`/`fleet-release.sh`, 56c87b5+fix): gate REFUSED correctly 10× during settling, opened at uptime 15m/load 8.0. Relaunched under gate: P1 ctx_f4f3aa8c6f83, P3 ctx_5617fcaba9cb (both resume-briefed, partial work preserved). pkt5v held by writer-cap gate (2 writers) until a slot frees.
- P3 implemented (a61273a on brusnyak/pkt3; lead gate agent+config 3 passed, lint clean) — verifier pkt3v ctx_19e96961b363 (NIM_6 via fleet-launch) dispatched; NIM_3 released (settled terminal closed first — release refusal worked as designed).
- P1 implemented (9615943 on brusnyak/pkt1; lead gate cli-routing 33 passed, lint clean) — verifier pkt1v ctx_f794db3875d6 (NIM_3) dispatched; NIM_1 released.
- P3 LANDED e73cb4f (verifier PASS/PASS; merged gate 6 passed; pkt3/pkt3v cleaned up, NIM_6 released+reused). P5 verifier relaunched ctx_e520a943ba3a under gate.
- P1 verifier FAIL (bare --baseline false-green) → fix loop round 1 ctx_c90b6ee1579a in pkt1 (NIM_1).
- P5 verifier FAIL (fallbackCommands pipx unpinned/untested; npxCommand+osv sha PASS) → fix loop round 1 implemented 2b85c26 (lead gate 13 passed) — scoped re-review ctx_0aee2036a276 (NIM_6). NIM_5 released.
- P1 LANDED 8d5c637 (re-review PASS/PASS; merged gate 41 passed; pkt1/pkt1v cleaned, NIM_3/NIM_1 free).
- P5 LANDED 0164462 (re-review PASS/PASS; merged gate 54 passed; pkt5/pkt5v cleaned, NIM_5/NIM_6 free). P6 LANDED 848865b (verifier PASS/PASS; parked Minor: --offline not fully fail-closed, pre-existing). Dist rebuilt 607052a (lead probes all correct). Final review PASS/PASS with one Important (--offline not fail-closed, pre-existing) — fix wave landed 3668c16 (fallbackAllowed helper, 57 passed); scoped re-review ctx_a84ee515f785 in flight (pktF, NIM_2). Queue: re-review PASS → cleanup close-out (release NIM_2, remove pktF, trash temps, cleanup script, ticket log) → done. Remains: pktF worktree only. Key-in-use: LiteLLM gateway DOWN (load.py blind) — argv sha256 fingerprint + .fleet locks enforce; Nina session's pi procs are other agents', untouched.

## DONE — ship prep 0.4.0 (2026-12-28, committed on agent/ideal-state-p0)
- Full suite green: `npm test` 188/188 (25 files).
  - Root cause of hang/failures: `tests/ideal-state-p0.test.ts` invoked
    `scripts/keep-going.mjs`, which ran `npm test` recursively. Added
    `--no-battery` flag; test uses it.
  - `scripts/compare-tool.mjs` fixed: explicit `scan` invocation, mirrors
    berry-check adapter applicability/skip decisions (tsc without
    node_modules), ruff selection matches registry (`S,B,ASYNC`). All 10
    compare-tool tests pass incl ShipCheck.
- CHANGELOG.md added with 0.4.0 section; version bumped 0.4.0 in
  package.json + package-lock.json; dist rebuilt; CHANGELOG included in
  npm pack contents (36 files).
- Self-scan: `.berrycheck.json` ignores own rule/fixture files
  (`src/rules.ts`, `src/roast.ts`); auth TLS regex no longer matches
  identifiers ending in `Verify` (`\bverify\s*=\s*False`), regression test
  added. Self `scan .` now CONDITIONAL GO exit 0 (0 findings, 1 unverified
  shellcheck); `--strict` exit 1 as expected.
- Probe JSON version now uses shared `BERRYCHECK_VERSION` from
  `src/version.ts`; `node dist/cli.js --version` = 0.4.0.
- Verified CLI probes: bare `.` exit 0 overview; `--strict` exit 1;
  `--format agent` schema `berrycheck/overview/1` gate `not-run`; SARIF
  2.1.0; foreign ShipCheck overview exit 0 + scan NO-GO exit 1 (117
  findings); probe `--checkly` without key exit 1 with unverified note.

## DONE — Phase 0: reliability foundation (committed 56d8975 + 4daae1a + 76c9ed9)
- F0 Suite green: `npm test` 201/202 (27 files). 1 env-specific failure:
  `eval-matrix.test.ts` osv-scanner test fails on this machine because
  `~/.cache/berry-check/bin/osv-scanner/2.8.1/osv-scanner` is cached from
  prior runs (test expects it missing; passes on clean CI).
- F2 Bounded adapter concurrency: `MAX_CONCURRENT_ADAPTERS=4` via `pLimit`
  instead of unbounded `Promise.all` in `runExternalAdapters`; fixes empty
  adapter-list hang. Global scan timeout `GLOBAL_SCAN_TIMEOUT_MS=300000`
  (configurable via `timeouts.globalScanMs`).
- F1 Seeded-fixture repro tests: 9 tests in `tests/repro-fixtures.test.ts`
  (hardcoded JWT ×2, CORS, TLS ×2, billing unsigned webhook, SSRF pattern,
  self-hosting FP on own rule strings).
- F3 Self-hosting FP fix: `.berrycheck.json` ignores `src/rules.ts`,
  `src/roast.ts`, tests/fixtures, tests/**; TLS regex word boundary.
- Phase 1 P1 Adapter tier system: `src/adapters/standardAdapter.ts` new
  `runStandardAdapter` helper (resolve → exec → parse → status +
  unverified checks, ~200 lines → ~30 per adapter). Migrated `npm-audit`
  to the template. Fixed bogus `typescript@7.1.2` → `typescript@5.5.3`.
  Fixed `binary-pins.ts` `osv` key → `osv-scanner`. Added
  `tests/adapters/adapter-pins.test.ts` (5 tests: core SHA-256 pins,
  unpinned adapter docs, shellcheck/hadolint gap tracking, tsc version,
  gap adapter catalog entries). shellcheck/hadolint `@latest` npxCommands
  removed (violated zero-floating pin test — tracked as Phase 1 P2 gap).
- Dist rebuilt; full suite green (201/202).

## REMAINING — Phase 1 P2 (adapter pins for gap adapters)
- Add binary pins (SHA-256) + npxCommand/fallbackCommands for: shellcheck,
  hadolint, eslint, cspell, markdownlint-cli2, mypy, deptry, staticcheck,
  syft, tflint/conftest/helm, knip. Migrate all remaining registry
  adapters to runStandardAdapter template.

## REMAINING — Phase 2 (gap adapters + offline semantics)
- S4 shellcheck + hadolint (wired with pins + fallbacks).
- S3 cspell + markdownlint-cli2 (new catalog entries + pins).
- S5 mypy + deptry (Python), staticcheck (Go).
- eslint (npx, flat-config projects).
- tflint/conftest/helm (IaC depth).
- Required-adapter set for true --offline fail-closed.
- syft SBOM/CycloneDX + license inventory.

## REMAINING — Phase 3 (evidence marketing + ship)
- S2 Marketing → evidence: package metadata/docs presence/web signals/
  analytics — file:line grep-level.
- Owner-gated ship: push branch → merge main → tag v0.4.0 → publish →
  foreign-repo smoke.
- S7 Full-suite hygiene (pre-ship gate).

## REMAINING — Phase 4 (probe ring)
- S6 Opt-in browser probe ring (playwright/lighthouse behind --exec).

## Constraints
- Commits on agent/* branches OK in-session; Do NOT push/tag/publish without owner instruction in the current session
- Working tree must be clean at session end (or note uncommitted state here)
- User philosophy: `npx berry-check <target>` = zero build/install, explicit business/dev/marketing overview from get-go
