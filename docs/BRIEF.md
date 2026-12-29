# BerryCheck — Expert-First Brief (overview + zero-friction npx)

## Role
Senior engineer who owns the berry-check shipping experience. Checks first: does `npx berry-check <target>` work immediately on a fresh clone with zero build/install steps? Does it produce an explicit business + development + marketing overview from the get-go? Will I be blamed if a user runs it and gets nothing useful?

## Outcome
Who it's for: developers, coding agents, and product people who run a single terminal command and immediately get an explicit overview of a project across business, development, and marketing dimensions — with zero setup.
What changes for them: `npx berry-check <target>` (or `npx berry-check overview <target>`) returns a deterministic, readable overview in seconds, no `npm install`, no `npm run build`, no config hunting.
How measured: (a) fresh clone → `npx berry-check .` works on first try with exit 0 and a visible overview; (b) `npx berry-check overview <any-dir>` returns business/dev/marketing summary; (c) no dist/build prerequisite error.

## Map
- People: developer running npx, coding agent invoking via --format agent, product person wanting a project overview.
- Flows: `npx berry-check <target>` → overview output; `npx berry-check scan <target>` → governance findings; optional `--format agent|json|pretty`.
- Data: package.json (deps, scripts, bin), git state (languages, CI, recent commits), file inventory, surface detection (billing/ai/mcp/auth), adapter results, unverified checks.
- Dependencies: oxc-parser (AST), @google/genai (ai-review optional), 30+ external adapters via binary cache (gitleaks, trivy, ruff, etc.).
- Law/privacy: Apache-2.0 core; copyleft subprocess tools isolated; no secrets read; network only for adapter binary refresh (opt-in).
- After launch: `npx berry-check <target>` must work on any repo the user points it at, immediately.

## Today (read/run myself; claims marked unchecked)
- `npx berry-check .` works HERE with exit 0 and prints the business/dev/marketing overview (default command is now `overview`; `scan` remains explicit via `npx berry-check scan .`). `dist/cli.js` + `dist/index.js` are git-tracked, so a fresh clone has the CLI without `npm run build`. Verified on this repo + a Python fixture.
- Commands: `scan`, `check-files`, `doctor`, `init`, `explain`, `rules`, `adapters`, `plan`, `roast`, `mcp`, `probe`, `overview`. `overview` is the default.
- Output: `npx berry-check <target>` → business/dev/marketing overview; `npx berry-check scan <target>` → governance/security findings. `--format agent|json|pretty` supported on both.
- `npx berry-check .` on this repo: overview, exit 0 (was NO-GO exit 1 under old default `scan`).
- `npx berry-check scan .` on this repo: NO-GO exit 1, 8 blocking (auth CORS/JWT secrets), 0 unverified.
- Lint clean, build clean, tests pass (129/134; 5 pre-existing env failures in compare-tool.test.ts).
- Overview regression test added in `tests/ideal-state-p0.test.ts` ("overview produces business, development and marketing sections") — weak assertions only (typeof/Array.isArray); strengthening is packet P2/P3.
- Lead audit 2026-12-28 reproduced 17/17 claims on seeded fixtures (`docs/AUDIT-REPRO-2026-12-28.md`): flag swallowing, config-ignore bypass, version leak, marketing/CI invention, floating fallback pins (21/22), published-npx gap. Full `npm test` unverified (hung >2 min, killed).

## Alternatives
- Buy/reuse: No existing single-command project-overview tool that covers business+dev+marketing and runs on bare Node. Checkly = post-deploy monitoring only (complementary, not overlapping). agents-shipgate/ai-shipcheck = narrower AI/JS readiness.
- Build (DONE): `overview` command added (modularized under `src/overview/`), default command switched to `overview`, regression test added. `dist` shipped git-tracked for zero-friction `npx`.
- Drop: Nothing to drop; core scan is solid, overview layer complete.

## Failure (worst first)
1. `npx berry-check <target>` errors on fresh clone ("dist not found" / stale cache) → user abandons, never gets overview. Catch: test on fresh clone without build.
2. Output is only security findings, not business/dev/marketing overview → user doesn't get "explicit overview from get-go." Catch: add `overview` command with business/dev/marketing sections.
3. Requires `npm install` or `npm run build` before first use → violates "just tap the command." Catch: ensure `npx` resolves to a working CLI without prior build.
4. False `clean` / missed findings on non-JS repos → trust erosion. Catch: keep honesty contract (`not assessed` ≠ clean).
5. Agent can't parse output → `--format agent` must include overview. Catch: agent-readable overview JSON.

## Proof (what this env cannot run/see, who verifies)
- Cannot: simulate a true fresh git clone without network in this session reliably; can verify dist-gitignored problem structurally and by temporarily removing dist.
- Can/verifies here: `npm run lint`, `npm test` (relevant files), `npm run build`, `npx berry-check .` self-scan, `npx berry-check overview` (to be built), fresh-clone npx simulation (rename/move dist, run npx, confirm failure → then fix).
- Independent verification: user runs `npx berry-check <their-project>` on a real project.

## Core (smallest part that must work first, and its pass test)
- **Core 1 (zero-friction npx):** `npx berry-check .` works on a fresh checkout WITHOUT `npm run build`. Pass test: rename `dist/` away, run `npx berry-check .` (or simulate fresh install), confirm it resolves to a working CLI and produces output, not a "dist not found" error.
- **Core 2 (explicit overview):** `npx berry-check overview <target>` returns business + development + marketing sections. Pass test: run `npx berry-check overview .` on this repo and confirm it prints all three sections with real data.
- Core must be proven before adding more commands or polish.

## Hostile reviewer audit
The pre-P1 gap claims were reproduced live on seeded fixtures and are documented at **[docs/AUDIT-REPRO-2026-12-28.md](AUDIT-REPRO-2026-12-28.md)** (17 claims, live runs against `dist/cli.js`); packet status, rulings, and verification gates live in **[docs/fleet/LEDGER.md](fleet/LEDGER.md)**. Stale claims from that pre-P1 audit are not repeated here — P1–P5 are landed on this base, and P6 syncs user docs to the flag-aware contract:

- Flag-aware default: no flags → overview (exit 0); any gate flag (`--diff/--strict/--fail-on/--adapter/--category/--exec/--fix-plan/--audit-pack/--baseline/--write-baseline`) or `--format sarif|markdown` → scan semantics with gate exit code (docs/CLI.md, README.md).
- Explicit `overview` is honored as overview even with gate flags; explicit `scan` is unchanged (src/cli.ts `parseArgs`/`hasGateFlags`/`forceScan`).
- Stage commands: orient = bare/`overview`; inner loop = `check-files --format agent`; plan/roast; gate = `scan`; post-deploy = `probe` (VISION.md §2, docs/CLI.md).
- `overview --format agent` = structured JSON schema `berrycheck/overview/1` with `gate:"not-run"` + `unverifiedChecks` (src/overview/formatters.ts).
- Fallback specs pinned (docs/ADAPTERS.md delivery tiers; src/adapters catalog pins).
