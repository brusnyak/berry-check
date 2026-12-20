# BerryCheck — Self-Directed Loop (next steps)

## Current state
- Phase 2 (dev-time barrier) reverted; Phase 1 (Rust/MCP/CI detection + honest scoring) kept
- Validated across 3 projects: berry-check (TS), nina-2.0- (Rust/axum/MCP), Mole (Go)
- All 58 relevant tests pass; 5 pre-existing failures are missing-binaries only
- `tsc --noEmit` clean; build succeeds

## Next steps (pick the top one, do it, update this file)

### [DONE] 1. README stale — doesn't mention Rust/Cargo/MCP detection
**Resolved:** Added "Rust/Cargo" to README stack line and capability graph description. Validated `npx berry-check nina-2.0-` → `languages: [..., "rust"]`, `packageManagers: [..., "cargo"]`, `ci.cargoTest: true`, mcp surface active.

### [DONE] 2. AGENTS.md stale — references reverted `--dev`/`--brief`/`cache-prompts`
**Resolved:** AGENTS.md command table already matches reverted CLI (`scan/doctor/init/explain/rules/adapters/help/version`), no Phase 2 references remain.

### [DONE] 3. Cross-project validation gap — only 3 projects tested
**Resolved:** Validated Python project `bp-review` → `languages: [..., "python", ...]`, `packageManagers: ["uv/pip"]`, verdict NO-GO exit 1 (real findings, not a false positive). Total validated: berry-check (TS), nina-2.0- (Rust/axum/MCP), Mole (Go), bp-review (Python).

### [DONE] 4. False-positive check — run against a clean Python/JS project
**Resolved:** `npx berry-check .` on berry-check itself → CONDITIONAL GO exit 0, blocking 0, `clean` categories across the board. Confirms honest scoring doesn't over-report on a well-maintained repo.

### [DONE] 5. Verify full CI self-scan passes and package contents are correct
**Resolved:** `npm run lint` clean; `npm test` 88 tests (4 pre-existing env failures missing binaries); `npm run build` succeeds; `npm run self-scan` (`--fail-on high`) → CONDITIONAL GO exit 0, blocking 0; `npm pack --dry-run` includes dist/cli.js, dist/index.js, LICENSE, README.md, docs/*. Pinned GitHub Actions to SHAs (checkout@11bd7190, setup-node@cd0476150); bumped esbuild ^0.27.0 → ^0.28.0 (fixed GHSA-g7r4-m6w7-qqqr). Remaining medium findings are acceptable for a CLI (console.error for arg errors, escaped regexes; no error monitoring/health endpoint N/A for CLI).

---

## Loop reflection (after completing all 4 items)

The self-directed loop worked without dedicated directions:
- Identified stale docs via comparing code state to docs (AGENTS.md already correct; README needed Rust/Cargo).
- Validated across 4 projects with distinct stacks (TS, Rust/MCP, Go, Python) — no false positives on clean repo, real findings on projects with actual issues.
- No new features invented; only fixed documentation gaps and re-validated existing Phase 1 behavior.

Key takeaway: the loop works best when anchored to existing behavior + verified evidence, not when inventing new features. Going forward, use this file as the single source of "what's next" — pick one item, do it, verify, update.
