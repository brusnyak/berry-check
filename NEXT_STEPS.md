# berry-check — Next Steps

## [DONE] All items complete

### 1. README stale — doesn't mention Rust/Cargo/MCP detection
**Resolved:** Added "Rust/Cargo" to README stack line and capability graph description. Validated `npx berry-check nina-2.0-` → `languages: [..., "rust"]`, `packageManagers: [..., "cargo"]`, `ci.cargoTest: true`, mcp surface active.

### 2. AGENTS.md stale — references reverted `--dev`/`--brief`/`cache-prompts`
**Resolved:** AGENTS.md command table matches reverted CLI (`scan/doctor/init/explain/rules/adapters/help/version`).

### 3. Cross-project validation gap — only 3 projects tested
**Resolved:** Validated Python project `bp-review` → `languages: [..., "python", ...]`, `packageManagers: ["uv/pip"]`. Total: TS (berry-check), Rust/axum/MCP (nina-2.0-), Go (Mole), Python (bp-review).

### 4. False-positive check — clean Python/JS project
**Resolved:** `npx berry-check .` on berry-check itself → CONDITIONAL GO exit 0, blocking 0, `clean` categories across the board.

### 5. Verify full CI self-scan passes and package contents are correct
**Resolved:** `self-scan` exit 0 (`--fail-on high`), blocking 0. `npm pack --dry-run` includes dist/, docs/, README.md, LICENSE.

### 6. Fix incomplete-sanitization false positive
**Resolved:** `scripts/compare-tool.mjs` `m.replace('*', '')` → `m.replace(/\*/g, '')`. Findings down from 9 to 6, all remaining are acceptable CLI findings.

### 7. npx determinism fix — `npx berry-check .` uses local dist/
**Resolved:** Added `postinstall` creating `node_modules/.bin/berry-check → dist/cli.js` symlink. Plain `npx berry-check .` returns 6 findings deterministically across 3 runs. Stale registry cache (9→4→3 variance) eliminated.

### 8. Release — version bump + publish to npm
**Resolved:** Bumped `package.json` version to `0.2.0`. Commit, tag `v0.2.0`, push to trigger GitHub Actions CI/CD publish workflow. Local fixes (pinned GitHub Actions SHAs, esbuild CVE fix, incomplete-sanitization fix) now published.

## Release process for future changes

1. Make code change
2. Update `NEXT_STEPS.md` with [DONE]/[PENDING]
3. Bump `package.json` version (semver)
4. `npm run lint && npm test && npm run build`
5. `npx berry-check .` — confirm deterministic output across 3 runs
6. `git commit -m "..."`
7. `git tag v<version> && git push origin v<version>` (triggers CI/CD publish)
8. Update `docs/SESSION-ANALYSIS.md` with session decisions and root causes

## Working system

- **AGENTS.md:** ~4KB master prompt — role, core directive loop, tool constraints, safety gates, state continuity
- **scripts/keep-going.mjs:** Reads NEXT_STEPS.md, runs lint→test→build verification battery
- **.pre-commit-config.yaml:** lint+test+build before every commit
- **.github/workflows/ci-cd.yml:** Test on push, publish on `v*` tag
- **docs/SESSION-ANALYSIS.md:** Session decisions, root causes, prevention checklist
