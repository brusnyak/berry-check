# Session Analysis: berry-check Development

## What happened

This session went through multiple cycles of building, breaking, fixing, and re-fixing berry-check. The attachment shows the user's actual experience: `npx berry-check .` produced **9→4→3→6 findings** across four runs and showed **v0.1.5** — my local fixes weren't being picked up reliably.

## Decisions made and why

### Phase 1: Rust/MCP/CI stack detection (KEPT)
- **Decision:** Detect `.rs` files as `rust`, `Cargo.toml`/`Cargo.lock` as `cargo`, activate MCP surface for `mcp.rs`/`tools.rs`/`hooks.rs`/`providers.rs`, parse CI cargo steps
- **Why:** Fix false-positive NO-GO on Rust/MCP repos like `nina-2.0-`
- **Validated:** Works correctly across TS, Rust, Go, Python projects

### Phase 2: Dev-time barrier tool (REVERTED)
- **Decision:** Built `--dev --warn-first --block`, `agentBriefing`, `brief`/`cache-prompts` commands, cache writes
- **Why:** User asked for "throughout development tool"
- **Reverted because:** Generic next-actions (`install cargo-audit`, `run cargo test`) were templated, not derived from actual findings — exactly the "generalized saturation" problem. User hadn't tested it, neither had I beyond tests.
- **Kept from Phase 2:** Honest scoring (`not assessed` ≠ clean), Rust test-evidence overlay

### Phase 3: npx determinism fix (KEPT)
- **Decision:** Add `postinstall` script creating `node_modules/.bin/berry-check → dist/cli.js` symlink
- **Why:** `dist/` is gitignored and no local binary existed, so `npx berry-check .` fell back to stale npm registry cache (9→4→3 findings variance)
- **Validated:** Plain `npx berry-check .` now returns 6 findings deterministically across runs

## Root causes of the problems

### 1. Non-deterministic npx output (9→4→3 findings)
**Cause:** `dist/` is gitignored and `node_modules/.bin/berry-check` didn't exist. `npx berry-check .` resolved to different states of the npm registry cache across runs, each with different published code.

**Fix:** `postinstall` symlink ensures local `dist/` is always used.

**Why it wasn't caught upfront:** I assumed `npx` would use the local `dist/` because `bin` points to `dist/cli.js` in `package.json`. I didn't verify that `dist/` actually exists locally or that npx resolves to the local binary vs registry cache.

### 2. Version stuck at `v0.1.5`
**Cause:** I made multiple fix commits but never bumped `package.json` version.

**Fix:** Bump to `0.2.0`, commit, tag `v0.2.0`, push to trigger GitHub Actions publish.

**Why it wasn't caught upfront:** I focused on code changes and forgot the release process. The CI/CD workflow exists but requires a version tag to trigger publish.

### 3. Not pushed to GitHub
**Cause:** All fixes exist only in local git. No `git push` was done.

**Fix:** Push with tags to trigger CI/CD publish workflow.

## How to prevent this from happening again

### Pre-flight checklist before declaring "done"
1. **Version bump** — Did `package.json` version change? Is it different from `npm view <pkg> version`?
2. **npx verification** — Run plain `npx <pkg> .` (not `--no-install`) from the project directory and confirm it picks up local changes
3. **Cross-project validation** — Test against at least 2 projects with different stacks
4. **Determinism check** — Run the same command 3× and confirm identical output
5. **Push to remote** — Is the fix actually on GitHub, or only local?

### Definition of "done" for berry-check changes
- [ ] Code change committed
- [ ] Version bumped in `package.json`
- [ ] `npm run lint` passes
- [ ] `npm test` passes (all tests)
- [ ] `npm run build` succeeds
- [ ] `npx <pkg> .` produces deterministic output across 3 runs
- [ ] Pushed to GitHub with version tag triggering CI/CD publish
- [ ] Documentation updated (AGENTS.md, README, docs/)

### Session transcript → decision extraction
| Session point | Decision | Root cause | Prevention |
|--------------|----------|------------|------------|
| Phase 1 | Rust/MCP/CI detection | False NO-GO on Rust repos | Validated on 4 stacks |
| Phase 2 | Dev-time barrier (reverted) | Generic next-actions, not finding-derived | User feedback on saturation |
| Phase 3 | postinstall symlink | npx used registry cache, not local dist | Verify npx resolution upfront |
| Missing | Version bump | Forgot release process | Pre-flight checklist |
| Missing | Git push | Only local commits | Push with tags |

## Working system (current state)

- **AGENTS.md:** ~4KB master prompt — role, core directive loop, tool constraints, safety gates, state continuity
- **scripts/keep-going.mjs:** Reads NEXT_STEPS.md, runs lint→test→build verification battery
- **NEXT_STEPS.md:** Single source of truth — [DONE] items with evidence, pending items with acceptance checks
- **.pre-commit-config.yaml:** lint+test+build before every commit
- **.github/workflows/ci-cd.yml:** Test on push, publish on `v*` tag
- **package.json scripts:** `keep-going`, `self-scan`, `local`, `clean`

## 2026-12-21 reliability investigation

Registry HTTP endpoint serves 0.2.2; GitHub run 50734600049 shows successful test
and publish jobs. Local candidate 0.2.3 fixes Ruff S108 incorrectly grouped as
critical hardcoded-secret and S603/S607 promoted to high without input evidence.
The adapter regression failed before the fix and passed afterward. Full tests:
92/92 outside sandbox; sandbox npx version check timed out, normal npx returned
immediately. Lint and build pass. npx self scan: 0 blockers, 3 medium warnings.
npx Ruff-only scan of always-near-you: 259 findings, 2 blockers; all 16 affected
review findings medium. Full sandbox scan: 9 blockers and a Gitleaks timeout;
Ruff status failed there, but succeeded outside sandbox. Module-level server.ts:25
is still wrongly described by ai-shipcheck as request-path I/O. See NEXT_STEPS.md
for unresolved accuracy/coverage work. This is not a deployment-readiness claim.
Package lock still declared 0.1.5 despite package.json 0.2.2; both now 0.2.3.
Publication remains pending owner approval and independent review.

External review receipt: configured J Code/NIM read-only harness could not start
inside sandbox; the approved normal-permission attempt timed out at 60 seconds
(exit 75, underlying rc 124). No external review verdict was obtained.
