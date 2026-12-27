# berry-check — Next Steps

## Current state (2026-12-27)

- Branch: `agent/ideal-state-p0` (committed locally, not pushed). Working tree clean.
- Last commit: 901e269 "feat: Stage 7 probe (Checkly extension) + reliability hardening + enterprise assessment"
- `npm run lint`: clean. `npm run build`: clean. `npm test`: 129/134 pass (5 pre-existing environmental failures in compare-tool.test.ts). P0 + reliability + adapter tests: 30/30 pass (incl. 5 new recall regression tests).
- Self-scan: `GO, exit 0, blocking 0, unverified 0, gitleaksRan=true` (deterministic ×3).
- Enterprise fixture scan: NO-GO exit 1, 11 findings, all 6 previously-missed issues now detected.
- SARIF output: 2.1.0 schema, proper severity levels, file locations — ready for code-scanning upload.
- `.github/workflows/berrycheck.yml` created (ship gate on push/PR, SARIF upload).
- `.github/workflows/refresh-pins.yml` updated (fails CI on binary pin drift).
- `--fix-plan` remediation playbook implemented (grouped by root cause, prioritized by severity, PR body template).
- Probe extended with container restart/OOM + rollback dry-run checks (uptime, TLS, webhook rejection, container restart/OOM, rollback dry-run).
- Enterprise assessment updated: all 6 recall gaps closed; bottom line updated.

## Phase 1: Close native analyzer recall gaps — DONE
Surface activation (context.ts), webhook detection (billing.ts), AI agent loop (jsGraph.ts + aiLlm.ts), JWT direct assignment (auth.ts), CORS object assignment (auth.ts), `continue` removal (auth.ts).

## Phase 2: CI/CD integration — DONE
`.github/workflows/berrycheck.yml` + `refresh-pins.yml` fails CI on drift.

## Phase 3: Remediation playbook / fix plan — DONE
`--fix-plan` flag implemented in cli.ts + fixplan.ts.

## Phase 4: Probe/Checkly improvements — DONE
Container restart/OOM + rollback dry-run checks added to probe.ts.

## Phase 5: Polish & verification

### [ ] 5.1 Full lint/test/build + self-scan on this repo + 2 other projects
- Done: self-scan on berry-check (GO) + enterprise fixture (NO-GO, 11 findings)
- Still needed: scan on a third real project (e.g. nina, nina-2.0-, always-near-you)

### [ ] 5.2 Commit locally (no push)

## Loop instruction
Work top un-done item first. For each: write/reproduce the failing test or CLI call, implement the smallest fix, run lint/test/build + live self-scan on this repo + at least one other project, then log result. Do not commit without owner approval.

## Loop reflection
All implementation phases done. Remaining: third-project validation scan + local commit. State saved here; git log + this file rebuild context in <30s.
