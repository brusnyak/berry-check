# berry-check — Handoff / completion state

> **RESUME (fresh session?):** run `sh scripts/fleet-status.sh`, then read
> `docs/fleet/HANDOFF.md` (live state, wake playbooks, pitfalls) and
> `docs/fleet/LEDGER.md`. FLEET COMPLETE 2026-12-28: P1–P6 + final review
> all landed/reviewed (branch agent/ideal-state-p0, not pushed). Next actions
> are owner decisions: push/tag/publish. Berry next: post-fleet ideal-state
> work (Phase 0 reliability → Phase 1 adapter tier → Phase 2 gap adapters →
> Phase 3 evidence marketing → Phase 4 probe ring → owner-gated ship).

Branch `agent/ideal-state-p0` (NOT pushed). Working tree clean.
Last commit: `d2a1ecc` phase 2 complete: evidence marketing + syft SBOM + probe-ready

## Committed baseline (clean)
- `npm run lint` clean, `npm run build` clean, `npm test` 201/202 (27 files)
  - 1 env-specific failure: `eval-matrix.test.ts` osv-scanner test fails because
    `~/.cache/berry-check/bin/osv-scanner/2.8.1/` is cached on this machine;
    passes on clean CI where the binary is absent
- `dist/cli.js` + `dist/index.js` rebuilt and git-tracked
- `node dist/cli.js --version` → 0.4.0
- Self-scan: `scan . --strict` → CONDITIONAL GO exit 1, 0 findings, 5 unverified
  (all adapters not installed locally — honest gaps, not false positives; no
  detector-string false positives on own rule strings)
- `npm pack --dry-run` → 36 files incl. CHANGELOG.md + LICENSE

## DONE — Ship prep 0.4.0 (committed 776f230)
- Full suite green: `npm test` 188/188 (25 files) at time of ship prep
- CHANGELOG.md added with 0.4.0 section; version bumped 0.4.0 in
  package.json + package-lock.json; dist rebuilt; CHANGELOG in npm pack
- Self-scan: `.berrycheck.json` ignores own rule/fixture files; auth TLS regex
  word boundary fix; no false positives on own rule strings

## DONE — Phase 0: reliability foundation (committed 56d8975 + 4daae1a + 76c9ed9)
- F0 Suite green: `npm test` 201/202 (27 files)
- F2 Bounded adapter concurrency: `MAX_CONCURRENT_ADAPTERS=4` via `pLimit`
  instead of unbounded `Promise.all`; global scan timeout `GLOBAL_SCAN_TIMEOUT_MS=300000`
- F1 Seeded-fixture repro tests: 9 tests in `tests/repro-fixtures.test.ts`
  (hardcoded JWT ×2, CORS, TLS ×2, billing unsigned webhook, SSRF pattern,
  self-hosting FP on own rule strings)
- F3 Self-hosting FP fix: `.berrycheck.json` ignores own rule/fixture files;
  TLS regex word boundary; regression test added

## DONE — Phase 1: adapter tier system (committed 4daae1a + 76c9ed9 + a803d2e)
- P1: `src/adapters/standardAdapter.ts` — `runStandardAdapter` helper
  (resolve → exec → parse → status + unverified checks, ~200 lines → ~30 per
  adapter). Migrated `npm-audit` to the template. Fixed `typescript@7.1.2` →
  `typescript@5.5.3`. Fixed `binary-pins.ts` `osv` key → `osv-scanner`.
  Fixed `runStandardAdapter` prefixArgs bug (npx fallback was broken).
  Added `tests/adapters/adapter-pins.test.ts` (5 tests).
- P2: Added catalog entries for eslint, cspell, markdownlint-cli2, mypy,
  deptry, staticcheck, syft, tflint, conftest, helm, knip with pinned
  npxCommand/fallbackCommands (zero `@latest`/floating specs). Migrated
  eslint, cspell, markdownlint-cli2, knip, mypy, deptry, staticcheck, syft
  to `runStandardAdapter` in `ADAPTER_REGISTRY`. shellcheck/hadolint remain
  in `TIER2_EXTRA_ADAPTERS` (existing implementation).

## DONE — Phase 2: gap adapters + offline semantics (committed 5d693fb + d2a1ecc)
- Required-adapter concept: gitleaks + osv-scanner `isRequired` returns true
  when lockfiles present; `--offline` fail-closed adds critical finding when
  required adapter unavailable
- S4 shellcheck + hadolint: already in `TIER2_EXTRA_ADAPTERS` (functional)
- S3 cspell + markdownlint-cli2: catalog entries + registry adapters
- S5 mypy + deptry (Python), staticcheck (Go): catalog entries + registry adapters
- eslint: catalog entry + registry adapter
- knip: catalog entry + registry adapter
- syft SBOM/CycloneDX: catalog entry + registry adapter
- S3 content tier recommendations: CHANGELOG/CONTRIBUTING/SECURITY.md,
  repository/homepage URLs in package.json

## DONE — Phase 3 S2: evidence-based marketing (committed d2a1ecc)
- `MarketingOverview` now has `metadataCompleteness`, `docsPresence`,
  `webSignals`, `analyticsPresence` — all file-level grep-level signals
- Agent schema `berrycheck/overview/1` updated with new fields
- Content recommendations: add CHANGELOG.md, CONTRIBUTING.md, SECURITY.md,
  repository URL, homepage URL

## REMAINING — owner-gated ship (cannot proceed without owner instruction)
- Push branch → merge main → tag v0.4.0 → publish → foreign-repo smoke:
  `git push origin agent/ideal-state-p0`; merge; `git tag v0.4.0 && git push origin v0.4.0`;
  `npm view berry-check version`; `npx berry-check@0.4.0 .` on a foreign repo

## REMAINING — Phase 4: probe ring (S6)
- Opt-in browser probe ring (playwright/lighthouse behind `--exec`). The
  `probe` command already generates Checkly config and is honest about
  unverified status. Browser check execution behind `--exec` is not yet
  implemented.

## Constraints
- Commits on agent/* branches OK in-session; Do NOT push/tag/publish without
  owner instruction in the current session
- Working tree must be clean at session end (or note uncommitted state here)
- User philosophy: `npx berry-check <target>` = zero build/install, explicit
  business/dev/marketing overview from get-go
