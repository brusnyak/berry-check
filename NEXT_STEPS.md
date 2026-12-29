Current state: §8 revised plan implemented A–Z locally (uncommitted, prior dirty tree preserved + these changes). Do NOT commit/push/tag/publish without owner instruction.

Done (evidence):
1. Bare `berry-check <dir>` is now the full scan/gate (findings + category bars/scores + verdict + gate exit code) in all formats; explicit `overview` or `--fast`/`--overview` is the fast native summary. README + cli-routing tests updated.
2. SQLi rule ignores line/block comments (src/analyzers/operations.ts) + eval-matrix regression (comment negative). Self-scan: zero findings, CONDITIONAL GO 100/100 assessed (6 unverified adapters only).
3. Detection fixed: node:test/cargo/go/npm-test runners (polyglot collects all), lint from scripts.lint, node:http framework from server.*, public/index.html entrypoint, positioning end-user-app with web entrypoint, dep count across npm+Cargo(workspace+crates, deduped)+pyproject+go.mod (nina-lean: 31), metadata recs suppressed for private packages.
4. Honest scores in gate.ts: 100 − confidence-weighted deductions (crit 20/high 12/med 6/low 2/warn 1), only assessed categories; overallScore = mean of assessed, additive `summary.overallScore` in scan JSON (check-files too).
5. Adaptive UI: src/overview/ui.ts (progressBar/chip/severityColor/colorEnabled NO_COLOR>FORCE_COLOR>isTTY/compactLine) + rewritten overview text (active surfaces only, findings with Fix+explain, gaps not noise matrix) + scan pretty bars/score header. `--compact` single-line; JSON/agent contracts unchanged.
6. Verified: `npm run lint` clean, `npm run build` ok, `npm test` 212/212 (28 files). Smokes: default scan on berry-check (clean, bars), overview on nina-lean + berry-check + overview JSON.

Next steps (pick top un-done item):
1. Owner review of dirty diff; commit on agent/* branch when instructed (dist is git-tracked — rebuild included).
2. Optional: speed (scan ~10s vs ai-shipcheck 195ms) — profile adapter orchestration.
3. Optional: scan on nina-lean end-to-end (--no-allow-npx) for verdict polish.

Loop reflection: substance-before-style was the right call — default scan + self-FP + detection fixed the misleading first impression; styling alone would have shipped a prettier empty report.

Addendum (enterprise roast fixes, same uncommitted tree):
- Cross-tool dedup: normalizedFindingClass in src/dedup.ts (SQLi synonyms across berry/ai-shipcheck/opengrep merge to 1 finding, detectedBy union; fix-plan grouping uses it too). Verified on seeded fixture: 3->1, deduplicatedCount 2.
- Empty target: ERROR exit 2 (gate.ts + reporter badge/verdict), never vacuous GO. cli-routing E2E updated ([0,1,2] on empty tmp).
- Score cap: blocking findings cap overallScore at worst assessed category.
- Removed dead chip() + duplicate progressBar (ui.ts); docs-metadata boilerplate recommendations gated on package.json private.
- TTY color verified under real PTY (6 ANSI, NO_COLOR unset; harness env sets NO_COLOR=1) and FORCE_COLOR/NO_COLOR precedence via subprocess.
- Profile: self-scan 3.7s wall; osv-scanner 3.4s dominates (adapters overlap). npm test 215/215, lint clean.
Remaining roast items: express/fastify not counted as publicWeb surface (context.ts webDeps), unverified-section verbosity, adapter wall-time variance.
- Enterprise no-npx: fallbackAllowed precedence fixed (explicit flag > options/config false veto > BERRYCHECK_NO_NPX/BERRYCHECK_ALLOW_NPX=0 env > default; --offline always wins). Previously CLI default true silently overrode .berrycheck.json allowNpx:false. berryDisplayCommand() (src/command.ts) prints `berry-check` instead of `npx berry-check` in no-npx mode; adapter install hints strip `npx --yes` clauses then. README enterprise section: pinned local install / vendored npm ci + node dist/cli.js / env+config switch. express/fastify/hono/nestjs now activate publicWeb; auth CORS fallback now requires wildcard+credentials in same object (separated-configs FP exposed by surface fix). Single-file zero-install bundle NOT supported (oxc-parser native binding) — vendored path needs npm ci --omit=dev against internal registry. npm test 217/217.
