# Handoff: BerryCheck overview redesign (ai-shipcheck style)

**Status:** NOT built — prep only. Next session should implement per this doc.
**Branch:** `agent/ideal-state-p0` (not pushed). Working tree dirty with prior reliability fixes — preserve them; do not commit/push/tag/publish.
**Reference output style:** `npx ai-shipcheck .` (see user-provided example in this session). Goal: `berry-check overview <dir>` looks like that — box-drawn sections, category progress bars with scores, severity-grouped findings with file:line + snippet + fix + confidence + explain command, "Not assessed" section, verdict with overall score, scanned stats line.

---

## 1. Target output style (from ai-shipcheck example)

```
   READY   98/100 across 34 assessed checks                                                                berry-check

  Detected: Express, Prisma, Stripe, Vitest · TypeScript + JavaScript · tests present · CI configured
  Assessed: 34 of 63 checks run · 7/9 categories scored · 137 files · 1 not assessed

  Security                        ████████████████  100  clean
  Authentication & Authorization  ████████████████  100  clean
  ...
  Observability                   ██████████████░░   86  2 findings
  Accessibility                   ················  n/a

  Findings

  MEDIUM   2 server modules log through console with no structured logger installed
      src/cli.ts:406:5
      │ console.error(`Error: ...`);
      Server code writes log output across 2 modules using console...
      Fix: Add a structured logger (pino is fast...)
      observability/console-only-logging · confidence medium · ai-shipcheck explain observability/console-only-logging

  Not assessed (1)
  · security/committed-env-file — ...

  Verdict
  · Overall score 98 with no critical or high-severity findings across 7 assessed categories.

  Scanned 137 files in 177 ms · 34 checks run, 28 not applicable, 1 not assessed · ai-shipcheck v1.0.1
  Static analysis of source code - not a security certification.
```

Key elements to replicate:
- Header line: status chip (`READY`), score `X/100 across N assessed checks`, tool name right-aligned
- Detected line: stack + signals (tests present, CI configured)
- Assessed line: checks run / total, categories scored, files count, not assessed count
- Category rows: name padded, progress bar (█ filled, ░ empty, · n/a), score, status (clean / N findings / n/a)
- Findings grouped by severity (MEDIUM, HIGH, LOW ...): rule title, each finding's `path:line`, code snippet indented with `│`, description, `Fix:`, `ruleId · confidence N · <tool> explain <ruleId>`
- Not assessed section
- Verdict: overall score + findings summary across assessed categories
- Footer: scanned N files in X ms · checks run / not applicable / not assessed · version · disclaimer

---

## 2. What data already exists (do not re-invent)

Read these files before building:

- `src/overview/generator.ts` — builds `OverviewReport` with `business` (surfaces w/ riskLevel/riskReason, monetization, risks), `development` (languages, packageManagers, frameworks, testInfrastructure, ci, codeQuality, git, dependencies), `marketing` (positioning, publicEntrypoint, cliPackage, dockerized, readme, license, discovery, metadataCompleteness, docsPresence, webSignals, analyticsPresence), `overall` (oneLiner, strengths, concerns, recommendations). Data is already computed — presentation only.
- `src/gate.ts` `evaluateGate()` — returns `categories: CategoryScore[]` with `score` (currently always `null` — see below), `status` (`clean`/`findings`/`not assessed`/`n/a`), `findingsCount`, `blockingCount`, `toolsUsed`. Categories are the 9 standard ones (STANDARD_CATEGORIES in registry.ts).
- `src/types.ts` — `CategoryScore { category, score, status, findingsCount, blockingCount, toolsUsed }`, `OverviewReport`, `MarketingOverview`, etc.
- `src/overview/formatters.ts` — `formatOverviewText` (current plain wall of text — this is what to replace), `formatOverviewJson`, `formatOverviewAgent` (leave JSON/agent untouched).
- `src/adapters/registry.ts` — `STANDARD_CATEGORIES` (line ~91), `ADAPTER_REGISTRY` with `assessedCategories`/`emitsCategories` per adapter (needed for "assessed: X of N checks run" and category coverage).
- `src/types.ts` `Severity` = critical/high/medium/low/warning; `SEVERITY_RANK` in `src/dedup.ts`.

**Gap to fill:** `CategoryScore.score` is always `null` in gate.ts (line 55, 118, 155, 167). Next session must compute a real per-category score (e.g. 100 − weighted deductions per finding severity, floored at 0) and an overall score (weighted across assessed categories) for the header/verdict.

---

## 3. What to build

**New file: `src/overview/ui.ts`** — pure rendering helpers, no file I/O, no network:

- `box(title: string, lines: string[]): string` — rounded/double-border section box (unicode box-drawing chars). No ANSI inside box borders.
- `chip(label: string, status: 'clean'|'findings'|'n/a'|'not assessed', count?: number): string` — color-coded status chip.
- `progressBar(score: number | null, width: number): string` — `█` filled, `░` empty, `············` for n/a.
- `severityColor(severity): string` — ANSI color (critical=red, high=red, medium=yellow, low=blue, warning=gray).
- `colorEnabled()` — honor `process.stdout.isTTY`, `FORCE_COLOR`, `NO_COLOR`.
- `compactLine(report): string` — single-line summary when not a TTY or `--quiet` (e.g. `berry-check overview nina-lean · library · ai,mcp · revenue medium · score 98`).
- `formatOverviewText(report)` rewrite — delegate to the above; produce the ai-shipcheck-styled output.

**Where findings come from:** `report.business.risks` (top 6 critical/high) is too coarse. Next session should pass ALL findings into the overview report or group `report.findings`-equivalent by severity. Simplest: reuse `report.business.risks` for the findings section but expand to include medium/low, OR add a `findings: Finding[]` field to `OverviewReport`/`OverallAssessment`. Recommendation: add `findings` to `OverallAssessment` populated from `report.business.risks` (already has ruleId/title/severity/path/line/remediation) — plus category grouping from `gate.categories`.

**Not assessed:** categories with status `not assessed` → list their IDs + reason (from unverifiedChecks where category matches, or "No environment files..." style reason derived from adapter availability).

**Explain command:** `<tool> explain <ruleId>` where `<tool>` = `berry-check` (or the detectedBy tool). E.g. `berry-check explain observability/console-only-logging` — but explain currently takes native ruleIds. Map: use `f.ruleId` directly; `berry-check explain <ruleId>` works for native rules.

---

## 4. Files to touch

| File | Change |
|---|---|
| `src/overview/ui.ts` | NEW — box/chip/progressBar/color/compactLine helpers + rewrite of text rendering |
| `src/overview/formatters.ts` | `formatOverviewText` delegates to `ui.ts`; leave `formatOverviewJson`/`formatOverviewAgent` untouched |
| `src/overview/generator.ts` | Add `findings` to `OverallAssessment` (populate from `business.risks` + category mapping); optionally overall score |
| `src/gate.ts` | Compute real `CategoryScore.score` per category (0–100) + overall score in return |
| `src/types.ts` | `CategoryScore.score` type stays `number \| null`; add `findings?: Finding[]` to `OverallAssessment` if needed |
| `tests/overview-marketing.test.ts` | Existing A4/A5 tests must still pass; add tests for new UI (box rendering, progress bar, severity grouping) |
| `tests/` | New `tests/overview-ui.test.ts` for ui.ts helpers (pure, easy to test) |

---

## 5. Acceptance criteria (pass tests before calling done)

1. `npm run lint` (tsc --noEmit) — clean
2. `npm run build` — success
3. `npm test` — all green (including existing overview-marketing A4/A5)
4. `npx berry-check overview . --format pretty` on this repo prints box-drawn sections with category progress bars, score, findings, not-assessed, verdict, footer — visually resembles the ai-shipcheck example
5. `npx berry-check overview . --format json` and `--format agent` output unchanged (machine-readable contract preserved)
6. Non-TTY / `--quiet` / piped output collapses to single-line compact mode
7. `npx berry-check overview <another-project>` works end-to-end (foreign-repo smoke)

---

## 6. Notes / constraints

- No new dependencies (zero-dependency CLI). Use plain ANSI escapes gated on TTY.
- JSON/agent formats must remain unchanged — consumers depend on `berrycheck/overview/1` schema.
- Do NOT touch the scan/gate verdict logic beyond adding `score`; verdict still derives only from real finding severities vs `--fail-on`.
- Work stays local and uncommitted; do not push/tag/publish without explicit owner instruction.
- Use `~/.claude/scripts/trash` for temp files, never `rm -r`.

---

## 7. Suggested first step for next session

Read `src/overview/formatters.ts` `formatOverviewText` (lines 38–115) and `src/gate.ts` (lines 28–197), then write `src/overview/ui.ts` and rewrite `formatOverviewText` to delegate to it. Test-first: write `tests/overview-ui.test.ts` for the pure helpers before the formatter rewrite.

---

## 8. Research addendum — session 2 (2026-12-29)

### What was actually checked
- `npx ai-shipcheck .` on berry-check: `READY 98/100 across 34 assessed checks`, 34/63 checks, 7/9 categories, 138 files, 195 ms. Findings carry severity, title, `path:line`, code snippet, description, `Fix:`, `ruleId · confidence · ai-shipcheck explain <rule-id>`, plus `Not assessed` and `Verdict` + footer.
- `npx ai-shipcheck /Users/yegor/Developer/nina-lean`: `NEEDS ATTENTION 89/100`, 39/63 checks, detects `TypeScript + JavaScript · tests present · CI configured`, real findings on `server.mjs` (sync IO in request handlers, etc.).
- `npx berry-check .` (current default): overview only, exit 0, no checks/findings/verdict/score — ~8.6s when forced through `--fail-on high --no-allow-npx` instead.
- `npx berry-check . --fail-on high --no-allow-npx`: real scan output already has GO/NO-GO badge, Stack, Surfaces, Assessed, Adapters, Categories, Findings, Unverified Checks, Verdict — much closer to ai-shipcheck than overview is. **But it reports a false-positive CRITICAL SQLi finding on its own doc comment at `src/analyzers/operations.ts:325`** (the new template-literal regex matches the comment that describes the pattern). Self-scan must be zero-FP.
- Peer npx tools whose README/metadata were checked: `ai-shipcheck` (9 categories, 63 rules, confidence, explain, honest not-assessed, Node 22, 1 runtime dep), `standout` (Wrapped card UX: boxed stats, bars, next-step commands, local-first, adaptive), `knip` (unused deps/exports/files), `publint` + `@arethetypeswrong/cli` (packaging correctness), `depcheck`, `license-checker`, `npm-check-updates`, `git-truck`, `repomix`, `cloc`. Pattern: one clear job, concrete evidence + fix, honest scope, polished TTY output. CLI guidance: `NO_COLOR`, `FORCE_COLOR`, `isTTY` detection, never rely on color alone, compact when piped (`clig.dev` / `no-color.org`).

### Gaps in the handoff above (fix before/while building)
1. **Substance, not just presentation.** `overview` only runs 4 native analyzers; it never calls the gate/adapters, so the handoff's "findings from `business.risks`" is only critical/high native findings — nothing like ai-shipcheck's 34 assessed checks. Meanwhile the canonical command `npx berry-check .` routes to overview, so a user never sees findings or a verdict by default. Decide the default: make bare `berry-check <dir>` run the scan/gate (findings + score + verdict + exit code, ai-shipcheck style), and keep `overview` (or `--fast`) as the native-only capability summary; if overview stays the default it must be scan-backed. Update README and routing tests; keep JSON/agent/SARIF/markdown contracts additive-only.
2. **Adaptive, not a fixed dump.** Omit empty noise: don't print 5 `○` empty surfaces, irrelevant marketing fields, or "Clarify how users access this project" for a private harness. Show Business only when a surface is active; show packaging only as actionable gaps. Lead with Detected → Assessed → Categories → Findings → Next steps.
3. **Detector accuracy on real repos (nina-lean evidence).** Current overview says `tests: yes (unknown-runner)` despite `tests/voice-helper.test.mjs` and `scripts.lint`; `Frameworks: none` despite `server.mjs` + `public/index.html`; `Code quality: lint=no` despite `scripts.lint`; `Public entrypoint: no`; `positioning: library` for a cargo+node harness; `Dependencies: 0 total` ignoring Cargo/bun/pyproject. Fix detection in `src/overview/helpers.ts` / `generator.ts` / `context.ts`: package.json scripts, Cargo.toml, bun/py manifests, test file globs, real entrypoints, frameworks.
4. **Honest score math.** Only assessed categories count; n/a excluded from denominator; severity/confidence weighted deductions; never print clean unless an analyzer ran. Compute in `src/gate.ts` (or overview mapping), keep scan JSON shape backward-compatible (additive or schema version).
5. **Self-scan reliability bug.** Fix the SQLi rule to ignore comments/strings (and add a regression test) so berry-check does not flag its own rule doc at `src/analyzers/operations.ts:325`.
6. **Style/polish.** Use the ai-shipcheck information architecture + standout craft: box/dividers, severity color chips gated on `isTTY`/`NO_COLOR`/`FORCE_COLOR`, progress bars, compact single-line mode when piped, `explain <rule-id>` hint, explicit next steps. No ANSI in machine formats.

### Revised build order
1. Make the default command scan-backed and useful; fix the SQLi self-FP; update README/tests; keep suite green.
2. Add honest per-category + overall scores (with findings/coverage in the report) without breaking machine contracts.
3. Fix detection for real multi-language repos; add a nina-lean-like fixture test.
4. Build adaptive UI renderer (scan pretty + overview), compact/non-TTY, colors; tests first.
5. Verify: `npm run lint`, `npm run build`, `npm test`, smoke `npx berry-check .` on berry-check (zero self-FP) + `nina-lean` + `--format json` unchanged schema.
