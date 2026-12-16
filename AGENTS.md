# BerryCheck AGENTS.md

BerryCheck v0.1.2 — multi-language code governance / AI-MCP safety / business readiness ship-gate CLI.
Type: `module`, Node >= 20.

## Essential Commands

| Command | Purpose |
|---|---|
| `npm test` | `vitest run` — runs `tests/selection.test.ts` (9 tests) |
| `npm run lint` | `tsc --noEmit` — typecheck only |
| `npm run build` | esbuild bundles `src/cli.ts` → `dist/cli.js` and `src/index.ts` → `dist/index.js`; removes `dist/` first |
| `npm start` | `node dist/cli.js` |
| `npm run dev` | `tsx server.ts` |
| `npm run clean` | `rm -rf dist .berrycheck` |

`tsconfig.json` has `noEmit: true` and `moduleDetection: "force"`. There is no `tsc` emit; build goes through esbuild.

CLI is `src/cli.ts` with commands: `scan`, `doctor`, `init`, `explain`, `rules`, `adapters`, `help`, `version`. Exit codes: `0` = GO / CONDITIONAL GO; `1` = NO-GO or CONDITIONAL GO with `--strict`; `2` = arg/config/runtime error.

## Code Organization

```
src/
  index.ts            runScan(options) — top-level orchestrator
  cli.ts              arg parser + command dispatch
  config.ts           loadConfig(rootDir), DEFAULT_CONFIG, DEFAULT_IGNORE_DIRS
  types.ts            core types (Severity, Verdict, ExecutionClass, SurfaceName, Finding, ScanReport, ...)
  context.ts          buildCapabilityGraph(), safeReadText(), surface inference, --diff git scoping
  adapters/
    catalog.ts        ADAPTER_CATALOG (13 adapters)
    registry.ts       ADAPTER_REGISTRY, STANDARD_CATEGORIES, standardizeCategory(), runExternalAdapters()
    runner.ts         resolveBinary(), execBinary(), probeVersion(), redactSecretSnippet()
  analyzers/
    index.ts          runNativeAnalyzers() — billing, aiLlm, mcp, operations + unverified checks
    billing.ts        analyzeBillingSurface()
    aiLlm.ts          analyzeAiLlmSurface()
    mcp.ts            analyzeMcpsurface()
    operations.ts     analyzeOperationsSurface()
    codeUtils.ts
    unverified.ts
  gate.ts             evaluateGate() — category scoring, verdict
  dedup.ts            deduplicateFindings() — line bucketing
  auditPack.ts        generateAuditPack(), runAiReview() (Gemini)
  reporter.ts         output formatting
  doctor.ts           doctor command
  rules.ts            rule definitions
```

Architecture is 4 layers (see `docs/ARCHITECTURE.md`):

1. **Context & Capability Graph** (`src/context.ts`) — git diff scoping (`--diff` default) or full walk; infers 6 surfaces from manifests/deps/imports: `billing`, `aiLlm`, `mcp`, `authDb`, `publicWeb`, `cliPackage`.
2. **External Adapter Orchestrator** (`src/adapters/`) — `execFile` (no shell), per-adapter timeouts, `executionClass` gating (`static-read` default; `code-exec`/`network-probe` require `--exec`), license policy enforcement (`local-byo` vs `--oss-only`).
3. **Deduplication & Category Scoring** (`src/dedup.ts`, `src/gate.ts`) — dedup key `(normalizedPath, lineBucket, findingClass)`; 0-100 scores; verdict exit codes 0/1/2.
4. **Bounded Audit Pack** (`src/auditPack.ts`) — 48KB cap, `.berrycheck/audit-pack.json` + `.md`, optional `--ai-review` via Gemini.

## Surface Inference & Capability Graph

`buildCapabilityGraph()` infers active surfaces from manifest files (package.json, requirements.txt, etc.), dependencies, and imports. Surface names (`SurfaceName`): `billing | aiLlm | mcp | authDb | publicWeb | cliPackage`.

Native analyzers skip entirely if their surface is inactive — e.g. `analyzeBillingSurface` returns `[]` when `graph.surfaces.billing.active` is false.

`--diff` git scoping: falls back to last commit if working tree is clean; falls back to all files if not a git repo (emits unverified check `UNV-NO-GIT-DIFF`).

`safeReadText()` caps file reads at **512 KB** (`MAX_FILE_BYTES`) and returns `null` on any read error.

## Adapter Orchestration

- `ADAPTER_CATALOG` (13 entries in `src/adapters/catalog.ts`): ai-shipcheck, ruff, gitleaks, trivy, osv-scanner, opengrep, semgrep, bearer, tsc, npm-audit, pytest, promptfoo, garak.
- `STANDARD_CATEGORIES` (9) in `src/adapters/registry.ts`.
- `executionClass` (`ExecutionClass`): `static-read | code-exec | network-probe`. Adapters with `code-exec` or `network-probe` are skipped unless `--exec` is passed (emits unverified check `Requires --exec flag`).
- `licensePolicy` (`LicensePolicy`): `local-byo | oss-only`. Enforced against adapter licenses.
- Adapters run via `execFile` (no shell), 16 MB buffer, `CI=true`, `NO_COLOR=1`.

## Dedup & Gate Scoring

`deduplicateFindings()` dedups on key `(normalizedPath, lineBucket, findingClass)` where `lineBucket = Math.floor(line / 3)`. Findings within ~3 lines of each other with the same `findingClass` merge.

`SEVERITY_RANK`: `critical:4, high:3, medium:2, low:1, warning:1`.
`SEVERITY_PENALTY`: `critical:35, high:20, medium:10, low:4, warning:4`.

`evaluateGate()` computes category scores (0-100) and returns a `Verdict`: `GO | CONDITIONAL GO | NO-GO | ERROR`.

## Config File

`.berrycheck.json` (or `berry.config.json`). Loaded by `loadConfig(rootDir)` in `src/config.ts`. Defaults in `DEFAULT_CONFIG`. Ignored dirs in `DEFAULT_IGNORE_DIRS`.

## Audit Pack & AI Review

`generateAuditPack()` — 48 KB cap, writes `.berrycheck/audit-pack.json` + `.md`. `--ai-review` calls `runAiReview()` via Gemini (`@google/genai`), model `gemini-4-hydrogen`, `store: false`, requires `GEMINI_API_KEY` (see `.env.example`).

## Testing

`tests/selection.test.ts` — 9 vitest tests covering adapter/category selection, diff scoping, and gate logic. Run with `npm test`. Vitest config: `include: ['tests/**/*.test.ts']`.

## Conventions

- Imports use explicit `.ts` extensions (e.g. `from './adapters/registry.ts'`) because `moduleDetection: "force"` and `noEmit: true` in tsconfig.
- Bin entry: `./dist/cli.js` (shebang `#!/usr/bin/env node`, chmod 755). Main: `./dist/index.js`.
- Severity values: `critical | high | medium | low | warning`.
- Severity rank and penalty maps live in `src/dedup.ts`.

## Gotchas

- `tsconfig.json` `noEmit: true` — TypeScript never emits; use esbuild for bundling.
- `"typescript": "^7.0.2"` in package.json devDependencies is unusual (likely a typo) but is what's installed.
- `safeReadText` caps at 512 KB and returns `null` on read error — don't assume large files are fully read.
- `--diff` falls back to all files outside a git repo, emitting `UNV-NO-GIT-DIFF`.
- `code-exec` / `network-probe` adapters require `--exec`; otherwise skipped with `Requires --exec flag` unverified check.
- Native analyzers return `[]` when their surface is inactive.
- `deduplicateFindings` line bucket is `Math.floor(line / 3)` — nearby findings of the same class merge.
- `.gitignore` excludes `.env*` except `.env/example`, plus `dist/`, `node_modules/`, `.berrycheck/`.
- `GEMINI_API_KEY` required for `--ai-review`; `.env.example` documents it.