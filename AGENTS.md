# BerryCheck AGENTS.md

BerryCheck v0.1.4 — multi-language code governance, AI/MCP safety, and business readiness ship-gate CLI.
Type: `module`, Node >= 20 (`Node >= 22` recommended for bundled `ai-shipcheck`).

## Essential Commands

| Command | Purpose |
|---|---|
| `npm test` | `vitest run` — runs 23 tests across `tests/selection.test.ts`, `tests/ideal-state.test.ts`, and `tests/benchmarks.test.ts` |
| `npm run lint` | `tsc --noEmit` — typecheck only |
| `npm run build` | esbuild bundles `src/cli.ts` → `dist/cli.js` and `src/index.ts` → `dist/index.js`; removes `dist/` first |
| `npm run benchmark` | Runs `berry-check` alongside locally installed standalone tools across `tests/fixtures/` |
| `npm start` | `node dist/cli.js` |
| `npm run dev` | `tsx server.ts` |
| `npm run clean` | `rm -rf dist .berrycheck` |

`tsconfig.json` has `noEmit: true` and `moduleDetection: "force"`. There is no `tsc` emit; build goes through esbuild.

CLI is `src/cli.ts` with commands: `scan` (default `--full`; `--diff` opt-in), `doctor`, `init`, `explain`, `rules`, `adapters`, `help`, `version`. Exit codes: `0` = GO / CONDITIONAL GO; `1` = NO-GO or CONDITIONAL GO with `--strict`; `2` = arg/config/runtime error.

## Code Organization

```
src/
  index.ts            runScan(options) — top-level orchestrator
  cli.ts              arg parser + command dispatch
  config.ts           loadConfig(rootDir), DEFAULT_CONFIG, DEFAULT_IGNORE_DIRS
  types.ts            core types (Severity, Verdict, ExecutionClass, SurfaceName, Finding, ScanReport, ...)
  context.ts          buildCapabilityGraph(), safeReadText(), isPathIgnored(), surface inference, --diff git scoping
  adapters/
    catalog.ts        ADAPTER_CATALOG (18 integrated adapters + 4 candidates)
    registry.ts       ADAPTER_REGISTRY, STANDARD_CATEGORIES, standardizeCategory(), runExternalAdapters()
    runner.ts         resolveBinary(), execBinary(), probeVersion(), redactSecretSnippet()
  analyzers/
    index.ts          runNativeAnalyzers() — auth, billing, aiLlm, mcp, operations + runtime reminders
    auth.ts           analyzeAuthSurface()
    billing.ts        analyzeBillingSurface()
    aiLlm.ts          analyzeAiLlmSurface()
    mcp.ts            analyzeMcpSurface()
    operations.ts     analyzeOperationsSurface()
    codeUtils.ts
    unverified.ts
  gate.ts             evaluateGate() — category scoring, honest `not assessed` status, verdict
  dedup.ts            deduplicateFindings() — line bucketing
  auditPack.ts        generateAuditPack(), runAiReview() (Gemini)
  reporters.ts        pretty, JSON, Markdown, and SARIF formatters
  doctor.ts           doctor command
  rules.ts            rule definitions
```

Architecture is 4 layers (see `docs/ARCHITECTURE.md`):

1. **Context & Capability Graph** (`src/context.ts`) — full walk default (`--diff` opt-in via git); infers 6 surfaces from manifests/deps/imports: `billing`, `aiLlm`, `mcp`, `authDb`, `publicWeb`, `cliPackage`.
2. **External Adapter Orchestrator** (`src/adapters/`) — `execFile` (no shell), per-adapter timeouts, `executionClass` gating (`static-read` default; `code-exec`/`network-probe` require `--exec`), license policy enforcement (`local-byo` vs `--oss-only`).
3. **Deduplication & Category Scoring** (`src/dedup.ts`, `src/gate.ts`) — dedup key `(normalizedPath, lineBucket, findingClass)`; 0-100 scores (`null` + `not assessed` when an applicable category has 0 executed checks); verdict exit codes 0/1/2.
4. **Bounded Audit Pack** (`src/auditPack.ts`) — 48KB cap, `.berrycheck/audit-pack.json` + `.md`, optional `--ai-review` via Gemini.

## Adapter Orchestration

- **18 integrated adapters** in `ADAPTER_CATALOG`: `ai-shipcheck`, `ruff`, `pip-audit`, `govulncheck`, `gosec`, `gitleaks`, `trivy`, `osv-scanner`, `opengrep`, `semgrep`, `bearer`, `tsc`, `npm-audit`, `pnpm-audit`, `mcp-scan`, `pytest`, `promptfoo`, `garak`.
- **9 `STANDARD_CATEGORIES`** in `src/adapters/registry.ts`.
- `executionClass` (`ExecutionClass`): `static-read | code-exec | network-probe`. Adapters with `code-exec` or `network-probe` are skipped unless `--exec` is passed.
- `licensePolicy` (`LicensePolicy`): `local-byo | oss-only`. Enforced against adapter licenses.
- External findings matching `DEFAULT_IGNORE_DIRS` or `config.ignore` are filtered via `isPathIgnored()`.

## Testing

- `tests/selection.test.ts` — adapter/category selection, diff scoping, and gate logic.
- `tests/ideal-state.test.ts` — version sync, native Auth rules, multi-language routing, runtime reminders vs strict gate, pretty compaction.
- `tests/benchmarks.test.ts` — live `ai-shipcheck`/`tsc` comparison and real-subprocess schema-contract tests across JS/TS, Python/MCP, Go/IaC, and Clean SaaS fixtures (`tests/fixtures/` excluded from root `tsconfig.json` and `vitest.config.ts` auto-discovery).