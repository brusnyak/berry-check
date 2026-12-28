# compare-tool.mjs — Spec

**Status:** spec only (no code yet).  
**Owner:** CompareToolSpec agent.  
**Related:** `src/adapters/registry.ts` (ADAPTER_REGISTRY standalone commands), `src/adapters/catalog.ts` (ADAPTER_CATALOG), `src/types.ts` (Finding, AdapterStatus), `tests/reliability.test.ts` (precision/recall helpers), `scripts/benchmark.mjs` (existing multi-fixture benchmark), `docs/ADAPTERS.md` (adapter runbook), `AGENTS.md` (commands & conventions).

---

## 1. Problem, user, evidence

**User request:** A single `compare-tool.mjs` script that runs every standalone adapter command on a target dir (e.g. ShipCheck), runs berry-check on the same dir, compares each tool's output vs berry-check's attributed findings (precision/recall), prints per-tool metrics, and exits nonzero on threshold breach.

**Evidence gathered (path:line):**
- Standalone command table per tool — `src/adapters/registry.ts` `ADAPTER_REGISTRY` entries (ai-shipcheck `['.', '--format', 'json']`; gitleaks `['dir', root, '--no-banner', '--report-format', 'json', '--report-path', tmp, '--exit-code', '1']`; ruff `['check','--output-format','json','--select','S,B,ASYNC',...pyFiles]`; pip-audit `['-f','json',...,'-r',reqFile]`; govulncheck `['-format','json','./...']`; gosec `['-fmt','json','-quiet','./...']`; trivy `['fs','--format','json','--quiet','--scanners','vuln,misconfig','.']`; osv-scanner `['scan','--format','json','-r','.']`; opengrep `['scan','--json','--quiet',...targets]`; semgrep `['scan','--config','auto','--json','--quiet','--metrics=off',...targets]`; bearer `['scan','.','--format','json','--quiet','--exit-code','0']`; tsc `['--noEmit','--pretty','false']`; npm-audit `['audit','--json','--omit=dev']`; pnpm-audit `['audit','--json','--prod']`; mcp-scan `['scan','--json',mcpFile]`; pytest `['-q']` (code-exec, needs `--exec`); promptfoo `['eval','--no-progress-bar','-o',tmpOut]` (network-probe, needs `--exec`); garak reads `.hitlog.jsonl` artifacts directly — registry.ts:301-2480).
- Binary resolution & skip semantics — `src/adapters/runner.ts` `resolveBinary` (node_modules/.bin first, then PATH); missing binary → not a failure, recorded as skipped/unverified.
- Precision/recall definitions & matching rule — `tests/reliability.test.ts:124-152` (`lineBucket=floor(max(1,line)/3)`, `normPath`, `matchesReal` ruleId-exact-or-path+lineBucket, `precisionOf`, `recallOf`); `scripts/benchmark.mjs:42-88` identical logic.
- Thresholds & exit behavior — `scripts/benchmark.mjs:12-13` (`PRECISION_THRESHOLD=1.0`, `RECALL_THRESHOLD=env 0.8`), exit `1` on any breach, `0` otherwise; skipped tools logged not failed.
- berry-check invocation — `dist/cli.js` built via `npm run build`; explicit `scan <target> --format json` (flag-aware default means bare target + `--format json` is overview); exit codes 0/1/2 per AGENTS.md; report shape in `src/types.ts` `ScanReport` (findings[], `detectedBy`, capabilities, adapters[]).
- Existing comparison test — `tests/shipcheck-comparison.test.ts` exists (7.7KB); `tests/benchmarks.test.ts` runs live ai-shipcheck/tsc comparison.

---

## 2. Scope and explicit non-goals

### In scope
- A single executable `scripts/compare-tool.mjs` (ESM, Node >= 20, shebang `#!/usr/bin/env node`).
- Runs **every** standalone adapter command from `ADAPTER_REGISTRY` against a user-supplied target dir.
- Runs berry-check (`dist/cli.js scan <target> --format json`) on the same target dir; adopts its adapter applicability/skip decisions.
- Per tool: parse raw output → normalized real findings `{ruleId, path, line}`; match against berry findings attributed to that tool (`detectedBy` includes tool id); compute precision & recall.
- Print per-tool metrics table; print phantoms (berry attributions not in tool output) and missed (tool findings berry dropped).
- Exit nonzero (`1`) when any measured tool breaches precision or recall threshold; exit `0` when all thresholds met.
- Skip-if-not-installed: tool absent on PATH/node_modules/.bin → logged `SKIPPED`, counted separately, not a failure.
- CLI: target dir positional; thresholds via env vars (`BERRY_PRECISION_THRESHOLD`, `BERRY_RECALL_THRESHOLD`); optional `--format pretty|json`; optional `--adapter <id>` filter; optional `--quiet`.
- Edge cases: non-JSON output (treat as parse error / zero real findings, record), text-only tools (tsc → parse `TS\d+` errors from stdout+stderr; pytest → detect failure via exit code / "failed" text), garak hitlog (count `.hitlog.jsonl` lines).
- Respect `executionClass` gating: `code-exec` (pytest) and `network-probe` (promptfoo, garak) require `--exec`; without it, report as `SKIPPED (needs --exec)`, not a failure.

### Non-goals (explicit)
- No modifications to `src/`, `tests/`, `dist/`, or `package.json` (spec only this ticket).
- No npx/uvx auto-install (`allowNpx` out of scope; only locally installed binaries).
- No `--diff` scoping; always full scan of target dir.
- No license-policy (`--oss-only`) filtering; all cataloged tools are candidates regardless of license tier.
- No SARIF/Markdown output from compare-tool itself beyond optional `--format json` of its own metrics report.
- No fixing berry-check or adapters; compare-tool is read-only observation.

---

## 3. Interfaces, data shapes, failure paths, edge cases

### 3.1 CLI interface
```
compare-tool.mjs <targetDir> [options]

Options:
  --adapter <id>          Run only this adapter (repeatable). Default: all applicable.
  --format <pretty|json>  Output format of compare-tool's own metrics report (default: pretty).
  --quiet                 Suppress per-tool detail; rely on exit code + summary line.
  --exec                  Allow code-exec / network-probe adapters (pytest, promptfoo, garak).
  -h, --help              Print help.
  -v, --version           Print version.

Env:
  BERRY_PRECISION_THRESHOLD  default 1.0 (any phantom attribution = failure)
  BERRY_RECALL_THRESHOLD     default 0.8
```

Exit codes:
- `0` all measured tools at/above thresholds.
- `1` any measured tool below a precision or recall threshold.
- `2` argument/config/runtime error (missing target dir, berry-check binary missing, build absent).

### 3.2 Tool command table (from ADAPTER_REGISTRY)

| id | binary | standalone args (cwd = targetDir) | applicability | class | output kind |
|---|---|---|---|---|---|
| ai-shipcheck | `ai-shipcheck` | `. --format json` | ts/js | static-read | JSON (findings[]) |
| gitleaks | `gitleaks` | `dir <root> --no-banner --report-format json --report-path <tmp> --exit-code 1` | any | static-read | JSON array (written to tmp file) |
| ruff | `ruff` | `check --output-format json --select S,B,ASYNC <pyFiles...>` | python | static-read | JSON array |
| pip-audit | `pip-audit` | `-f json [-r requirements.txt]` | python | static-read | JSON (array or {dependencies}) |
| govulncheck | `govulncheck` | `-format json ./...` | go | static-read | NDJSON stream |
| gosec | `gosec` | `-fmt json -quiet ./...` | go | static-read | JSON ({Issues}) |
| trivy | `trivy` | `fs --format json --quiet --scanners vuln,misconfig .` | any | static-read | JSON ({Results}) |
| osv-scanner | `osv-scanner` | `scan --format json -r .` | any | static-read | JSON ({results}) |
| opengrep | `opengrep` | `scan --json --quiet [targets|.]` | ts/js/py/go | static-read | JSON ({results}) |
| semgrep | `semgrep` | `scan --config auto --json --quiet --metrics=off [targets|.]` | ts/js/py/go | static-read | JSON ({results}) |
| bearer | `bearer` | `scan . --format json --quiet --exit-code 0` | authDb/aiLlm | static-read | JSON |
| tsc | `tsc` | `--noEmit --pretty false` | ts + tsconfig.json | static-read | text (stdout+stderr) |
| npm-audit | `npm` | `audit --json --omit=dev` | package-lock.json | static-read | JSON |
| pnpm-audit | `pnpm` | `audit --json --prod` | pnpm-lock.yaml | static-read | JSON |
| mcp-scan | `mcp-scan` | `scan --json <.mcp.json>` | mcp surface | static-read | JSON |
| pytest | `pytest` | `-q` | python + test_*.py | code-exec (--exec) | text |
| promptfoo | `promptfoo` | `eval --no-progress-bar -o <tmpOut>` | aiLlm + promptfooconfig | network-probe (--exec) | JSON (written to tmp file) |
| garak | `garak` | (no CLI run) reads `.hitlog.jsonl` artifacts | aiLlm + .hitlog.jsonl | network-probe | hitlog file (line count) |

Applicability mirrors registry `isApplicable` (languages / surfaces / manifest presence) so irrelevant tools are skipped without running.

### 3.3 Data shapes

**Tool spec (internal):**
```ts
interface ToolSpec {
  id: string;            // adapter id
  bin: string;           // binary name
  args: (rootDir: string) => string[];  // build args, cwd = rootDir
  output: 'json-stdout' | 'json-tmpfile' | 'text' | 'hitlog';
  tmpFile?: boolean;     // writes JSON to a temp file to be read after run
  langs?: string[];      // applicability languages ('*' = any)
  requiresExec?: boolean; // code-exec / network-probe
  parse: (stdout: string, rootDir: string, execResult) => RealFinding[] | {findings, parseError?}
}
```

**RealFinding:**
```ts
interface RealFinding { ruleId?: string; path: string; line: number; }
```

**Per-tool result:**
```ts
interface ToolResult {
  id: string;
  installed: boolean;
  skippedReason?: string;           // not installed / needs --exec / not applicable
  ran: boolean;
  stdout: string; stderr: string; exitCode: number|null; ms: number;
  realFindings: RealFinding[];
  parseError?: string;              // non-JSON / malformed
  berryAttributed: Finding[];       // berry findings with detectedBy.includes(id)
  precision: { p: number; n: number; phantoms: Finding[] };
  recall: { r: number; n: number; missed: RealFinding[] };
  ok: boolean;                      // p>=precThresh && r>=recThresh
}
```

**Summary:**
```ts
interface Summary {
  targetDir: string;
  measured: number; skipped: number; failures: number;
  precisionThreshold: number; recallThreshold: number;
  anyFailure: boolean;
  tools: ToolResult[];
}
```

### 3.4 Matching rule (from reliability.test.ts / benchmark.mjs)
- `lineBucket(line) = Math.floor(Math.max(1, line) / 3)`
- `normPath(rootDir, p) = path.relative(rootDir, path.resolve(rootDir, p)).replace(/\\/g,'/').replace(/^\.\//,'')`
- Berry ruleId normalized: strip `tool:` prefix → `berry.ruleId.split(':').slice(1).join(':')`
- `matchesReal(berry, reals)`: true if any real has `r.ruleId && bRule && r.ruleId === bRule` (exact), **else** `r.path === berry.path && lineBucket(r.line) === lineBucket(berry.line)` (path + lineBucket).

### 3.5 Precision / recall
- `precision = (attributed - phantoms) / attributed` ; if no attributed findings → `1.0` (vacuous). `n = attributed.length`.
- `recall = (reals - missed) / reals` ; if no real findings → `1.0` (vacuous). `n = reals.length`.
- Phantom = attributed berry finding with no matching real finding.
- Missed = real finding with no matching attributed berry finding.

### 3.6 Failure paths
- Binary not found → `installed: false`, `skipped: 'not installed'`, not a failure, not measured.
- `code-exec`/`network-probe` without `--exec` → `skipped: 'needs --exec'`, not a failure.
- Not applicable to target stack (per `isApplicable`) → `skipped: 'not applicable'`, not measured.
- Tool runs but exits nonzero (e.g. tsc finds errors, pytest fails) → still `installed: true`, `ran: true`; parse stdout/stderr; exit code itself is not a failure of compare-tool.
- Non-JSON / malformed JSON → `parseError` recorded, `realFindings = []` (recall vacuously 1.0, precision computed on attributed vs empty reals → likely 0 phantoms → precision 1.0; tool contributes no real findings so recall can't be "missed").
- berry-check produces non-JSON → runtime error, exit `2`.
- berry-check binary (`dist/cli.js`) missing → exit `2` with message "run `npm run build` first".
- Target dir missing/not a directory → exit `2`.

### 3.7 Edge cases
- **Non-JSON output** (any JSON tool emitting text on error): catch `JSON.parse`, set `parseError`, `realFindings=[]`.
- **tsc (text-only):** parse combined stdout+stderr with `/^(.+?)\((\d+),(\d+)\):\s+error\s+(TS\d+):\s+(.+)$/` → `{ruleId: 'tsc:<code>', path, line}`. Matches benchmark.mjs tsc handling and registry.ts tsc `run`.
- **pytest (text-only, code-exec):** no per-line real findings; real = 1 finding `{ruleId:'pytest:failure', path:'.', line:1}` if exitCode !== 0 and not timed out; else 0. Recall = whether berry attributed a pytest finding when pytest failed.
- **garak (hitlog):** garak exits 0 even on hits; compare-tool reads each `.hitlog.jsonl` in target dir, counts non-empty lines → real finding `{ruleId:'garak:vulnerability-hits', path: logRel, line:1}` per hitlog file with lines>0.
- **promptfoo (tmpfile JSON):** writes report to temp file; compare-tool reads that file after run, parses JSON, extracts failures/errors stats.
- **gitleaks (tmpfile JSON):** writes report to temp file; compare-tool reads that file.
- **govulncheck (NDJSON):** split `/\n(?={)/`, parse each chunk, ignore non-JSON lines.
- **Duplicate ruleIds across tools:** matching is per-tool via `detectedBy`, so no cross-tool confusion.
- **`detectedBy` includes 'berry-check'**: exclude 'berry-check' from tool attribution when matching (per reliability test `no-false-attribution` invariant).
- **Empty target (no findings from anyone):** all vacuous 1.0, all OK, exit 0.

---

## 4. Build order (numbered steps, each with the failing test to write first)

> Note: per the assignment this ticket is **spec only** — steps 2–7 are the plan for the implementation ticket that follows. The spec defines the failing tests (RED) that must be written before code.

1. **RED test: binary resolution & skip.** Write a test that points `compare-tool.mjs` at a temp dir with no tools installed and asserts every tool is `skipped: 'not installed'`, `measured === 0`, exit `0`. (Fails: script doesn't exist / doesn't resolve binaries.)
2. **RED test: run all installed tools on a fixture.** Write a test against a fixture dir (e.g. `tests/fixtures/ts-billing-fullstack`) that asserts each installed tool produces a `ToolResult` with `ran`/`installed` booleans, `realFindings`, `precision`, `recall`, and a summary line. (Fails: no main loop / per-tool runner.)
3. **RED test: precision/recall math.** Unit-test `precisionOf`/`recallOf`/`matchesReal` against synthetic `Finding[]`/`RealFinding[]`: ruleId-exact match, path+lineBucket match, phantom detection, vacuous 1.0 when no attributed/no real findings. (Fails: no matching/metrics functions.)
4. **RED test: thresholds & exit code.** Write a test that forces a precision breach (e.g. threshold 1.0 with a phantom) and asserts exit `1`; forces recall below 0.8 and asserts exit `1`; all-OK asserts exit `0`. (Fails: no threshold/env/exit logic.)
5. **RED test: text-only tools.** tsc on a TS fixture with a deliberate `TS` error → real finding parsed; pytest on a failing `test_*.py` → real failure finding; garak `.hitlog.jsonl` with N lines → N hitlog real findings. (Fails: no text/hitlog parsers.)
6. **RED test: edge cases.** Non-JSON output → `parseError` recorded, no crash; missing target dir → exit `2`; missing `dist/cli.js` → exit `2`; `--adapter <id>` filter → only that tool measured. (Fails: no error handling / CLI parsing.)
7. **GREEN:** Implement `scripts/compare-tool.mjs` per spec (CLI, tool table, runners, parsers, matching, metrics, thresholds, exit codes). Re-run steps 1–6 until green.
8. **REFRACTOR:** deduplicate shared helpers (`lineBucket`, `normPath`, `matchesReal`, `precisionOf`, `recallOf`) by importing the same logic from `tests/reliability.test.ts`/`scripts/benchmark.mjs` where possible rather than copying; keep compare-tool self-contained as a standalone `.mjs`.

---

## 5. Acceptance check (exact commands and expected results)

Run from repo root `/Users/yegor/Developer/berry-check`:

```
# 1. Help / usage
node scripts/compare-tool.mjs --help
# Expect: exits 0, prints usage block with targetDir, --adapter, --format, --quiet, --exec, env vars.

# 2. Missing target dir -> exit 2
node scripts/compare-tool.mjs /nonexistent-dir
# Expect: exits 2, error message about missing target dir.

# 3. Missing berry build -> exit 2 (after removing dist, then restore)
mv dist dist.bak && node scripts/compare-tool.mjs . ; mv dist.bak dist
# Expect: exits 2, "run `npm run build` first".

# 4. All-installed baseline on a fixture (exit 0 when thresholds met)
node scripts/compare-tool.mjs tests/fixtures/ts-billing-fullstack --format pretty
# Expect: exits 0; table lists each tool with real/berryAttr/precision%/recall%/OK or BELOW THRESHOLD; summary "measured=N skipped=M all thresholds met".

# 5. Threshold breach -> exit 1
BERRY_PRECISION_THRESHOLD=1.0 BERRY_RECALL_THRESHOLD=1.0 node scripts/compare-tool.mjs tests/fixtures/ts-billing-fullstack
# Expect: exits 1 if any tool below 100% precision/recall (phantoms or missed).

# 6. Skip-if-not-installed (uninstalled tool not a failure)
# With a tool known absent (e.g. trivy) on PATH: row shows "not installed (skipped)"; measured excludes it; exit driven only by measured tools.

# 7. --adapter filter
node scripts/compare-tool.mjs tests/fixtures/ts-billing-fullstack --adapter gitleaks
# Expect: only gitleaks row measured; others skipped by filter.

# 8. JSON format
node scripts/compare-tool.mjs tests/fixtures/ts-billing-fullstack --format json
# Expect: exits 0; stdout is a single JSON object matching the Summary shape above.
```

Success criteria: every command above produces the expected exit code and output; per-tool metrics are computed using the exact `lineBucket`/`normPath`/`matchesReal`/`precisionOf`/`recallOf` semantics from `tests/reliability.test.ts` and `scripts/benchmark.mjs`; uninstalled and `--exec`-gated tools are skipped, never failures.
