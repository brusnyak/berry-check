# CLI Reference

## Commands

### `npx berry-check [path]`
Flag-aware default (packet P1): bare `npx berry-check [path]` with no flags prints the business / development / marketing overview and exits 0. Any gate flag — `--diff`, `--strict`, `--fail-on`, `--adapter`, `--category`, `--exec`, `--fix-plan`, `--audit-pack`, `--baseline`, `--write-baseline` — or `--format sarif|markdown` routes the bare command to scan semantics (capability detection, external adapters, native business/AI/MCP analyzers, deduplication, gate evaluation) with a gate exit code. An explicit `overview` subcommand is honored as overview even when gate flags are present; explicit `scan` is unchanged and always runs the governance gate.

### `npx berry-check doctor [path]`
Probes `PATH`, `./node_modules/.bin`, `.venv/bin`, and `venv/bin` for all supported adapters, prints versions and licenses, and reports missing required vs. optional tools.

### `npx berry-check explain <rule-id>`
Prints detailed rationale, remediation steps, and vulnerable vs. secure code examples for a rule (or directs you to `ai-shipcheck explain` / `ruff rule` for external rules).

### `npx berry-check rules`
Lists all built-in BerryCheck native rules.

### `npx berry-check adapters`
Prints the adaptive external tool catalog and license policy evaluation (`--oss-only`, `--format json`).

### `npx berry-check init [path]`
Writes a starter `.berrycheck.json` configuration file.

## Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--full` | enabled | Walk and scan the entire repository |
| `--diff` | off | Scope scan to git uncommitted/staged/last-commit changed files (gate flag) |
| `--format <fmt>` | `pretty` | Output format: `pretty`, `json`, `markdown`, `sarif`, or `agent` (`sarif`/`markdown` on the bare command route to scan semantics) |
| `--adapter <id>` | all matching | Run only the named adapter(s) (repeatable; gate flag) |
| `--category <name>` | all matching | Filter execution & scoring to specific category name(s) (repeatable; gate flag) |
| `--strict` | off | Force exit code `1` on `CONDITIONAL GO` (warnings or `unverifiedChecks`; gate flag) |
| `--exec` | off | Allow code-executing / network-probing adapters (`pytest`, `promptfoo`, `garak`; gate flag) |
| `--fix-plan` | off | Emit a remediation fix plan grouped by root cause with PR body template (gate flag) |
| `--audit-pack [dir]` | `.berrycheck` | Write bounded offline `audit-pack.json` + `audit-pack.md` (gate flag) |
| `--baseline [path]` | off | Compare findings against `.berrycheck-baseline.json` (or custom path; gate flag) |
| `--write-baseline [path]` | off | Write current findings to `.berrycheck-baseline.json` (or custom path; gate flag) |
| `--fail-on <severity>` | `high` | Blocking threshold: `critical`, `high`, `medium`, or `low` (explicitly setting it is a gate flag) |
| `--allow-npx` | on | Auto-run missing adapters via `npx` / `uvx` / `pipx` / `go run` (disable with `--no-allow-npx`) |
| `--offline` | off | Never download missing binaries; fail closed on cache miss |
| `--no-download` | off | Do not fetch prebuilt binaries; use local `PATH` / `npx` fallbacks only |
| `--oss-only` | off | Exclude source-available adapters (`Semgrep Rules v1.0`, `Bearer ELv2`) |
| `--ai-review` | off | Send bounded audit pack to Gemini (`GEMINI_API_KEY` required, `store: false`) |
| `--quiet` | off | Suppress stdout output; use exit code only |

## Configuration (`.berrycheck.json`)

```json
{
  "version": "1",
  "failOn": "high",
  "strict": false,
  "licensePolicy": "local-byo",
  "allowNpx": true,
  "ignore": ["fixtures/**", "**/*.test.*"],
  "adapters": {
    "ai-shipcheck": true,
    "ruff": true,
    "gitleaks": true,
    "opengrep": true
  },
  "surfaces": {},
  "rules": {
    "disable": []
  }
}
```
