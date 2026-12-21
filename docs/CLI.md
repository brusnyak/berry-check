# CLI Reference

## Commands

### `npx berry-check [path]`
Runs capability detection, external adapters, native business/AI/MCP analyzers, deduplication, and gate evaluation.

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
| `--diff` | off | Scope scan to git uncommitted/staged/last-commit changed files |
| `--fail-on <severity>` | `high` | Blocking threshold: `critical`, `high`, `medium`, or `low` |
| `--format <fmt>` | `pretty` | Output format: `pretty`, `json`, `markdown`, or `sarif` |
| `--adapter <id>` | all matching | Run only the named adapter(s) (repeatable) |
| `--category <name>` | all matching | Filter execution & scoring to specific category name(s) (repeatable) |
| `--strict` | off | Force exit code `1` on `CONDITIONAL GO` (warnings or `unverifiedChecks`) |
| `--exec` | off | Allow code-executing / network-probing adapters (`pytest`, `promptfoo`, `garak`) |
| `--allow-npx` | on | Auto-run missing adapters via `npx` / `uvx` / `pipx` / `go run` (disable with `--no-allow-npx`) |
| `--offline` | off | Never download missing binaries; fail closed on cache miss |
| `--no-download` | off | Do not fetch prebuilt binaries; use local `PATH` / `npx` fallbacks only |
| `--oss-only` | off | Exclude source-available adapters (`Semgrep Rules v1.0`, `Bearer ELv2`) |
| `--audit-pack [dir]` | `.berrycheck` | Write bounded offline `audit-pack.json` and `audit-pack.md` |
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
