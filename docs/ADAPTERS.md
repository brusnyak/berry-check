# Adaptive Adapter & License Matrix

BerryCheck separates **process-isolated CLI orchestration** from source linking. External tools run strictly as child processes (`execFile`, never shell string interpolation) and emit machine-readable JSON/JSONL that BerryCheck normalizes into one unified schema.

## License Policy Modes

- **`local-byo` (default)**: Runs any applicable tool installed locally on `PATH`, `.venv/bin`, or `node_modules/.bin`. Ideal for developer laptops and internal CI.
- **`oss-only` (`--oss-only` or `"licensePolicy": "oss-only"`)**: Automatically skips tools governed by source-available licenses (`Semgrep Rules v1.0`, `Elastic License 2.0`) and records them transparently in `unverifiedChecks`.

## Integrated & Candidate Ecosystem Table

Inspect this table anytime from the terminal with `npx berry-check adapters` (or `--format json`).

## Universal npx & Fallback Orchestration (`--allow-npx`)

BerryCheck supports zero-config execution across all 18 integrated adapters via `--allow-npx` (enabled by default). When a required tool binary is missing from the local environment, BerryCheck automatically attempts fallback execution via `npx`, `uvx`, `pipx run`, or `go run` depending on the adapter's runtime ecosystem. If no compatible runtime is available, it gracefully skips with clear installation guidance without silently dropping findings.

| Adapter | Repo | Domain | Machine Output | License | `--oss-only` Safe | Status |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| `ai-shipcheck` | `sinceaihq/ai-shipcheck` | JS/TS, React/Next, Prisma, Supabase, Firebase, Stripe (63 rules) | `--format json\|sarif\|markdown` | MIT | Yes | Integrated |
| `ruff` | `astral-sh/ruff` | Python linting + Bandit security (`--select S`) | `--output-format json\|sarif` | MIT | Yes | Integrated |
| `gitleaks` | `gitleaks/gitleaks` | Cross-language secret & credential scanning | `-f json\|sarif` | MIT (core CLI) | Yes | Integrated |
| `trivy` | `aquasecurity/trivy` | CVEs, SBOMs, Dockerfile & IaC misconfigs | `--format json\|sarif` | Apache-2.0 | Yes | Integrated |
| `osv-scanner` | `google/osv-scanner` | Cross-language lockfile CVE matching | `--format json\|sarif` | Apache-2.0 | Yes | Integrated |
| `opengrep` | `opengrep/opengrep` | Multi-language SAST/AST (Semgrep OSS fork) | `--json\|--sarif` | LGPL-2.1 | Yes (subprocess) | Integrated |
| `semgrep` | `semgrep/semgrep` | Multi-language SAST & taint analysis | `--json\|--sarif` | LGPL-2.1 engine / Semgrep Rules v1.0 | **No** (Local BYO) | Integrated |
| `bearer` | `Bearer/bearer` | Dataflow PII & token-leak analysis | `--format json` | Elastic License 2.0 (ELv2) | **No** (Local BYO) | Integrated |
| `tsc` | `microsoft/TypeScript` | TypeScript type checking | `--noEmit --pretty false` | Apache-2.0 | Yes | Integrated |
| `npm-audit` | `npm/cli` | Node production dependency advisories | `audit --json` | Artistic-2.0 | Yes | Integrated |
| `pytest` | `pytest-dev/pytest` | Python unit/integration tests (`--exec`) | `-q` | MIT | Yes | Integrated |
| `promptfoo` | `promptfoo/promptfoo` | LLM evals, RAG & OWASP LLM Top 10 (`--exec`) | `-o report.json\|--format sarif` | MIT (core CLI) | Yes | Integrated |
| `garak` | `NVIDIA/garak` | LLM endpoint jailbreak/leakage prober (`--exec`/`.hitlog.jsonl`) | `.hitlog.jsonl` | Apache-2.0 | Yes | Integrated |
| `shipcheck-cli` | `TateLyman/shipcheck-cli` | JS/TS & MCP launch exposure | `--format json\|markdown\|sarif` | MIT | Yes | Candidate |
| `@lmhansen/vibeaudit` | `LarsCanGit/VibeAudit` | Node/Python/Android pre-push gate | JSON | MIT | Yes | Candidate |
| `pyrit` | `Azure/PyRIT` | Multi-turn adversarial LLM orchestration | Python API / JSON | MIT | Yes | Candidate |
| `inspect_ai` | `UKGovernmentBEIS/inspect_ai` | Agent task & safety benchmarks | JSON eval logs | MIT | Yes | Candidate |

## Adding a New Adapter

1. Add an entry to `ADAPTER_CATALOG` in `src/adapters/catalog.ts` with verified `license`, `licenseTier`, and `saasAllowed` metadata.
2. Add an `AdapterDescriptor` to `ADAPTER_REGISTRY` in `src/adapters/registry.ts` specifying `executionClass` (`static-read` | `code-exec` | `network-probe`), `isApplicable(graph)`, and `run(...)`.
3. Map findings into one of the 9 `STANDARD_CATEGORIES` and assign a canonical `findingClass` for cross-tool deduplication.
