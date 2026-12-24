# Adaptive Adapter & License Matrix

BerryCheck separates **process-isolated CLI orchestration** from source linking. External tools run strictly as child processes (`execFile`, never shell string interpolation) and emit machine-readable JSON/JSONL that BerryCheck normalizes into one unified schema.

## License Policy Modes

- **`local-byo` (default)**: Runs any applicable tool installed locally on `PATH`, `.venv/bin`, or `node_modules/.bin`. Ideal for developer laptops and internal CI.
- **`oss-only` (`--oss-only` or `"licensePolicy": "oss-only"`)**: Automatically skips tools governed by source-available licenses (`Semgrep Rules v1.0`, `Elastic License 2.0`) and records them transparently in `unverifiedChecks`.

## Integrated & Candidate Ecosystem Table

Inspect this table anytime from the terminal with `npx berry-check adapters` (or `--format json`).

## Universal `npx`, Official-Only Policy & Binary Cache (`--allow-npx`)

BerryCheck integrates **31 total checks** (`30` external CLI adapters + built-in `osv-native`), plus `4` candidates. Resolution follows a strict supply-chain-safe waterfall (see [VISION.md](../VISION.md) for the upstream OIDC `--provenance` roadmap):

1. **Local binary** on `PATH`, `node_modules/.bin`, `.venv/bin`, `go/bin`, or `.cargo/bin`.
2. **Official SHA-256 binary cache** for core non-Node engines (`gitleaks`, `ruff`, `trivy`, `opengrep`), refreshed weekly by `.github/workflows/refresh-pins.yml`.
3. **Official first-party `npx` / ecosystem runners** (`npx` only for verified first-party npm packages; `uvx`/`pipx` for Python; `go run` for Go). BerryCheck does **not** pull anonymous third-party npm binary wrappers.
4. **Honest `unverified`**: Applicable tools that cannot run (including `hadolint`, `shellcheck`, `clang-tidy`, `cppcheck`) report transparently in `unverifiedChecks`.

| Adapter | Repo | Domain | Delivery | License | `--oss-only` Safe | Status |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| `osv-native` | *(built-in)* | OSV.dev lockfile CVE scanner (npm, pnpm, yarn, PyPI, Go, Cargo) | Built-in | Apache-2.0 | Yes | Integrated |
| `ai-shipcheck` | `sinceaihq/ai-shipcheck` | JS/TS, React/Next, Prisma, Supabase, Firebase, Stripe (63 rules) | Official `npx` / optionalDep | MIT | Yes | Integrated |
| `oxlint` | `oxc-project/oxc` | Rust-speed JS/TS correctness & bug-pattern linter | Official `npx` | MIT | Yes | Integrated |
| `biome` | `biomejs/biome` | JS/TS/JSON fast linting (when `biome.json[c]` exists) | Official `npx` | MIT OR Apache-2.0 | Yes | Integrated |
| `tsc` | `microsoft/TypeScript` | TypeScript type checking | Official `npx` | Apache-2.0 | Yes | Integrated |
| `lockfile-lint` | `lirantal/lockfile-lint` | npm/yarn lockfile registry host & HTTPS integrity | Official `npx` | Apache-2.0 | Yes | Integrated |
| `secretlint` | `secretlint/secretlint` | Pluggable credential scanner (when `.secretlintrc*` or dep exists) | Official `npx` | MIT | Yes | Integrated |
| `pnpm-audit` | `pnpm/pnpm` | Node production advisories (`pnpm-lock.yaml`) | Official `npx` | MIT | Yes | Integrated |
| `npm-audit` | `npm/cli` | Node production advisories (`package-lock.json`) | Built-in (`npm`) | Artistic-2.0 | Yes | Integrated |
| `promptfoo` | `promptfoo/promptfoo` | LLM evals, RAG & OWASP LLM Top 10 (`--exec`) | Official `npx` | MIT | Yes | Integrated |
| `gitleaks` | `gitleaks/gitleaks` | Cross-language secret & credential scanning | SHA-256 cache / `go run` | MIT (core CLI) | Yes | Integrated |
| `ruff` | `astral-sh/ruff` | Python linting + Bandit security (`--select S`) | SHA-256 cache / `uvx` | MIT | Yes | Integrated |
| `trivy` | `aquasecurity/trivy` | CVEs, SBOMs, Dockerfile & IaC misconfigs | SHA-256 cache / `go run` | Apache-2.0 | Yes | Integrated |
| `opengrep` | `opengrep/opengrep` | Multi-language SAST/AST & Flask/FastAPI/Django taint (bundled Apache-2.0 rules) | SHA-256 cache | LGPL-2.1 | Yes (subprocess) | Integrated |
| `pip-audit` | `pypa/pip-audit` | Python PyPI/OSV dependency auditing | `uvx` / `pipx` | Apache-2.0 | Yes | Integrated |
| `govulncheck` | `golang/vuln` | Go call-graph reachable vulnerability scanner | `go run` / local | BSD-3-Clause | Yes | Integrated |
| `gosec` | `securego/gosec` | Go AST/SSA security static analyzer | `go run` / local | Apache-2.0 | Yes | Integrated |
| `osv-scanner` | `google/osv-scanner` | Cross-language lockfile CVE matching | `go run` / local | Apache-2.0 | Yes | Integrated |
| `mcp-scan` | `snyk/agent-scan` | MCP manifest, skill & tool-poisoning scan | `uvx` / `pipx` | Apache-2.0 | Yes | Integrated |
| `agents-shipgate` | `agents-shipgate/agents-shipgate` | Offline MCP/OpenAPI agent surface gate | `uvx` / `pipx` | Apache-2.0 | Yes | Integrated |
| `kubeconform` | `yannh/kubeconform` | Kubernetes YAML OpenAPI schema validator | `go run` / local | Apache-2.0 | Yes | Integrated |
| `cargo-audit` | `rustsec/rustsec` | Rust `Cargo.lock` RustSec advisory auditing | Local (`cargo-audit`) | MIT OR Apache-2.0 | Yes | Integrated |
| `clippy` | `rust-lang/rust-clippy` | Rust AST correctness linter (`--exec`) | Local (`cargo`) | MIT OR Apache-2.0 | Yes | Integrated |
| `pytest` | `pytest-dev/pytest` | Python unit/integration tests (`--exec`) | `uvx` / `pipx` | MIT | Yes | Integrated |
| `garak` | `NVIDIA/garak` | LLM jailbreak `.hitlog.jsonl` artifact parser (`--exec`) | `uvx` / `pipx` | Apache-2.0 | Yes | Integrated |
| `hadolint` | `hadolint/hadolint` | Dockerfile AST best-practice linter | Local CLI (unverified if missing) | GPL-3.0 | Yes (subprocess) | Integrated |
| `shellcheck` | `koalaman/shellcheck` | Bash/POSIX shell script static analyzer | Local CLI (unverified if missing) | GPL-3.0 | Yes (subprocess) | Integrated |
| `clang-tidy` | `llvm/llvm-project` | C/C++ LLVM bugprone/cert static analyzer | Local CLI (unverified if missing) | Apache-2.0 | Yes | Integrated |
| `cppcheck` | `danmar/cppcheck` | C/C++ memory-safety & UB static analyzer | Local CLI (unverified if missing) | GPL-3.0 | Yes (subprocess) | Integrated |
| `semgrep` | `semgrep/semgrep` | Multi-language SAST & taint analysis | `uvx` / local BYO | LGPL-2.1 engine / Semgrep Rules v1.0 | **No** (Local BYO) | Integrated |
| `bearer` | `Bearer/bearer` | Dataflow PII & token-leak analysis | `go run` / local BYO | Elastic License 2.0 (ELv2) | **No** (Local BYO) | Integrated |
| `shipcheck-cli` | `TateLyman/shipcheck-cli` | JS/TS & MCP launch exposure | — | MIT | Yes | Candidate |
| `@lmhansen/vibeaudit` | `LarsCanGit/VibeAudit` | Node/Python/Android pre-push gate | — | MIT | Yes | Candidate |
| `pyrit` | `Azure/PyRIT` | Multi-turn adversarial LLM orchestration | — | MIT | Yes | Candidate |
| `inspect_ai` | `UKGovernmentBEIS/inspect_ai` | Agent task & safety benchmarks | — | MIT | Yes | Candidate |

## Adding a New Adapter

1. Add an entry to `ADAPTER_CATALOG` in `src/adapters/catalog.ts` with verified `license`, `licenseTier`, and `saasAllowed` metadata.
2. Add an `AdapterDescriptor` to `ADAPTER_REGISTRY` in `src/adapters/registry.ts` specifying `executionClass` (`static-read` | `code-exec` | `network-probe`), `isApplicable(graph)`, and `run(...)`.
3. Map findings into one of the 9 `STANDARD_CATEGORIES` and assign a canonical `findingClass` for cross-tool deduplication.
