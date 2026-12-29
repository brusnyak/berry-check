<h1 align="center">BerryCheck</h1>

<p align="center"><strong>Multi-language code governance, AI/MCP safety, and business readiness ship-gate CLI.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="Apache-2.0"></a>
  <a href="package.json"><img src="https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg" alt="Node >=20"></a>
  <a href="docs/ADAPTERS.md"><img src="https://img.shields.io/badge/adapters-31%20integrated-emerald.svg" alt="Adapters"></a>
  <a href="https://github.com/brusnyak/berry-check/actions/workflows/ci-cd.yml"><img src="https://github.com/brusnyak/berry-check/actions/workflows/ci-cd.yml/badge.svg" alt="CI / CD"></a>
</p>

```bash
npx berry-check .
```

That single command runs the full scan/gate: category scores (assessed categories only), findings with `path:line`, snippet, fix and confidence, unverified checks, and a `GO` / `CONDITIONAL GO` / `NO-GO` verdict with the gate exit code — native analyzers plus verified external scanners, duplicates merged. For the fast native-only business/development/marketing summary, use `npx berry-check overview .` or `npx berry-check . --fast`.

When you're ready to wire it into agents, git hooks, CI, and checklists:

```bash
npx berry-check init --agent all --hooks --ci --mcp --checklist
```

See **[VISION.md](VISION.md)** for the 7-stage lifecycle, honest coverage limits, and our official `npx` / OIDC provenance roadmap.

---

## About

**BerryCheck** is a deterministic pre-ship gate CLI for modern SaaS, AI, and MCP repositories. Instead of juggling half a dozen separate linters, secret scanners, CVE auditors, and custom checklists before every release, run `npx berry-check .` to get the governance gate with a `GO` / `CONDITIONAL GO` / `NO-GO` verdict backed by real tool findings and honest per-category scores (100 minus confidence-weighted severity deductions, assessed categories only); use `--fast`/`overview` for the native summary.

It combines:
- **Official `npx` & verified external scanners** (`oxlint`, `@biomejs/biome`, `tsc`, `lockfile-lint`, `secretlint`, `ai-shipcheck`, `pnpm-audit`, `npm-audit`, `gitleaks`, `opengrep`, `ruff`, `pip-audit`, `govulncheck`, `gosec`, `trivy`, `osv-scanner`, `cargo-audit`, `clippy`, `kubeconform`, `hadolint`, `shellcheck`, `clang-tidy`, `cppcheck`, `mcp-scan`, `agents-shipgate`, plus zero-binary `osv-native`).
- **Native business, AI, MCP & ops analyzers** that catch high-impact production failures generic SAST misses: Stripe raw-body ordering bugs, missing webhook idempotency, client-trusted pricing, weak JWT fallbacks, wildcard CORS + credentials, unbounded LLM token/agent loops, MCP `stdio` `stdout` corruption, CI SHA-pinning gaps, and Docker Compose `:latest`/healthcheck/`0.0.0.0` issues.
- **Honest language-scoped reporting**: Categories with no language-capable executed check report `not assessed` / `unverified` — never fake `clean`.

---

## Sample Output

Fast summary (`npx berry-check overview .` or `npx berry-check . --fast`):

```text
berry-check overview — /path/to/my-ai-saas
Generated: 2026-12-28T12:00:00Z | Tool: berry-check 0.3.0

Overall: SaaS billing + AI app; Stripe webhooks detected, MCP server present, no CI workflow found.

📋 Business
────────────────────────────────────────────────────────────────────────────
  Monetization: Stripe subscriptions
  Revenue exposure: high
  Surfaces:
    ● billing                           [elevated] webhook handler present
    ● aiLlm                             [elevated] LLM routes detected
    ● mcp                               [elevated] stdio MCP server
    ○ auth                              [none] no auth middleware detected
  Top risks:
    - [high] berry:billing-missing-idempotency: Billing webhook handler lacks event-ID idempotency deduplication (server.ts:1)

🛠️  Development
────────────────────────────────────────────────────────────────────────────
  Languages: typescript, python
  Package managers: npm
  Frameworks: express, fastapi
  Tests: yes (pytest)
  CI: no
  Code quality: tsconfig=yes, lint=yes, build=yes, dist built=no
  Git: branch=main, last commit=abc1234, uncommitted=yes
  Dependencies: 48 total

📣 Marketing / Positioning
────────────────────────────────────────────────────────────────────────────
  Discovery: npm, GitHub
  Public entrypoint: no
  CLI package: no
  Dockerized: yes
  README: yes
  License: Apache-2.0

💡 Recommendations
────────────────────────────────────────────────────────────────────────────
  - Add webhook idempotency guard before next release
Strengths: clear surface detection
Concerns: no CI workflow configured
```

Governance gate (`npx berry-check scan .`, or any gate flag / `--format sarif|markdown` on the bare command):

```text
   NO-GO   my-ai-saas  v0.1.5 · --full · 418 ms
  ────────────────────────────────────────────────────────────────────────────
  Stack     express, typescript, python
  Surfaces  billing, aiLlm, mcp, authDb
  Assessed  24 files · 1 unverified · policy: local-byo
  Adapters  ai-shipcheck, gitleaks, opengrep, osv-native, tsc (not installed: trivy)

  Categories
    Security & Secrets             ✓  clean
    Auth & Access Control          ✓  clean
    Database & Data Safety         ✓  clean
    Billing & Revenue Integrity    ✗  1 finding (1 blocking)
    AI Cost & Agent Safety         ✓  clean
    MCP & Tool Boundaries          ✓  clean
    Reliability & Tests            ✓  clean
    Privacy & Compliance           ○  not assessed
    Operations & Distribution      ✓  clean

  Findings (1)
  ────────────────────────────────────────────────────────────────────────────

  1. HIGH [BLOCKER]  Billing webhook handler lacks event-ID idempotency deduplication
     Where  server.ts:1
     Code   │ app.post('/webhook', (req, res) => {
     Why    Payment providers guarantee at-least-once webhook delivery. No
            event.id inbox table or idempotency guard was detected.
     Fix    Record processed event.id values in a unique DB constraint
            (INSERT ... ON CONFLICT DO NOTHING).
     Rule   berry:billing-missing-idempotency · confidence: medium · via berry-check

  Tip: Run npx berry-check explain <rule-id> for rationale and fix examples.

  Unverified Checks (1)
  ────────────────────────────────────────────────────────────────────────────
  ○ Trivy  [Security & Secrets]
    Why     trivy binary not found; filesystem CVE/IaC scan was skipped.
    Verify  Install trivy (brew install trivy), then run: npx berry-check .

  Runtime Reminders (Non-blocking — verify in staging/console)
  ────────────────────────────────────────────────────────────────────────────
  • Live Payment Provider Webhook Delivery & Secret Rotation  [Billing & Revenue Integrity]
    Action  stripe trigger checkout.session.completed
  • Live Database Row-Level Security & Migration Rollback  [Database & Data Safety]
    Action  Run cross-tenant integration tests with two distinct user JWTs against staging DB.

  Verdict
  ────────────────────────────────────────────────────────────────────────────
  ✗ 1 blocking issue(s) (>= high) force NO-GO (exit 1).
  • Merged 3 duplicate finding(s) across external adapters.

  berry-check v0.1.5 · Static & external-adapter orchestration — not a security certification.
```

## Why BerryCheck

Existing scanners cover isolated slices: `ai-shipcheck` excels at JS/TS rules, `ruff` & `pip-audit` at Python, `govulncheck` & `gosec` at Go, `gitleaks` at secrets, and `promptfoo`/`garak` at LLM probing. None of them tie **multi-language technical checks** together with **AI unit-economics ("denial of wallet"), MCP server hygiene, and real-world revenue/compliance readiness** in one deterministic ship gate.

BerryCheck acts as an **adapter-first orchestrator plus native surface analyzer**:

**1. Detects an Evidence-Driven Capability Graph**: Inspects manifests, lockfiles, SQL migrations, containers/IaC, and imports across TypeScript, JavaScript, Python, Go, Rust/Cargo, SQL, and MCP configs.
2. **Deterministic Stack-Driven Tool Selection**: Automatically picks the right tools for your project (`ai-shipcheck`, `tsc`, `npm-audit`, `pnpm-audit`, `ruff`, `pip-audit`, `govulncheck`, `gosec`, `gitleaks`, `opengrep`, `osv-scanner`, `trivy`, `mcp-scan`, plus `--exec` for `pytest`, `promptfoo`, `garak`, local-BYO `semgrep`/`bearer`, and the zero-binary `osv-native` OSV.dev lockfile scanner) via `execFile` with strict timeouts—without nagging about unrelated languages or redundant scanners.
3. **Honest Category Status**: Categories with zero executed checks are reported as `not assessed` (never faked as `clean`), missing stack-relevant tools appear in `Unverified Checks`, and non-static production checks appear as non-blocking `Runtime Reminders`.
4. **Native Business, AI, Auth & MCP Readiness**: Catches Stripe raw-body middleware ordering bugs, missing webhook idempotency & subscription cancellation handlers, client-trusted pricing, weak JWT fallbacks, wildcard CORS with credentials, unbounded LLM token/agent loops, and MCP `stdio` `stdout` corruption.
5. **Bounded `--audit-pack` Bundles**: Offline slice extraction (`.berrycheck/audit-pack.json` and `.berrycheck/audit-pack.md`) for coding agents, with optional `--ai-review` via Gemini.

## Nine Standardized Categories

| Category | What Is Checked |
| :--- | :--- |
| **Security & Secrets** | Hardcoded credentials (`gitleaks`, `ruff S105`, `gosec`), CVEs (`npm audit`, `pnpm audit`, `pip-audit`, `govulncheck`, `trivy`, `osv-scanner`, `osv-native`), SAST (`opengrep`, `semgrep`, `ai-shipcheck`) |
| **Auth & Access Control** | Hardcoded/fallback JWT secrets, wildcard CORS + credentials, disabled TLS verification, unprotected routes (`ai-shipcheck`, `opengrep`, `gosec`) |
| **Database & Data Safety** | Tables missing Row Level Security (`ENABLE ROW LEVEL SECURITY`), unbounded mutations (`ai-shipcheck`), SQLi (`gosec G201/G202`) |
| **Billing & Revenue Integrity** | Unsigned webhooks, `express.json()` mounted before raw-body verification, missing `event.id` idempotency, incomplete subscription lifecycle, client-trusted pricing |
| **AI Cost & Agent Safety** | Missing `max_tokens`/`max_output_tokens`, unthrottled AI routes, unbounded agent tool loops, unsafe `eval`/`exec` output sinks, prompt PII logging, `promptfoo`/`garak` |
| **MCP & Tool Boundaries** | `stdio` `console.log`/`print` JSON-RPC corruption, `server.json` reverse-DNS/SemVer/`isSecret` checks, unauthenticated `0.0.0.0` binds, `mcp-scan` |
| **Reliability & Tests** | `tsc --noEmit`, `ruff` `B`/`ASYNC` rules, `pytest` (`--exec`), test & error-handling checks (`ai-shipcheck`) |
| **Privacy & Compliance** | Missing account/data deletion pathway alongside user registration, Sentry `sendDefaultPii: true`, `bearer` dataflow tracking |
| **Operations & Distribution** | Hardcoded `localhost` OAuth/Stripe callbacks, `robots.txt` `/api` exposure, npm `files` allowlist & `LICENSE` |

## Usage

```bash
npx berry-check .                           # Full scan/gate (default): scores, findings, verdict, gate exit code
npx berry-check . --fast                    # Fast native-only overview: business / development / marketing, exit 0
npx berry-check scan .                      # Governance gate: GO / CONDITIONAL GO / NO-GO + exit code (explicit scan, unchanged)
npx berry-check overview .                  # Explicit overview (honored as overview even with gate flags)
npx berry-check . --diff --strict           # Scan diff-scoped, exit 1 on CONDITIONAL GO
npx berry-check . --format sarif            # SARIF is a scan format
npx berry-check overview . --strict         # Explicit `overview` stays overview; gate flags do not force scan on it
npx berry-check . --diff                    # Scope scan to changed git files
npx berry-check . --adapter gitleaks        # Run only specific adapter(s)
npx berry-check . --category "Security & Secrets"  # Filter to a specific category
npx berry-check . --no-allow-npx            # Disable auto-running missing adapters via npx/uvx/pipx
npx berry-check . --oss-only                # Skip source-available tools (Semgrep Rules v1.0, Bearer ELv2)
npx berry-check . --exec                    # Enable code-executing / network-probing adapters (pytest, promptfoo)
npx berry-check . --strict                  # Exit 1 on CONDITIONAL GO (warnings or unverifiedChecks)
npx berry-check . --offline                 # Never download missing binaries; fail closed on cache miss
npx berry-check . --no-download             # Use local PATH / npx fallbacks only (no binary cache fetch)
npx berry-check . --format json             # Also: pretty | markdown | sarif
npx berry-check . --audit-pack              # Write bounded offline bundle to .berrycheck/
npx berry-check . --audit-pack --ai-review  # Opt-in Gemini review (requires GEMINI_API_KEY)

npx berry-check doctor                      # Check PATH/venv/go binaries, versions & licenses
npx berry-check adapters                    # Print adaptive adapter & license compatibility matrix
npx berry-check rules                       # List all native BerryCheck rules
npx berry-check explain <rule-id>           # Show why a rule matters and how to fix it
npx berry-check init                        # Create starter .berrycheck.json
```

### Exit Codes

- `0`: `GO`, or `CONDITIONAL GO` (warnings or `unverifiedChecks` present, unless `--strict` is passed).
- `1`: `NO-GO` (one or more findings `>=` `--fail-on`, or `CONDITIONAL GO` with `--strict`).
- `2`: Invalid CLI arguments, malformed `.berrycheck.json`, runtime error, or `ERROR` verdict (target contains no files to assess — nothing assessed is not a pass).

### Enterprise: no-`npx` / air-gapped

`npx berry-check` is the zero-install convenience form; nothing in the gate *requires* it. Policies that ban implicit fetch-and-execute (no `npx`/`uvx`/`pipx`, egress-blocked CI) have three supported paths:

1. **Pinned local install (recommended):** `npm i -D berry-check@<exact-version>` (lockfile-pinned, reviewed like any dependency), then run the project binary with fallbacks off:
   `./node_modules/.bin/berry-check . --offline --format sarif`
   `--offline` fails closed: missing adapter binaries are reported as *unverified*, never fetched. Pre-install the scanners you need (`gitleaks`, `trivy`, …) into the CI image/PATH — local project binaries, `PATH`, venv, and the verified binary cache are honored without any fallback runner.
2. **Vendored clone:** `git clone` + `npm ci --omit=dev`, then `node dist/cli.js . --offline`. No registry access at run time; `dist/` is git-tracked and bundled (runtime deps: `@google/genai`, `dotenv`, `oxc-parser`).
3. **Organization-wide switch:** set `BERRYCHECK_NO_NPX=1` (or `BERRYCHECK_ALLOW_NPX=0`) in CI env, or `"allowNpx": false` in `.berrycheck.json`. Precedence: explicit `--allow-npx`/`--no-allow-npx` flag > project config > env > default (on). `--offline` always wins. User-facing instructions (`explain`, verify commands) then print `berry-check …` instead of `npx berry-check …`.

Verify the environment before a gate run with `berry-check doctor`; `--oss-only` additionally excludes source-available adapters for license-restricted estates.

### GitHub Actions CI/CD

```yaml
- name: Run BerryCheck ship gate
  run: npx berry-check . --fail-on high --no-download
```

Add `--strict` to also fail CI on medium/low warnings or missing optional adapters, or `--format sarif` to upload results to GitHub Code Scanning.

**Make it actually block (adoption ladder):** a workflow that nobody requires is advisory. In order: (1) `berry-check init --hooks` for a local pre-commit gate; (2) the workflow above for PR annotations + SARIF in code scanning; (3) **require the check**: repo Settings → Branches → Add rule for `main` → Require status checks → select *BerryCheck ship gate* — this is the step that turns the tool into a gate, and only a repo admin can flip it; (4) commit your policy (`.berrycheck.json` with `failOn`/`strict`, `--baseline` ratchet) so loosening it needs a reviewed PR. See VISION.md §11 for the full ladder and roadmap.

## Local Development

```bash
git clone https://github.com/brusnyak/berry-check.git
cd berry-check
npm install
npm run build
npm test
```

## Documentation

| Document | Contents |
| :--- | :--- |
| [Vision & Official `npx` Roadmap](VISION.md) | 3-ring anti-bloat model, 7-stage lifecycle, agent adoption loop, and upstream OIDC/`npx` contribution blueprint |
| [Adaptive Adapter & License Matrix](docs/ADAPTERS.md) | All integrated & candidate tools, licenses (`MIT`, `Apache-2.0`, `LGPL-2.1`, `GPL-3.0`, `ELv2`), and policy rules |
| [CLI Reference](docs/CLI.md) | Complete command-line flags, `.berrycheck.json` schema, and exit code contract |
| [Output Style](docs/OUTPUT_STYLE.md) | Terminal layout and machine-readable output contract |
| [Native Rules Catalog](docs/RULES.md) | Detailed documentation for Billing, AI/LLM, MCP, Database, Privacy, Compose, and Package rules |
| [Architecture](docs/ARCHITECTURE.md) | Capability graph, subprocess isolation, deduplication, and bounded `--audit-pack` |
| [Flagship Blueprint & Roadmap](docs/FLAGSHIP_BLUEPRINT.md) | Deep domain roadmap across trading, AI agents, game dev, media pipelines, and the pre-flight plan gate |

## License

Apache License 2.0 — see [LICENSE](LICENSE).
