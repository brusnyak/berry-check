<h1 align="center">BerryCheck</h1>

<p align="center"><strong>Multi-language code governance, AI/MCP safety, and business readiness ship-gate CLI.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="Apache-2.0"></a>
  <a href="package.json"><img src="https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg" alt="Node >=20"></a>
  <a href="docs/ADAPTERS.md"><img src="https://img.shields.io/badge/adapters-18%20integrated-emerald.svg" alt="Adapters"></a>
</p>

```bash
# Run directly from GitHub (builds automatically via npm prepare)
npx github:<your-org>/berry-check .

# Or via npm (includes ai-shipcheck out of the box on Node >= 22)
npx berry-check .
```

**Local-first · Stack-driven routing · Safe static default (`--exec` opt-in) · JS/TS, Python, Go, Rust/Cargo, AI & MCP**

---

```text
    NO-GO      my-ai-saas

  Detected: express, typescript, python · surfaces: billing, aiLlm, mcp, authDb
  Assessed: 24 files (--full) in 42 ms · 0 unverified · policy: local-byo
  Adapters: ai-shipcheck, ruff, gitleaks, tsc

  Categories:
    Security & Secrets               findings  1 finding
  Auth & Access Control            clean    clean
  Database & Data Safety           clean    clean
  Billing & Revenue Integrity      clean    clean
  AI Cost & Agent Safety           clean    clean
  MCP & Tool Boundaries            n/a      n/a
  Reliability & Tests              clean    clean
  Privacy & Compliance             clean    clean
  Operations & Distribution        clean    clean

  Findings

  HIGH Billing webhook handler lacks event-ID idempotency deduplication
    server.ts:1
    Payment providers guarantee at-least-once webhook delivery. No event.id inbox table or
    idempotency guard was detected.
    Fix: Record processed event.id values in a unique DB constraint (INSERT ... ON CONFLICT DO NOTHING).
    berry:billing-missing-idempotency · confidence medium · via berry-check · berry-check explain berry:billing-missing-idempotency

  Unverified Checks (Coverage gaps for detected stack)
  · Trivy (Security & Secrets) [Security & Secrets]
    trivy binary not found; filesystem CVE/IaC scan was skipped.
    Verify: Install trivy (brew install trivy), then run: npx berry-check .

  Runtime Reminders (Non-blocking — verify in staging/console)
  · Live Payment Provider Webhook Delivery & Secret Rotation [Billing & Revenue Integrity] — stripe trigger checkout.session.completed
  · Live Database Row-Level Security & Migration Rollback [Database & Data Safety] — Run cross-tenant integration tests with two distinct user JWTs against staging DB.

  Verdict
  · 0 blocking issues, with 1 warning(s) and 0 unverified check(s) -> CONDITIONAL GO (exit 0).
  · Merged 3 duplicate finding(s) across external adapters.

  berry-check v0.1.5 · Static & external-adapter orchestration — not a security certification.
```

## Why BerryCheck

Existing scanners cover isolated slices: `ai-shipcheck` excels at JS/TS rules, `ruff` & `pip-audit` at Python, `govulncheck` & `gosec` at Go, `gitleaks` at secrets, and `promptfoo`/`garak` at LLM probing. None of them tie **multi-language technical checks** together with **AI unit-economics ("denial of wallet"), MCP server hygiene, and real-world revenue/compliance readiness** in one deterministic ship gate.

BerryCheck acts as an **adapter-first orchestrator plus native surface analyzer**:

**1. Detects an Evidence-Driven Capability Graph**: Inspects manifests, lockfiles, SQL migrations, containers/IaC, and imports across TypeScript, JavaScript, Python, Go, Rust/Cargo, SQL, and MCP configs.
2. **Deterministic Stack-Driven Tool Selection**: Automatically picks the right tools for your project (`ai-shipcheck`, `tsc`, `npm-audit`, `pnpm-audit`, `ruff`, `pip-audit`, `govulncheck`, `gosec`, `gitleaks`, `opengrep`, `osv-scanner`, `trivy`, `mcp-scan`, plus `--exec` for `pytest`, `promptfoo`, `garak`, local-BYO `semgrep`/`bearer`, and the zero-binary `osv-native` OSV.dev lockfile scanner) via `execFile` with strict timeouts—without nagging about unrelated languages or redundant scanners.
3. **Honest Category Scoring**: Categories with zero executed checks are reported as `not assessed` (never faked as `100 clean`), missing stack-relevant tools appear in `unverifiedChecks`, and non-static production checks appear as non-blocking `runtimeReminders`.
4. **Adds Native Business, AI, Auth & MCP Readiness**: Catches Stripe raw-body middleware ordering bugs, missing webhook idempotency & subscription cancellation handlers, client-trusted pricing, weak JWT fallbacks, wildcard CORS with credentials, unbounded LLM token/agent loops, and MCP `stdio` `stdout` corruption.
5. **Emits Bounded `--audit-pack` Bundles**: Offline slice extraction (`.berrycheck/audit-pack.json` and `.berrycheck/audit-pack.md`) for coding agents, with optional `--ai-review` via Gemini.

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
npx berry-check .                        # Full repository static scan (default)
npx berry-check . --diff                 # Scope scan to changed git files
npx berry-check . --adapter gitleaks     # Run only specific adapter(s)
npx berry-check . --category "Security & Secrets"  # Filter to specific category
npx berry-check . --allow-npx            # Auto-run missing adapters via npx / uvx
npx berry-check . --oss-only             # Skip source-available tools (Semgrep Rules v1.0, Bearer ELv2)
npx berry-check . --exec                 # Enable code-executing / network-probing adapters (pytest, promptfoo)
npx berry-check . --strict               # Exit 1 on CONDITIONAL GO (warnings or unverifiedChecks)
npx berry-check . --offline              # Never download missing binaries; fail closed on cache miss
npx berry-check . --no-download          # Use local PATH / npx fallbacks only (no binary cache fetch)
npx berry-check . --format json          # Also: pretty | markdown | sarif
npx berry-check . --audit-pack           # Write bounded offline bundle to .berrycheck/
npx berry-check . --audit-pack --ai-review  # Opt-in Gemini review (requires GEMINI_API_KEY)

npx berry-check doctor                   # Check PATH/venv/go binaries, versions & licenses
npx berry-check adapters                 # Print adaptive adapter & license compatibility matrix
npx berry-check rules                    # List all native BerryCheck rules
npx berry-check explain <rule-id>        # Show why a rule matters and how to fix it
npx berry-check init                     # Create starter .berrycheck.json
```

### Exit Codes

- `0`: `GO`, or `CONDITIONAL GO` (warnings or `unverifiedChecks` present, unless `--strict` is passed).
- `1`: `NO-GO` (one or more findings $\ge$ `--fail-on`, or `CONDITIONAL GO` with `--strict`).
- `2`: Invalid CLI arguments, malformed `.berrycheck.json`, or runtime error.

## Running Directly from GitHub

BerryCheck includes a `"prepare": "npm run build"` script and `esbuild` in `devDependencies`. When someone runs:

```bash
npx github:<your-org>/berry-check .
```

npm downloads the repository, installs build tools in an isolated cache, runs `npm run build` to produce `dist/cli.js`, and executes it immediately—no committed `dist/` folder required.

For local development:

```bash
npm install
npm run build
npm link
berry-check doctor
```

## Documentation

| Document | Contents |
| :--- | :--- |
| [Adaptive Adapter & License Matrix](docs/ADAPTERS.md) | All integrated & candidate tools, licenses (`MIT`, `Apache-2.0`, `LGPL-2.1`, `ELv2`), and policy rules |
| [CLI Reference](docs/CLI.md) | Complete command-line flags, `.berrycheck.json` schema, and exit code contract |
| [Native Rules Catalog](docs/RULES.md) | Detailed documentation for Billing, AI/LLM, MCP, Database, Privacy, and Package rules |
| [Architecture](docs/ARCHITECTURE.md) | Capability graph, subprocess isolation, deduplication, and bounded `--audit-pack` |

## License

Apache License 2.0 — see [LICENSE](LICENSE).
