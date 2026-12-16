# BerryCheck v0.1.5 — Output Style

This document describes the literal `npx berry-check` pretty-print output
format as shipped in v0.1.5. It is intended as a reference for anyone
building tooling on top of it (e.g. Google Studio prompts, CI parsers, agent
integrations).

## Design principles

- **No invented scoring.** There is no `SEVERITY_PENALTY` overlay, no
  `overallScore`, no `assessedCategoriesCount`, no score bars. Category
  status is a plain label: `clean`, `findings N`, `not assessed`, or `n/a`.
- **Real tool results only.** Findings carry their originating tool
  (`gitleaks:`, `ai-shipcheck:`, `npm-audit:`, `berry:`) and rule id.
- **Agent-consumable.** Machine-readable output is available via
  `--format json|sarif|markdown`; `--format pretty` is the human default.
- **Exit-code contract:** `0` = GO / CONDITIONAL GO; `1` = NO-GO
  (blocking findings >= `--fail-on`, or CONDITIONAL GO with `--strict`);
  `2` = config/arg/runtime error.

## Pretty output — literal example

```
NO-GO      ShipCheck

  Detected: express, react, javascript, typescript · surfaces: billing, aiLlm, authDb, publicWeb, cliPackage
  Assessed: 183 files (--full) in 3195 ms · 1 unverified · policy: local-byo
  Adapters: ai-shipcheck, gitleaks, tsc, npm-audit (optional not installed: opengrep, semgrep, osv-scanner, trivy, bearer)

  Categories:
    Security & Secrets               findings  26 findings
    Auth & Access Control            findings  3 findings
    Database & Data Safety           findings  5 findings
    Billing & Revenue Integrity      clean  clean
    AI Cost & Agent Safety           findings  4 findings
    MCP & Tool Boundaries            not assessed  clean
    Reliability & Tests              findings  25 findings
    Privacy & Compliance             clean  clean
    Operations & Distribution        findings  4 findings


  Findings

  CRITICAL BLOCKER Uncovered a GCP API key, which could lead to unauthorized access to Google Cloud services and data breaches.
    __GL_TMP__:10
    │ AIza***REDACTED***E"
    Gitleaks detected a potential credential matching rule "gcp-api-key".
    Fix: Remove the secret from source, rotate the credential immediately, and load it from environment secrets.
    gitleaks:gcp-api-key · confidence high · via gitleaks · berry-check explain gitleaks:gcp-api-key

  CRITICAL BLOCKER Detected a Generic API Key, potentially exposing access to various services and sensitive operations.
    __GL_TMP__:29
    │ webh***REDACTED***8'
    ...
  … and 52 more finding(s) (6 critical, 15 high, 30 medium, 1 low). Run with --format json or --format markdown for the full list.

  Unverified Checks (Coverage gaps for detected stack)

  · Trivy (Security & Secrets) [Security & Secrets]
    trivy binary not found; filesystem CVE/IaC scan was skipped.
    Verify: Install trivy (`brew install trivy`), then run: npx berry-check .

  Runtime Reminders (Non-blocking — verify in staging/console)
  · Live Payment Provider Webhook Delivery & Secret Rotation [Billing & Revenue Integrity] — stripe trigger checkout.session.completed
  · Live Database Row-Level Security & Migration Rollback [Database & Data Safety] — Run cross-tenant integration tests with two distinct user JWTs against staging DB.
  · Provider Spend Caps & Live Rate-Limit Load Verification [AI Cost & Agent Safety] — Verify monthly hard spend limits in AI provider console and load-test AI routes.

  Verdict

  · 36 blocking issue(s) (>= high) force NO-GO (exit 1).
  · Merged 5 duplicate finding(s) across external adapters.

  berry-check v0.1.5 · Static & external-adapter orchestration — not a security certification.
```

## Output anatomy

| Section | Meaning |
|---|---|
| `NO-GO / GO / CONDITIONAL GO` + repo name | Verdict badge and target directory |
| `Detected:` | Detected languages/frameworks |
| `Assessed:` | Files scanned, scope, duration, unverified count, license policy |
| `Adapters:` | Adapters that ran; optional not-installed adapters in gray |
| `Categories:` | One line per category: name padded to 32 chars, status label, count |
| `Findings` | Up to 15 visible findings; each has severity blocker tag, file:line, code snippet, fix, rule id, confidence, source tool |
| `… and N more finding(s)` | Omitted finding count with severity breakdown |
| `Unverified Checks` | Adapters skipped due to missing binaries (not npx-able) |
| `Runtime Reminders` | Non-blocking staging/console verification items |
| `Verdict` | Blocking count and exit-code rationale |

## Category status labels

- `clean` — category assessed, zero findings
- `findings N` — category assessed, N findings (N > 0)
- `not assessed` — applicable category but no adapter ran/assessed it
- `n/a` — category not applicable to the detected stack

## Finding format

```
<SEVERITY> [BLOCKER] <title>
  <file>:<line>:<col>
  │ <code snippet>
  <detector> detected a <description> matching rule "<rule-id>".
  Fix: <remediation>.
  <tool>:<rule-id> · confidence <level> · via <source> · berry-check explain <tool>:<rule-id>
```

- Severity levels: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `WARNING`
- `BLOCKER` suffix appears when severity >= `--fail-on` threshold

## Adapter coverage note

Of the 18 integrated adapters, only those with locally installed binaries run
by default: `ai-shipcheck`, `gitleaks`, `tsc`, `npm-audit`. The rest are
skipped as "not installed" unless `--allow-npx` can fetch them (npm-based
adapters only) or they are installed via system package managers
(`brew install trivy`, `go install`, `pip install`, etc.).
