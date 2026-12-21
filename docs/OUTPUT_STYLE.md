# BerryCheck v0.1.5 — Output Style

This document describes the `npx berry-check` pretty-print output format as
shipped in v0.1.5. It is intended as a reference for developers and tooling
built on top of BerryCheck.

## Design principles

- **No invented scoring.** There is no `SEVERITY_PENALTY` overlay, no
  `overallScore`, no `assessedCategoriesCount`, no score bars. Category
  status is a plain label: `✓  clean`, `✗  N finding(s)`, `○  not assessed`,
  or `–  n/a`.
- **Real tool results only.** Findings carry their originating tool
  (`gitleaks:`, `ai-shipcheck:`, `npm-audit:`, `opengrep:`, `berry:`) and rule id.
- **Readable wrapping & zero redundant noise.** Long descriptions wrap cleanly
  to terminal-friendly column widths, and identical `Why` / `Fix` blocks are
  never printed twice.
- **Agent-consumable.** Machine-readable output is available via
  `--format json|sarif|markdown`; `--format pretty` is the human default.
- **Exit-code contract:** `0` = GO / CONDITIONAL GO; `1` = NO-GO
  (blocking findings >= `--fail-on`, or CONDITIONAL GO with `--strict`);
  `2` = config/arg/runtime error.

## Pretty output — literal example

```text
   NO-GO   ShipCheck  v0.1.5 · --full · 3195 ms
  ────────────────────────────────────────────────────────────────────────────
  Stack     express, react, javascript, typescript
  Surfaces  billing, aiLlm, authDb, publicWeb, cliPackage
  Assessed  183 files · 1 unverified · policy: local-byo
  Adapters  ai-shipcheck, gitleaks, tsc, npm-audit (not installed: trivy)

  Categories
    Security & Secrets             ✗  26 findings (21 blocking)
    Auth & Access Control          ✗  3 findings
    Database & Data Safety         ✗  5 findings
    Billing & Revenue Integrity    ✓  clean
    AI Cost & Agent Safety         ✗  4 findings
    MCP & Tool Boundaries          ○  not assessed
    Reliability & Tests            ✗  25 findings
    Privacy & Compliance           ✓  clean
    Operations & Distribution      ✗  4 findings

  Findings (67)
  ────────────────────────────────────────────────────────────────────────────

  1. CRITICAL [BLOCKER]  Uncovered GCP API key
     Where  __GL_TMP__:10
     Code   │ AIza***REDACTED***E"
     Why    Gitleaks detected a potential credential matching rule "gcp-api-key".
     Fix    Remove the secret from source, rotate the credential immediately, and
            load it from environment secrets.
     Rule   gitleaks:gcp-api-key · confidence: high · via gitleaks

  … and 52 more finding(s) (6 critical, 15 high, 30 medium, 1 low). Run with --format json or --format markdown for the full list.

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
  ✗ 36 blocking issue(s) (>= high) force NO-GO (exit 1).
  • Merged 5 duplicate finding(s) across external adapters.

  berry-check v0.1.5 · Static & external-adapter orchestration — not a security certification.
```

## Output anatomy

| Section | Meaning |
|---|---|
| `NO-GO / GO / CONDITIONAL GO` + repo name | Verdict badge, target directory, version, scope, duration |
| `Stack / Surfaces / Assessed / Adapters` | Aligned summary of detected tech stack, surfaces, coverage, and tool runs |
| `Categories` | One line per category with icon + single clear status (`✓  clean`, `✗  N findings`, `○  not assessed`, `–  n/a`) |
| `Findings (N)` | Up to 15 visible numbered cards with severity, `[BLOCKER]` tag, location, snippet, wrapped `Why` / `Fix`, and `Rule` provenance |
| `… and N more finding(s)` | Omitted finding count with severity breakdown |
| `Unverified Checks (N)` | Stack-relevant adapters skipped due to missing binaries or license policy |
| `Runtime Reminders` | Non-blocking staging/console verification items |
| `Verdict` | Blocking count, deduplication summary, and exit-code rationale |

## Category status labels

- `✓  clean` — category assessed, zero findings
- `✗  N finding(s)` — category assessed, N findings (shows `(M blocking)` when M > 0)
- `○  not assessed` — applicable category with zero executed checks
- `–  n/a` — category not applicable to the detected stack
