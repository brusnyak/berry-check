# Changelog

## 0.4.0 — 2026-12-28

### Changed

- **Flag-aware default command:** bare `berry-check <target>` prints the
  business/development/marketing overview; any gate flag (`--diff`,
  `--strict`, `--fail-on`, `--adapter`, `--category`, `--exec`,
  `--fix-plan`, `--audit-pack`, `--baseline`, `--write-baseline`) or
  `--format sarif|markdown` routes to scan. Explicit `scan`/`overview`
  stay authoritative.
- **Overview integrity:** config ignores are honored by both scan and
  overview; marketing/CI signals no longer invent data when absent.
- **Pinned adapter supply chain:** all fallback commands pinned; added
  `osv-scanner` SHA-pinned binary; `--offline` now fails closed (Tier-3
  fallbacks disabled).
- **Agent contract:** stable machine formats (`--format agent` overview
  schema `berrycheck/overview/1`, scan topActions/exactFix) and six MCP
  tools documented in `docs/AGENT-USAGE.md`.

### Fixed

- Gate flags and `--baseline` no longer fall through to the overview
  default; baseline mode is read-only.
- Hardcoded-secret/TLS/CORS false positives on detector source strings:
  TLS regex no longer matches identifiers ending in `Verify`, and the
  repo's own rule-definition/test-fixture files are excluded via
  `.berrycheck.json`.
- `scripts/keep-going.mjs` gained `--no-battery` so tests invoking it do
  not recursively spawn `npm test`.
- `scripts/compare-tool.mjs` now invokes explicit `scan`, mirrors
  berry-check's adapter applicability/precondition skips, and matches
  the registry's ruff rule selection; the full test suite is green.

### Verification

- `npm run lint`
- `npm test` (full suite)
- `npm run build`
- CLI probes for overview, strict scan, agent JSON, SARIF, foreign-repo
  scan, and `npm pack --dry-run`
