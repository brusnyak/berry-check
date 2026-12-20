# BerryCheck Spec: Rust stack detection, MCP/agent activation, CI cargo parsing, config overrides

## Problem
`npx berry-check .` run against the Rust/axum/MCP agent repo `nina-2.0-` (Cargo.toml, Cargo.lock, crates/*/*.rs, mcp.rs/tools.rs/hooks.rs/providers.rs, scripts/test.mjs) returns a false-positive NO-GO:
- `languages: ["javascript","shell"]` — Rust ignored entirely.
- `mcp` surface inactive; `AI Cost & Agent Safety` and `MCP & Tool Boundaries` = `not assessed`.
- CI parser only looks for generic build strings; misses `cargo check`/`cargo clippy`/`cargo test`.
- Polyglot/Rust repos with a `package.json` preview wrapper get misclassified as JS-only; `.berry-check.json` surface/language overrides don't exist.

## Goal
Make BerryCheck correctly classify Rust + MCP/agent repos, assess AI/MCP categories, report CI cargo steps, and support `.berry-check.json` overrides so polyglot repos aren't misclassified.

## Scope (in)
1. `src/context.ts` — language detection for `.rs`; package manager `cargo` for `Cargo.toml`/`Cargo.lock`; manifests `cargoToml`/`cargoLock`.
2. `src/context.ts` — activate `mcp` surface for Rust MCP source (files named `mcp.rs`, `tools.rs`, `hooks.rs`, `providers.rs` OR `.rs` files importing `mcp`/`axum`/`tokio` patterns).
3. `src/analyzers/mcp.ts` — scan `.rs` target files for MCP stdio/transport patterns and axum route/SSE/WS/channel-webhook daemon integration hints.
4. `src/context.ts` or new module — parse `.github/workflows/*.yml` for `cargo check` / `cargo clippy` / `cargo test` / `cargo build` / `cargo fmt --check` steps; expose as CI capability + category-scored finding (Reliability & Tests / Operations & Distribution).
5. `src/config.ts` / `src/context.ts` — honor `.berry-check.json` `surfaces` and new `languages` overrides so polyglot/Rust repos aren't forced JS-only.
6. Tests: Rust detection, MCP activation, CI cargo parsing, config overrides.

## Scope (out)
- nina-side fixes (AGENTS.md, CI adding cargo-audit/osv-scanner/gitleaks, mcp.rs allowlist, rate limits, non-loopback auth, daemon integration tests) — these are the repo being scanned, not BerryCheck itself. Address proactively only if time permits after BerryCheck is green.
- Installing gitleaks/osv-scanner/cargo-audit on PATH.

## Acceptance checks
1. `berry-check nina-2.0-` reports `languages: ["rust","javascript","shell"]` (rust present), `packageManagers` includes `cargo`, `mcp` surface active, `AI Cost & Agent Safety` and `MCP & Tool Boundaries` no longer `not assessed` (assessed or clean/findings).
2. No false-positive "no tests" — `crates/nina-core/tests/harness_tests.rs` counted as test evidence; `Reliability & Tests` assessed.
3. CI detection surfaces `cargo check`, `cargo clippy`, `cargo test` as present and notes `cargo build` / `cargo fmt --check` absent.
4. A polyglot fixture (package.json + Cargo.toml + .rs) is not classified JS-only when `.berrycheck.json` sets `languages: ["rust"]` or `surfaces.mcp: true`.
5. `npm test` (vitest) green; `npm run lint` (tsc) green.
6. End-to-end `npx berry-check .` against nina-2.0- exit code reflects real findings only (no false NO-GO from missing Rust).

## Test approach (TDD)
Write failing vitest tests in `tests/` (new file `tests/rust-mcp-ci.test.ts`) covering each acceptance check before implementing.
