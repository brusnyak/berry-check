# berry-check — Next Steps

## [DONE] Phases 1–4 Reliability, Scale, Accuracy & Agent Workflow Upgrade

### Phase 1: Noise Reduction, License Compliance & Hygiene [DONE]
- Bundled Apache-2.0 Opengrep security taint pack (`rules/taint-security.yml`).
- OSV dev-dependency filtering (`--include-dev` opt-in), cross-adapter ignore propagation, inline `berry-ignore` + `.berrycheck-baseline.json` (`--baseline` / `--write-baseline`), and binary cache `.lock` concurrency safety (`src/adapters/bin-cache.ts`).

### Phase 2: AST Cross-File Engine & OSS-Safe Adapters [DONE]
- Wired `oxc-parser` cross-file AST engine (`src/ast/jsGraph.ts`) into `billing.ts`, `aiLlm.ts`, `agentSecurity.ts`, and `auth.ts` for router mount ordering, parent-router rate-limiter tracking, 1-hop SSRF tracing, MCP tool poisoning, and false-positive elimination (`regex.exec`, separated CORS).
- Added offline-first `agents-shipgate` (`Apache-2.0`) and `cargo-audit` (`MIT OR Apache-2.0`) adapters (21 integrated adapters total).

### Phase 3: Monorepo Scale & Diff Blast Radius [DONE]
- Replaced `MAX_FILES = 5000` and `.slice(0, 250|300)` caps with git-native `git ls-files -z` discovery, 64MB memory-bounded `readCachedText`, monorepo workspace aggregation (`package.json#workspaces`, `pnpm-workspace.yaml`, `Cargo.toml`, `go.work`), and 1-hop forward/reverse-import `--diff` blast radius.
- Verified with 12,000+ file git monorepo benchmark (`tests/scale-benchmark.test.ts`).

### Phase 4: Agent Workflow, Fast Checks & Honest Plan Contract [DONE]
- Added `--format agent` compact JSON + root-cause grouping (`src/reporters.ts`).
- Added sub-second `check-files <paths...>` subcommand and `berrycheck_check_files` MCP tool (`src/index.ts`, `src/mcpServer.ts`, `src/cli.ts`).
- Upgraded `verifyPlanContract` with honest `verificationStrength` (`ast-proven`, `taint`, `heuristic`, `unverified`) based on executed adapters (`src/plan.ts`).
- Added idempotent `init --agent claude|cursor|codex|all --hooks --ci --mcp` generators (`src/workflowInit.ts`) emitting SHA-pinned CI workflows.

## Release / Verification Baseline

- `npm run lint && npm test && npm run build && npm run self-scan` — all passing, `self-scan --strict` verdict `GO` (`exitCode: 0`, 0 findings).
