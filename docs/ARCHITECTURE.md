# Architecture

1. **Context & Capability Graph (`src/context.ts`)**:
   - Inspects git working tree / `HEAD` diff (`--diff`) or walks files (`--full`).
   - Infers active surfaces (`billing`, `aiLlm`, `mcp`, `authDb`, `publicWeb`, `cliPackage`) strictly from real manifests, lockfiles, SQL migrations, and import statements—never running irrelevant rules on the wrong project type.
2. **External Adapter Orchestrator (`src/adapters/`)**:
   - Invokes installed binaries safely via `node:child_process` `execFile` (no shell interpolation) with per-adapter timeouts and `executionClass` gating (`static-read` by default; `code-exec` and `network-probe` require `--exec`).
   - Supports **universal npx/uvx/pipx/go fallback execution** (`--allow-npx`, enabled by default) to auto-fetch missing binaries on demand.
   - Enforces `licensePolicy` (`local-byo` vs `--oss-only`).
   - Missing optional binaries never produce fake findings; they emit structured `unverifiedChecks`.
3. **Deduplication & Category Scoring (`src/dedup.ts`, `src/gate.ts`)**:
   - Collapses overlapping hits across tools using `(normalizedPath, lineBucket, findingClass)` while preserving `detectedBy` attribution.
   - Evaluates category status as plain labels (`clean`, `findings N`, `not assessed`, `n/a`) with **zero invented numeric scores** (`score: null`).
   - Computes `GO` (`0`), `CONDITIONAL GO` (`0` default / `1` with `--strict`), or `NO-GO` (`1`).
4. **Bounded Audit Pack (`src/auditPack.ts`)**:
   - Deterministically extracts prioritized slices (code context window, diff hunk, 1-hop relative imports, `unverifiedChecks`, and targeted rubrics) capped at 48 KB into `.berrycheck/audit-pack.json` and `.berrycheck/audit-pack.md`.
   - Optional `--ai-review` passes the bounded pack to `@google/genai` (`ai.interactions.create` with `store: false`).

For the long-term vision, 3-tier anti-bloat governance, and pre-flight plan gate, see [FLAGSHIP_BLUEPRINT.md](FLAGSHIP_BLUEPRINT.md).
