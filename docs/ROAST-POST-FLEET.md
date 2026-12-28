# Post-fleet roast & ideal state — 2026-12-28 (lead, live runs on merged tree)

Scope note: notch/island work is **orchestration-side, not berry-check**
(see docs/NOTCH-RESEARCH.md header). This roast covers berry-check only:
can it be used at every dev step today, what tools does it actually use,
and what is the achievable ideal vs the dream.

## Reproduced live (built dist @3668c16+, this repo + foreign target)

| Step | Command | Result | Verdict |
|---|---|---|---|
| Orient | `berry-check .` (self) | overview exit 0 in 0.57s; billing/mcp correctly inactive (config ignore fixed P2); auth FP from detector strings remains | USE ⚠ |
| Orient (foreign) | `overview ~/Developer/always-near-you` (1.5G JS/Py repo) | exit 0 in 0.35s; surfaces ai+web, frameworks/deps right; "Tests: yes (unknown-runner)" dubious; "A end-user-app" grammar | USE ⚠ |
| Inner loop | `check-files src/__bc_probe.ts --format agent` (hardcoded JWT) | NO-GO exit 1, 64ms internal / 0.22s wall, exactFix + verifyCmd | USE ✓✓ |
| Inner loop guard | `check-files /tmp/x.ts` | refused: escapes workspace root | USE ✓ |
| Plan/roast | `roast docs/berry-check-self.spec.md .` | GAPS FOUND, 12 verifiable/0 unverified, 0.94s | USE ✓ |
| Pre-ship | `scan . --no-download` (self) | NO-GO exit 1 in 4.8s, 8 blocking — all auth findings in `rules.ts` example strings, `roast.ts` fixtures, `jsGraph.ts` detector code | USE ⚠ (self-hosting FP) |
| Gate routing | bare `--strict` / `--format sarif` / `--baseline` | scan semantics, exit 1, real SARIF (P1 + fix) | USE ✓ |
| Agent overview | `--format agent` | JSON schema `berrycheck/overview/1`, gate `not-run`, unverifiedChecks named | USE ✓ |
| MCP | `tools/list` over stdio | clean JSON on stdout (banner is stderr — own rule obeyed) | USE ✓ |
| Probe | `probe https://example.com --checkly` (no key) | 4 checks generated locally, honestly unverified, not pushed | USE ✓ |
| Tests | targeted suites (routing/overview×3/adapter-pins/auto-run) | 57 passed, lint clean. Full `npm test`: 5 pre-existing compare-tool env failures visible; suite did not complete clean in 240s window → full suite **unverified** | ⚠ |

Foreign-repo *scan* (not just overview) not run — 1.5G target, deferred.

## Would I use it at every step now?

**Yes for JS/TS AI/SaaS/MCP repos — the wedge it was built for. Partial elsewhere.**
Orient + inner-loop + roast + gate + probe are all sub-second-to-seconds,
honest about gaps, and token-cheap for agents. The honest caveats:
(1) self-hosting false positives (a scanner's own rule strings look like
violations — generic fix is config, not magic); (2) Python/Go/Rust depth
is adapter-borrowed, not native; (3) the marketing section is still
filesystem heuristics — the weakest surface (see below).

## Tool coverage audit — "all possible and impossible tools"?

34 catalog adapters (28 permissive, 4 copyleft-cli subprocess, 2
source-available local-only) + builtin osv-native + 4 SHA-pinned binaries
(now 5 incl osv-scanner) + ~30 pinned fallbacks. Real gaps, by tier:

- **Available via existing tiers, not yet integrated (achievable):**
  `eslint` (npx, flat-config projects oxlint/biome don't cover),
  `staticcheck` (go run pinned), `syft` (SBOM — or trivy cyclonedx, already
  cached), `cspell` + `markdownlint-cli2` (content/docs quality — the
  cheapest credible marketing/content signal), `knip` (unused exports/deps),
  `deptry` (uvx, Python unused deps), `mypy` (uvx, Python types beyond ruff),
  `tflint`/`conftest`/`helm` (binary/local, IaC depth), `shellcheck`+
  `hadolint` as **pinned binaries** (today local-only → unverified on bare
  machines; osv-scanner pinning just proved the pattern).
- **BYO/local-only correctly unverified when absent:** CodeQL, SonarQube,
  Snyk (token), semgrep/bearer (already this shape), clang-tidy/cppcheck.
- **Impossible for a static deterministic core:** real market/demand/
  competitor truth, SEO ranking, conversion, content persuasiveness,
  runtime behavior/perf/a11y (needs browser/e2e — belongs in the opt-in
  probe ring: playwright/lighthouse behind `--exec`, never default scan).

## Achievable ideal state (next packets, effort-sized)

1. **Self-hosting FP fix:** ship init-template ignores + AST-string-literal
   de-noising for rule-definition files; own repo scan should go GO.
2. **Marketing section → evidence section:** replace positioning guesses
   with file:line signals — package metadata completeness (repository/
   homepage/bugs), docs presence (CHANGELOG/CONTRIBUTING/SECURITY.md,
   SPDX license), web signals (title/meta/robots/sitemap), analytics
   instrumentation presence. All grep-level, all honest "not assessed".
3. **Content tier:** cspell + markdownlint as pinned npx adapters under a
   Docs & Content category (new category = gate change, needs care).
4. **Binary-pin shellcheck/hadolint** (official releases, sha cross-check
   like osv-scanner) → bare-machine coverage for shell/Docker repos.
5. **Python depth:** mypy + deptry via uvx pinned; Go: staticcheck pinned.
6. **Probe ring:** opt-in playwright/lighthouse behind `--exec` (Stage 7),
   never in default scan.
7. **Full-suite hygiene:** compare-tool env failures fixed or quarantined
   so `npm test` is actually green — a gate nobody trusts is decoration.

## The dream (name it, don't build it into the core)

- Market sizing, competitor diffing, demand validation — research-agent
  work (skills like market-research/deep-research), feed berry via
  `roast` specs, don't hardcode opinions into a deterministic scanner.
- Semantic business-logic verification beyond pattern rules (LLM review
  exists opt-in via `--ai-review`; keep it opt-in, never default).
- Own parsers/AST for every language — explicitly an anti-goal (VISION
  three rings); borrow per-language champions instead.
- One-score "readiness" number — invented scores are the dishonesty this
  tool exists to refuse.

## Bottom line

Berry-check is now genuinely usable at every stage for its wedge, with
the marketing surface and self-hosting FPs as the honest remaining gaps.
The achievable ideal is *more pinned existing tools + evidence-grade
biz/dev signals + green full suite* — not more invention. The dream
(market truth, runtime truth, universal language depth) stays outside
the deterministic core, reachable only via opt-in probes and spec+LLM
rings that already exist at its edges.
