# BerryCheck Vision — Non-Bloated Ideal State & Official `npx` Roadmap

BerryCheck exists to answer one practical question before humans or coding agents ship code: **what actually got checked, what failed, and what is still unverified?**

It is intentionally **not** a bloated all-in-one compiler, custom C parser, or APM daemon. It stays small, honest, and reproducible by organizing work into three strict rings across seven lifecycle stages.

---

## 1. The Three-Ring Anti-Bloat Architecture

| Ring | What lives here | License boundary | Execution rule |
|---|---|---|---|
| **Ring 1 — Core Boundaries** | Existential checks generic linters miss: Stripe billing/webhooks, AI cost/DoW loops, MCP tool boundaries, auth/tenant defaults, CI SHA pins, Compose hygiene, honest `unverified` tracking | Apache-2.0 (bundled) | Always runs, zero setup, millisecond speed |
| **Ring 2 — Isolated Specialist CLIs** | Proven language & IaC scanners run as isolated subprocesses (`oxlint`, `biome`, `tsc`, `lockfile-lint`, `secretlint`, `ai-shipcheck`, `gitleaks`, `trivy`, `ruff`, `opengrep`, `osv-scanner`, `kubeconform`, `hadolint`, `shellcheck`, `clang-tidy`, `cppcheck`) | Permissive or isolated copyleft subprocess only (`--oss-only` blocks source-available tools) | Auto-selected by stack; reports `unverified` when absent |
| **Ring 3 — Opt-In Runtime Probes** | Dynamic checks (`promptfoo`, `pytest`, `cargo clippy`, future HTTP `/healthz`/TLS/webhook smoke probes) | Explicit opt-in only | Never runs implicitly during static `scan` |

---

## 2. The Seven-Stage End-to-End Lifecycle & Current Status

```text
1. IDEA & VIABILITY ROAST   [Human + structured spec — never fake CLI magic]
   Define: problem, buyer, non-goals, competitor diff, falsifiable kill metric.
   Rule:   Static tooling cannot prove market demand; require one real repro or user signal.

2. SPEC → CONTRACT → ROAST & LIVE REPRO
   Cmd:    npx berry-check plan <spec.md>
           npx berry-check roast <spec.md> --repro --oss-only
   Output: plan-contract.json with per-invariant evidence basis
           (ast-proven / taint / adapter / unverified) + live ephemeral fixtures.

3. SCAFFOLD & TOOLCHAIN
   Cmd:    npx berry-check init --agent all --hooks --ci --mcp --checklist
   Output: SHA-pinned CI workflow, pre-commit hook, MCP config, agent rules,
           and stack-scoped .berrycheck/dev-checklist.md (no irrelevant fluff).

4. INNER DEV LOOP  (sub-second)
   Cmd:    npx berry-check check-files <changed...> --format agent
           + native compiler/linter/test (tsc/oxlint/biome, ruff/pytest,
             cargo clippy/test, clang-tidy/cppcheck + ASan/UBSan for C/C++).

5. PRE-SHIP GATE & CI/CD  (zero false clean)
   Cmd:    npx berry-check . --strict --oss-only --format sarif
   Rule:   A category prints `clean` ONLY when a language-capable analyzer ran.
           Uncovered C/C++, non-JS billing/AI, or skipped shellcheck/hadolint
           always surface in unverifiedChecks.

6. ARTIFACT & DEPLOY HYGIENE  (static container & orchestration)
   Checks: pinned image tags/digests (no :latest), Dockerfile non-root/HEALTHCHECK,
           Compose healthchecks & loopback port binds, K8s schema via kubeconform,
           Terraform/IaC via trivy, SHA-pinned CI actions, lockfile registry integrity.

7. POST-DEPLOY VERIFICATION  (deferred opt-in runtime ring)
   Checks: /healthz & /readyz HTTP checks, TLS expiry, unsigned webhook rejection
           smoke test, container restart/OOM inspection, rollback dry-run.
```

### What Is Done Today vs. What Remains to Reach the Ideal State

| Stage | Status Today | What Remains |
|---|---|---|
| **1. Idea & Viability Roast** | Manual / human discipline | Optional lightweight `idea.md` structural hygiene template (problem, buyer, non-goals, competitor diff, kill metric) — never pretending to prove market demand statically |
| **2. Spec → Contract → Roast & Repro** | **Live** (`plan`, `roast --repro --oss-only`, MCP `berrycheck_roast_plan`) | Expand ephemeral live repro fixtures beyond core JS/Terraform checks to cover Python FastAPI taint, Compose hygiene, and C/C++ fixtures |
| **3. Scaffold & Toolchain** | **Live** (`init --agent all --hooks --ci --mcp --checklist`) | Keep generated CI/hook/checklist templates synced as new official `npx` tools ship |
| **4. Inner Dev Loop** | **Live** (`check-files --format agent`, `oxlint`, `biome`, `tsc`, `ruff`, `clippy`, `clang-tidy`/`cppcheck`) | Optional faster targeted single-file routing for Python/C/Go inside `check-files` |
| **5. Pre-Ship Gate & CI/CD** | **Live** (honest `not assessed`/`unverified` gating, `valueDigest`, SARIF, 31 adapters) | Expand non-JS billing/AI checks only via reliable language-native tools or Opengrep packs; keep `unverified` whenever absent |
| **6. Artifact & Deploy Hygiene** | **Live** (`trivy`, `kubeconform`, `hadolint`, `shellcheck`, Compose `:latest`/`healthcheck`/`0.0.0.0`, CI SHA pins) | Extend automated upstream pin refresh to `osv-scanner`, `kubeconform`, `hadolint`, and `shellcheck`; add Helm/Kustomize schema validation only if needed |
| **7. Post-Deploy Verification** | **Built** (`probe` command extending Checkly) | `npx berry-check probe <url> [--checkly]` generates Checkly check config (uptime, TLS expiry, unsigned webhook rejection), validates schema, writes `.berrycheck/checks.json`. `--checkly` pushes to Checkly only when `CHECKLY_API_KEY` is set; no key → `unverifiedChecks`, never a silent skip. Opt-in only, never implicit in static `scan`. Remaining: container restart/OOM check, rollback dry-run, browser checks. |
| **Official `npx` Distribution** | **Partial** (8 official npm tools on `npx`, 4 SHA-pinned binaries + weekly `.github/workflows/refresh-pins.yml`) | Open upstream `optionalDependencies` + OIDC `--provenance` RFC/PRs starting with `opengrep`, `gitleaks`, and `osv-scanner` |

---

## 3. When BerryCheck Makes Sense — and When It Doesn't

- **Strong fit:** JS/TS/Next/Express SaaS, AI/LLM apps, MCP servers, and multi-service repos that want one zero-account ship gate combining billing + AI DoW + MCP + supply-chain + multi-scanner dedup.
- **Partial fit (honestly labeled):** Python (`ruff` + `trivy` + Flask/FastAPI/Django taint work; Stripe/AI billing AST logic is marked `unverified`), Go/Rust (manifest/SCA + Tier 2 adapters), C/C++ (detected explicitly; marked `not assessed` / `unverified` unless `clang-tidy`/`cppcheck` runs), containers/IaC (`trivy` + `kubeconform` + Compose checks).
- **Not a replacement for:** `clang-tidy`/`cppcheck`/ASan/UBSan on embedded C/C++, `pytest`/integration suites, or production observability (OpenTelemetry, Prometheus, Sentry).

---

## 4. Complete Tool Reliance Map (Every Tool We Rely On)

Full license & flag matrix lives in **[docs/ADAPTERS.md](docs/ADAPTERS.md)**. At a glance:

| Delivery Channel | Tools | Role |
|---|---|---|
| **Built-in Core (Apache-2.0, zero install)** | `berry-check` native analyzers (`oxc-parser` AST + rules), `osv-native` (OSV.dev lockfiles), `roast` + live fixture runner | Billing/webhook integrity, AI cost/DoW, MCP boundaries, auth/CORS, RLS SQL, CI pins, Compose hygiene, plan contract & roast/repro |
| **Official First-Party `npx` (zero SHA, zero wrapper risk)** | `oxlint` (MIT), `@biomejs/biome` (MIT OR Apache-2.0), `typescript`/`tsc` (Apache-2.0), `lockfile-lint` (Apache-2.0), `secretlint` (MIT), `ai-shipcheck` (MIT, Node >=22), `pnpm` (MIT), `promptfoo` (MIT, `--exec`) | JS/TS lint & types, lockfile registry integrity, plugin secret scanning, JS readiness rules, pnpm advisories, LLM evals |
| **SHA-256 Official Release Binary Cache (auto-refreshed via CI)** | `gitleaks` (MIT), `ruff` (MIT), `trivy` (Apache-2.0), `opengrep` (LGPL-2.1 subprocess + Apache-2.0 bundled rules) | Cross-language secrets, Python AST/Bandit (`--select S`), CVEs/Dockerfile/IaC, multi-language SAST & Flask/FastAPI/Django taint |
| **Ecosystem / Runtime-Fallback CLIs (`uvx`/`pipx`/`go run`/`npm`)** | `pip-audit`, `govulncheck`, `gosec`, `osv-scanner`, `mcp-scan` (`snyk-agent-scan`), `agents-shipgate`, `kubeconform`, `npm-audit`, `cargo-audit` | Language-specific CVEs, Go AST security, MCP manifest/tool-poisoning scans, K8s OpenAPI schema validation |
| **Local Optional / Copyleft Isolated Subprocesses** | `hadolint` (GPL-3.0), `shellcheck` (GPL-3.0), `clang-tidy` (Apache-2.0), `cppcheck` (GPL-3.0), `clippy` (MIT OR Apache-2.0, `--exec`), `pytest` (MIT, `--exec`), `garak` (Apache-2.0, hitlog parser) | Dockerfile lint, shell script safety, C/C++ memory/UB analysis, Rust linting, test/red-team artifacts — **never silent when skipped** |
| **Local-BYO Source-Available (blocked under `--oss-only`)** | `semgrep` (Semgrep Rules v1.0), `bearer` (ELv2) | Optional local enhancers only; never required for OSS/commercial CI |

---

## 5. Our Own Roast + Reproduce Model

BerryCheck treats **plan roasting and reproduction** as a first-class deterministic gate — never vague LLM praise:

| Layer | Automated in BerryCheck Today (`roast --repro` / `scan`) | Still Human / Runtime-Only |
|---|---|---|
| **Idea & Product Viability** | Not automated (deliberately — static code cannot prove someone will pay or care) | Competitor diff, buyer interviews, real demand signal, kill metric |
| **Spec Hygiene & Honesty** | Negation stripping (`zero billing`, `agent-free`), truncated thresholds, ambiguous claims (`100% secure`), external path normalization, `--oss-only` license conflicts, orphan `berry:*` rule check | Domain-specific business logic invariants beyond supported surfaces |
| **Invariant Coverage** | Per-invariant evidence basis (`ast-proven`, `taint`, `adapter`, `unverified`) gated by real repo languages and executed adapters | Custom enterprise compliance sign-off (SOC 2, PCI, HIPAA audits) |
| **Live Fixture Reproduction** | Ephemeral temp-project positive/negative fixture runs proving native rules and available adapters (e.g. `trivy` on Terraform S3) actually fire and stay quiet on clean fixtures | Multi-service E2E tests, live DB RLS with two real user JWTs, live Stripe webhook delivery & secret rotation, live AI spend caps, C/C++ ASan/UBSan builds, and Stage 7 post-deploy probes |

---

## 6. Why Coding Agents Actually Use BerryCheck

Agents skip tools that require manual setup, flood context with noise, or duplicate what grep already tells them. BerryCheck earns adoption via three concrete levers:

1. **Zero-setup front door:** `npx berry-check .` runs immediately with no config file.
2. **Token-cheap value digest (`--format agent`):** Returns exact `file:line`, remediation recipe, grouped root causes, and a compact `valueDigest` listing which multi-tool AST/taint/CVE/lockfile checks ran, duplicates merged, and honest gaps — proving concrete coverage an agent cannot replicate by skimming files.
3. **Right-sized hooks:** Fast `check-files` on edit, diff-scoped gate before finishing, and SHA-pinned CI on pull requests (`init --agent all --hooks --ci --mcp --checklist`).

---

## 7. Getting Official Scanners onto `npx` Properly (Zero Manual SHA Maintenance)

Most non-Node scanners (`gitleaks`, `trivy`, `opengrep`, `osv-scanner`, `ruff`, `hadolint`, `shellcheck`, `clang-tidy`, `cppcheck`) do **not** publish official first-party npm CLI packages. Wrapping anonymous third-party npm packages introduces supply-chain risk; manually pasting SHA-256 hashes goes stale on every upstream release.

### BerryCheck's Three-Tier Resolution Strategy

1. **Direct official first-party `npx` packages (already zero-SHA):**
   `oxlint` (MIT), `@biomejs/biome` (MIT OR Apache-2.0), `typescript`/`tsc` (Apache-2.0), `lockfile-lint` (Apache-2.0), `secretlint` (MIT), `ai-shipcheck` (MIT, Node >=22), `pnpm` (MIT), and `promptfoo` (MIT, `--exec`).
2. **Automated zero-touch release checksum refresh (bridge for Go/Rust/OCaml tools):**
   `.github/workflows/refresh-pins.yml` checks official upstream releases weekly via `berry-check . --refresh-pins` so maintainers never hand-edit SHA strings. End users stay reproducible and immune to anonymous GitHub API 403 rate limits.
3. **Upstream RFC / PR Blueprint (permanent fix):**
   The industry-standard pattern used by `esbuild`, `@biomejs/biome`, `oxlint`, and `turbo` avoids `postinstall` scripts and secrets completely:

```text
Upstream release tag (e.g. v8.x.y)
        │
        ▼
GitHub Actions release job (id-token: write)
  • Packages already-built official OS/arch binary as
    @<org>/<tool>-linux-x64, -linux-arm64, -darwin-arm64, -darwin-x64, -win32-x64
  • Main package @<org>/<tool> lists all platform packages in optionalDependencies
  • Publishes via npm Trusted Publishing (OIDC + --provenance Sigstore)
        │
        ▼
End users run: npx @<org>/<tool> ...
  (zero postinstall, zero runtime download, cryptographic link to upstream commit)
```

### Best Upstream Contribution Candidates (Highest ROI First)

1. **`opengrep/opengrep`**, **`gitleaks/gitleaks`**, **`google/osv-scanner`** — Single static binaries, permissive/LGPL licenses, high overlap with JS/TS CI users.
2. **`astral-sh/ruff`** — Already ships official `@astral-sh/ruff-wasm-web` for WASM/browser use; native CLI `optionalDependencies` would unlock full Bandit (`--select S`) checks via `npx`.
3. **`koalaman/shellcheck`**, **`hadolint/hadolint`** — Standalone GPL-3.0 CLIs where official upstream npm distribution removes reliance on community wrappers while preserving strict subprocess isolation.
4. **`aquasecurity/trivy`** — Largest binary; best proposed after proving the lightweight workflow on `gitleaks`/`opengrep`/`osv-scanner`.

### Minimal Upstream Proposal Template (Issue / RFC)

> **Title:** Proposal: Publish official platform binaries to npm via `optionalDependencies` + OIDC `--provenance`
>
> Many JS/TS and AI-assisted repos invoke `<tool>` via CI or `npx`. Today users either install platform package managers manually or rely on unofficial third-party npm wrappers.
>
> Proposal: Add a small release-workflow job (using existing build artifacts, no `postinstall` script) that publishes `@<org>/<tool>-<os>-<arch>` packages via **npm Trusted Publishing (OIDC + `--provenance` Sigstore)** and references them from `@<org>/<tool>`'s `optionalDependencies` (the same pattern used by `esbuild`, `biome`, and `oxlint`).
>
> Happy to submit a draft PR mirroring your existing release matrix if maintainers are interested.

---

## 8. Sense-Check: Does This Project Make Sense to Begin With?

BerryCheck gives an objective pre-build review, but it never fakes market proof. A sense-check separates what static evidence can settle from what only humans and real users can.

| Question | Evidence required | BerryCheck (`roast` / `plan`) | Human-only |
|---|---|---|---|
| Is the problem sharp? | One-sentence problem + named buyer + non-goals in the spec | Flags vague/ambiguous claims, negation conflicts, truncated thresholds, orphan rules | Confirming the buyer actually has this pain |
| Who else solves it? | ≥3 named alternatives **including status quo / do nothing**, the axis buyers pay on, dated sources | Checks a competitor diff is present and structured; refuses to invent competitors or demand | Verifying competitors are real, current, and honestly compared |
| What would kill it? | One falsifiable kill metric with number + date (e.g. “no pilot user by \<date\>”) | Flags missing/unfalsifiable metrics in `roast` | Owning the decision when the metric triggers |
| What is the cheapest proof? | Smallest live repro or one real user signal | `roast --repro` runs ephemeral positive/negative fixtures for supported surfaces | Customer interviews, landing-page/waitlist signal, willingness to pay |

Rule: a passed sense-check means “well-formed and worth a cheap experiment”, never “proven demand”. Static analysis cannot prove someone will pay; one real repro or user signal outranks any score.

Reproduce it:

```bash
npx berry-check plan <spec.md>
npx berry-check roast <spec.md> --repro --oss-only
```

---

## 9. Multi-Language Companion, A to Z: What Runs, What Is Honest

`npx berry-check .` (no flags) prints the business / development / marketing overview and exits 0 — it does not run the governance gate. To detect the stack and run analyzers with a `GO` / `CONDITIONAL GO` / `NO-GO` verdict, use `npx berry-check scan .` or add any gate flag to the bare command. Anything not assessed says so in `unverifiedChecks` — it never prints a false `clean`.

| Stack | Detected today | Runs natively / via adapters | Honest gap |
|---|---|---|---|
| JavaScript / TypeScript | Yes | `oxc-parser` AST (billing, AI/LLM, MCP, auth), `tsc`, `oxlint`, `biome`, lockfile/SCA | Custom business invariants beyond supported surfaces |
| Python | Yes | `ruff` (Bandit `S` rules with tested severity mapping), Flask/FastAPI/Django taint pack, `pip-audit`, `pytest` opt-in | Billing/AI AST logic is JS-only → `unverified`, never `clean` |
| Go | Yes | `govulncheck`, `gosec`, manifest/SCA | Security AST depth is thinner than JS/Python |
| Rust | Yes | `cargo-audit`, `clippy` (opt-in exec) | Rust source rules are adapter-level, not bundled AST |
| C / C++ | Yes (explicit) | `clang-tidy` / `cppcheck` when installed | Without them: `not assessed` + `unverified`; no bundled C parser by design |
| Shell | Yes | `shellcheck` when installed | Skipped shellcheck on shell files always surfaces as unverified |
| Containers / IaC | Yes | `trivy`, `hadolint`, `kubeconform`, Compose hygiene rules (`:latest`, healthcheck, wildcard binds) | Helm/Kustomize schema validation only if a real need appears |
| AI / LLM & MCP apps (cross-cutting) | Yes | MCP boundary/tool-poisoning checks, AI cost/DoW loops, `ai-shipcheck`, opt-in `promptfoo`/`garak`, Stage 7 `probe` (uptime/TLS/webhook checks extending Checkly) | Native analyzer recall is regex-limited (webhook idempotency, agent loops, MCP stdio pollution, CORS+credentials not yet caught); runtime behaviour needs Stage 7 probes. |

Adding a language means: detection + a proven native tool or taint pack + a regression fixture proving it fires and stays quiet when clean + `unverified` behaviour when the tool is absent. No detection without evidence, no `clean` without an analyzer.

---

## 10. Reliability & Release Contract (Ideal-State Rules)

These rules exist because each was learned from a real failure:

1. **Zero false clean.** A category is `clean` only when a language-capable analyzer ran. Adapter failures, timeouts, and missing tools surface in `unverifiedChecks`; a failed adapter is never treated as a clean scan.
2. **Severity mappings are tested behaviour.** E.g. Ruff `S108` (temp paths) and `S603`/`S607` (subprocess review) are medium warnings, `S105–S107` stay critical, `S602`/`S608` stay high — locked by a regression test at the adapter boundary, proven on real repos. Changing a mapping without a failing-then-passing test is not allowed.
3. **Lockfile always in sync.** `package.json` and `package-lock.json` ship together (`npm install` before committing). CI uses `npm ci`; a dependency added with only `bun.lock` updated fails CI in seconds (the 0.2.3→0.3.0 lesson).
4. **Deterministic tests.** Test files that share `dist/` or the adapter bin-cache run serially (`fileParallelism: false`); parallel flakes are bugs, not weather.
5. **Release is tag-gated.** Pushing `main` runs CI only. Pushing a `v*` tag whose tests pass publishes to npm (`needs: test`). After publishing, verify `npm view berry-check version` — registry propagation can take a few minutes.
6. **Evidence before claims.** “Done” requires quoted lint/test/build output plus a live scan on at least two real projects (e.g. this repo + `nina`, `nina-2.0-`, `always-near-you`). Local-only passes that CI never ran are labelled unverified.
7. **Recall limits are documented, not hidden.** Native billing/AI/MCP/auth analyzers are regex-based and miss business-logic issues (webhook `event.id` idempotency, unbounded agent loops, MCP stdio pollution, CORS+credentials, generic secrets). External adapters (gitleaks, trivy, ai-shipcheck) carry the heavy recall load. See `docs/ENTERPRISE-ASSESSMENT.md` for the seeded-fixture recall measurement and the changes required before berry-check is suitable as a sole enterprise ship-gate.

Reproduce the full loop anywhere:

```bash
npm ci && npm run lint && npm test && npm run build
node dist/cli.js . --strict --oss-only --format sarif   # pre-ship gate
node dist/cli.js <other-repo> --format json             # verify on a real second repo
npm pack --dry-run                                      # verify shipped contents
```

---

## 11. Enforcement & Adoption Ladder — the Ideal Path (2026-12-29)

Today nothing *enforces* berry-check anywhere: every run is opt-in, so the gate only protects repos whose owners already care. The ideal state is a ladder where each rung raises the cost of bypassing, without the tool pretending it can flip repo settings itself:

| Rung | Mechanism | Bypass cost | Status |
|---|---|---|---|
| 0. Dogfood | This repo's own CI gate blocks on findings (`berrycheck.yml`, no `|| true` swallowing) | None — example only | Live |
| 1. Local hook | `berry-check init --hooks` pre-commit gate on changed files | `--no-verify` | Live |
| 2. Advisory CI | `init --ci` SHA-pinned workflow + SARIF upload to code scanning | Ignore the PR annotation | Live |
| 3. Required check | Branch protection: require status check **"BerryCheck ship gate"** on `main` (Settings → Branches → Add rule; this step is repo-admin-only by design) | Admin override | Documented below |
| 4. Committed policy | `.berrycheck.json` with `failOn`, `strict`, `allowNpx: false` reviewed like code; `--baseline` ratchet so findings can only shrink | PR review of the policy file itself | Live |
| 5. Org platform | Internal registry pinned install (`npm i -D berry-check@x.y.z`), CI image/container with adapters preinstalled, reusable workflow, Renovate-pin bumps | Leaving the org template | Roadmap |

**Ideal path to v0.5+:** (1) ship a reusable GitHub Action (`action.yml`) so rung 2→3 is a 5-line adoption; (2) publish a container image with pinned adapter binaries for air-gapped estates (the `npm ci --omit=dev` + `--offline` path in README is today's answer); (3) migrate npm publish from `NPM_TOKEN` to Trusted Publishing/OIDC + `--provenance` (§7); (4) keep the upstream `optionalDependencies` RFC (§7) as the long-term fix for pinned scanner binaries; (5) agent-facing enforcement: MCP server + `init --agent` templates so coding agents run the gate before proposing a ship, with `--diff` scope keeping the inner loop fast.

**Non-goals:** berry-check will not phone home for adoption telemetry, will not flip branch-protection settings via API token, and will not block releases by itself — enforcement lives in the host repo's platform settings, the tool just makes the check exist, be fast, and be honest when it cannot run (`unverified`, never fake `clean`).
