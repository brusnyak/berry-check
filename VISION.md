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
| **7. Post-Deploy Verification** | **Not built yet** (deferred out of static core) | Separate explicit opt-in `probe` command (`/healthz`/`/readyz`, TLS validity, unsigned webhook rejection test, container restart/OOM check, rollback dry-run) |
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
