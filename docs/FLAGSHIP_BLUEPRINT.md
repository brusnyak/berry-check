# BerryCheck — Flagship Blueprint & Comprehensive Future Architecture

**Document Version:** 1.1.0  
**Status:** Approved Architectural Vision & Anti-Bloat Specification  
**Target Ecosystem:** Startups, AI Agents, Algorithmic Trading, Multimedia, Game Dev & Cloud Platforms  

---

## 1. Executive Vision: The Deterministic Ship & Plan Gate

Modern software development has fundamentally shifted. Code, database schemas, and architectures are increasingly drafted, refactored, and assembled by autonomous AI agents, multi-LLM teams, and fast-moving startup engineers.

However, this velocity has created a severe, systemic bottleneck: **The Adversarial LLM Ping-Pong Problem**.

```text
[Human / Agent A] ──> Drafts Architecture / Feature Plan
                                 │
                                 ▼
[Agent B (Reviewer)] ──> "Incomplete! You missed Stripe idempotency, RLS, and rate limits."
                                 │
                                 ▼
[Agent A / Agent C]  ──> "Updated. But now you overengineered the queue and missed DoW token caps."
                                 │
                                 ▼
                    (Endless cycles, subjective hallucinations, zero deterministic truth)
```

When teams use multiple LLM sessions or agents (Claude, Gemini, Cursor, Devin, OpenAI) to plan or review features, each session invents its own subjective rubric based on latent training biases. None of them are grounded in the actual repository manifests, database schemas, foreign-key trees, or runtime constraints.

### The BerryCheck Solution

BerryCheck is designed to be the **authoritative, deterministic ground-truth layer** across the entire software development lifecycle:

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│ 1. PRE-FLIGHT SPEC / PLAN GATE (`berry-check plan <spec.md>`)               │
│    Reads repository capability graph + proposed plan.                       │
│    Emits a zero-ambiguity Machine-Readable Invariant Contract.              │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 2. AGENT / ENGINEER IMPLEMENTATION (`berry-check mcp`)                      │
│    Coding agents query BerryCheck as a local oracle to satisfy invariants.  │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 3. DETERMINISTIC SHIP GATE (`berry-check scan --fail-on high`)              │
│    Proves code conformance with static AST proofs & external adapters.      │
│    Produces binary verdict: GO (exit 0) or NO-GO (exit 1).                  │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Anti-Bloat Governance: The Self-Audit & Anti-Overengineering Constitution

A frequent failure mode of software tools is **feature creep**: attempting to be an all-in-one linter, test runner, security suite, compiler, and deployment manager. When tools attempt to hardcode native analyzers for every conceivable niche (e.g., custom Three.js memory checks, FFmpeg video parsers, cryptocurrency order checkers, and social media character counters directly into a single CLI binary), they inevitably:
1. **Balloon in bundle size and install latency** (a 250 KB tool becomes a 60 MB heavyweight).
2. **Produce high rates of brittle false positives** due to idiosyncratic framework updates and domain variations.
3. **Become maintenance nightmares** that drift out of sync with upstream libraries.
4. **Duplicate existing linters and compilers** (like ESLint, Ruff, Mypy, Clippy) that already handle local syntax checking.

### The 4-Question Admission Filter (The Invariant Gatekeeper)

Before *any* new rule, check, or feature is admitted into BerryCheck, it must strictly pass all 4 gates of the **Invariant Admission Filter**:

```text
                              [Proposed Check / Feature]
                                          │
                                          ▼
     ┌─────────────────────────────────────────────────────────────────────────┐
     │ 1. THE EXISTENTIAL BOUNDARY TEST                                        │
     │    Does failure cross an external boundary (money, secret, network,     │
     │    database tenancy, or budget) causing immediate catastrophic loss?    │
     └────────────────────────────────────┬────────────────────────────────────┘
                                          │ Yes (No ──> REJECT to ESLint/Ruff)
                                          ▼
     ┌─────────────────────────────────────────────────────────────────────────┐
     │ 2. THE ZERO-REINVENTION TEST                                            │
     │    Does an active, industry-standard OSS engine already do this?        │
     └────────────────────────────────────┬────────────────────────────────────┘
                                          │ No (Yes ──> WRAP as Tier 2 Adapter)
                                          ▼
     ┌─────────────────────────────────────────────────────────────────────────┐
     │ 3. THE FALSE-POSITIVE BOUND TEST                                        │
     │    Can this be verified statically with <2% false positives in <5ms     │
     │    without executing user code or requiring network connectivity?       │
     └────────────────────────────────────┬────────────────────────────────────┘
                                          │ Yes (No ──> DEFER to runtime/tests)
                                          ▼
     ┌─────────────────────────────────────────────────────────────────────────┐
     │ 4. THE POPULATION THRESHOLD TEST                                        │
     │    Does this boundary apply to >30% of all software repositories?       │
     └───────────────────┬─────────────────────────────────┬───────────────────┘
                         │ Yes                             │ No
                         ▼                                 ▼
             [TIER 1: CORE INVARIANT]          [TIER 3: PLUGGABLE PRESET]
             (Built-in, <1MB core)             (`@berrycheck/preset-*`)
```

1. **The Existential Boundary Test:** BerryCheck is **not** a style checker or syntax linter. It does not check variable naming, indentation, or loop formatting. It strictly verifies **system boundaries** where failure causes existential damage: financial loss, security compromise, legal liability, runaway cloud billing, or silent data corruption.
2. **The Zero-Reinvention Test:** Never write a secret scanner when Gitleaks exists; never write a Python linter when Ruff exists; never write a container vulnerability scanner when Trivy exists. BerryCheck orchestrates them via process-isolated adapters, normalizes their outputs, and eliminates tool overlap.
3. **The False-Positive Bound Test:** Any rule that produces frequent false positives erodes developer trust and causes developers to run `--no-verify`. Every BerryCheck native rule must be an airtight static AST proof.
4. **The Population Threshold Test:** If a check is domain-specific (e.g., Three.js WebGL disposal, PyTorch gradient clipping, CCXT crypto exchange rate limits), it **must never be bundled into the core CLI binary**. It lives as a decoupled, opt-in preset package.

---

### The Three-Tier Architecture

To guarantee sub-millisecond execution (<50ms), a minimal core footprint (<1MB), and zero drift, BerryCheck separates all capabilities into three strict tiers:

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│ TIER 1: CORE BOUNDARY INVARIANTS (Built-in, Zero Runtime Dependencies)      │
│   • Universal boundary surfaces: Billing, AI Cost/DoW, MCP Host, Auth/RLS.  │
│   • Pure AST & Manifest verification. Execution time: < 20ms.               │
│   • Zero network calls, zero subshells. Bundled in `dist/index.js`.         │
├─────────────────────────────────────────────────────────────────────────────┤
│ TIER 2: ADAPTER ORCHESTRATION (Process-Isolated, Zero Reinvention)          │
│   • 18 integrated standard CLI adapters (gitleaks, ruff, trivy, osv, etc.). │
│   • Executed via safe `execFile` (no shell interpolation) with timeouts.    │
│   • Normalized into 9 standard categories with honest scoring.              │
├─────────────────────────────────────────────────────────────────────────────┤
│ TIER 3: PLUGGABLE INVARIANT PRESETS (Opt-in Domain Rulesets)                │
│   • Specialized niches (Quant Trading, 3D Games, Media Pipelines, ML).      │
│   • Opt-in via `.berrycheck.json` (`extends: ["@berrycheck/preset-trading"]`) │
│   • Keeps core CLI 100% bloat-free for 99% of general web and cloud apps.   │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

### Automatic Surface Discovery: Why Presets Cannot Be Silently Ignored

A common concern with "opt-in" architectures is **silent neglect**: if a project fits a specific domain (e.g., an algorithmic trading bot importing `ccxt`, or a 3D simulation importing `three`), an autonomous agent or busy developer might never manually configure the preset, causing critical bugs to slip through unnoticed.

BerryCheck eliminates silent neglect through **Automatic Surface Inference & The Zero-Silence Guarantee**:

1. **Manifest & Code-Level Signal Extraction:**
   The capability graph (`src/context.ts`) continuously inspects dependencies, manifests, and import statements across all source files. If a project imports `ccxt`, `alpaca`, `three`, `@react-three/fiber`, `torch`, or `fluent-ffmpeg`, BerryCheck **automatically tags the surface as active** (e.g., `surface: trading { active: true, evidence: ["dependency:ccxt"] }`).
2. **Auto-Triggering via Universal Runners:**
   Because BerryCheck enables dynamic fallback execution by default (`allowNpx: true`), when an active domain surface is detected, the CLI can dynamically resolve and run the lightweight preset checks on the fly—requiring **zero manual configuration** in `.berrycheck.json`.
3. **The Honest Gate & Strict Enforcement:**
   If an active surface is detected but its checks could not run (for instance, in an `--offline` environment without the preset installed), BerryCheck **never outputs a false clean status**. Instead:
   - The category is explicitly reported in the terminal as:
     `○ trading: detected via ccxt — 0 checks run (unverified)`
   - An `unverifiedCheck` is emitted in the report.
   - Under `--strict` mode (standard in CI/CD), any unassessed active surface triggers a non-zero exit (`CONDITIONAL GO` → exit code `1`).
   Neither an autonomous agent nor a CI pipeline can silently bypass domain verification when the codebase demonstrates active usage.
4. **Pre-Flight Plan Contract Injection:**
   When running `npx berry-check plan <spec.md>`, the spec analyzer detects domain intent from the feature proposal itself and automatically binds the required domain invariants into `.berrycheck/plan-contract.json` before the agent writes a single line of code.

---

### Why There Is Truly No Single Tool for This

Developers frequently ask: *"Can't I just chain ESLint, Snyk, and Promptfoo together?"*

| Tool Category | What It Does Well | What It Completely Misses |
| :--- | :--- | :--- |
| **Linters (ESLint, Biome, Ruff)** | Local syntax conventions, unused variables, formatting. | **Cross-file boundary ordering:** Misses Stripe raw-body middleware order, missing webhook idempotency locks, or DB tenant isolation. |
| **SCA / CVE Scanners (Snyk, Trivy, OSV)** | Known vulnerabilities in third-party dependencies. | **Business & API Logic:** Completely blind to unthrottled LLM endpoints, infinite agent while-loops, or client-trusted pricing. |
| **General SAST (Semgrep, SonarQube)** | Broad regex/AST pattern matching across source code. | **Domain Invariants:** Emits thousands of noisy alerts but lacks understanding of real runtime readiness contracts and honest category scoring. |
| **LLM PR Reviewers (CodeRabbit, Copilot PR)** | Natural language conversational code suggestions. | **Zero Determinism:** Non-deterministic, hallucinate rules, contradict earlier sessions, and cannot guarantee that an invariant was mathematically proven. |
| **BerryCheck** | **The Meta-Governance Orchestrator:** Unifies adapters, enforces business boundary invariants, and provides the single machine-readable ship gate. | Does not duplicate syntax linting or code formatting. |

---

## 3. Mathematical Elimination of LLM Ping-Pong

### The Root Cause: Unbounded Conversational Divergence

Why does passing plans and code between LLM sessions create infinite debate?

In natural-language evaluation, an LLM operates over an unconstrained action and token space $\mathcal{S}$. When prompting Agent B to *"Review this plan for omissions or weaknesses"*, the conditioning induces a sampling distribution over critique tokens $\mathcal{C}$:
$$P(\text{critique} \mid \text{prompt}) \gg P(\text{approval} \mid \text{prompt})$$

Because the model is rewarded for finding critique tokens, Agent B will generate critiques even on a flawless plan. When Agent A patches the plan to satisfy Agent B, Agent A introduces new surface area $\Delta \mathcal{S}$. Agent C (or Agent B in the next turn) then samples critiques over $\Delta \mathcal{S}$.

Mathematically, this represents a **Markov chain without an absorbing state**:
$$\lim_{t \to \infty} P(\text{Consensus at step } t) = 0$$

The agents oscillate indefinitely, burning time, API tokens, and engineering focus.

---

### The BerryCheck Formal Halting Proof

BerryCheck converts subjective evaluation into a **Deterministic Boolean Invariant Satisfiability Problem**:

1. **Invariant Extraction:** Given a specification $\mathcal{P}$ and repository capability graph $\mathcal{G}$, BerryCheck computes a finite, closed set of invariants:
   $$\mathcal{I}(\mathcal{P}, \mathcal{G}) = \{ i_1, i_2, \dots, i_k \}$$
   where each invariant $i_j$ is a computable boolean predicate:
   $$i_j: \text{AST}(\text{codebase}) \to \{0, 1\}$$

2. **The Halting Condition (Absorbing State):**
   The Ship Gate is defined as:
   $$\text{Gate}(\mathcal{I}) = \bigwedge_{j=1}^k i_j$$
   - If $\text{Gate}(\mathcal{I}) = 1$, the gate returns exit code `0` (`GO`).
   - The state transition terminates. The process reaches an absorbing barrier.

3. **Complexity Reduction:**
   Instead of an open-ended natural language debate with infinite complexity $O(\infty)$, the verification complexity collapses to:
   $$O(k) \approx O(1)$$
   where $k$ is the small, finite number of detected boundary invariants (typically $k \le 12$).

4. **Eliminating the Reviewer LLM:**
   The human engineer or autonomous agent no longer asks a second LLM for its opinion. The agent asks:
   *"Does the implementation satisfy `.berrycheck/plan-contract.json`?"*
   BerryCheck computes the answer with static certainty in $< 50\text{ ms}$.

---

## 4. Analysis of BerryCheck's Current Foundation

BerryCheck v0.1.5 already provides the core 4-layer engine:

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│ Layer 4: Bounded Audit Pack & Review (`src/auditPack.ts`)                   │
│   • 48 KB capped offline bundle (.berrycheck/audit-pack.json + .md)         │
│   • One-hop import resolution, diff hunks, targeted rubrics                 │
│   • Optional Gemini review (`--ai-review`) with zero data storage           │
├─────────────────────────────────────────────────────────────────────────────┤
│ Layer 3: Deduplication & Honest Scoring (`src/dedup.ts`, `src/gate.ts`)     │
│   • Key: (normalizedPath, lineBucket, findingClass)                         │
│   • 9 Standard Categories: clean | findings N | not assessed | n/a          │
│   • Zero invented numbers; pure deterministic exit codes (0 / 1 / 2)        │
├─────────────────────────────────────────────────────────────────────────────┤
│ Layer 2: External Adapter Orchestrator (`src/adapters/`)                    │
│   • 18 integrated adapters + 4 candidates executed via safe `execFile`      │
│   • Tier 1: Local binaries (PATH / node_modules / venv)                     │
│   • Tier 2: SHA-256-verified on-demand binary cache (gitleaks, ruff, etc.)  │
│   • Tier 3: Zero-binary native OSV.dev querybatch lockfile CVE scanner      │
│   • Tier 4: Universal fallback runners (`npx`, `uvx`, `go run`)             │
├─────────────────────────────────────────────────────────────────────────────┤
│ Layer 1: Context & Capability Graph (`src/context.ts`)                      │
│   • Full repo walk or git diff scoping (`--diff`)                           │
│   • Manifest parsing (package.json, pyproject, go.mod, .mcp.json)           │
│   • Inferred active surfaces (billing, aiLlm, mcp, authDb, publicWeb, etc.) │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 5. Niche Specialization Matrix: Tier Classification

To ensure BerryCheck stays razor-sharp and never bloats, each niche capability is categorized into its appropriate tier. **Tier 1** rules are built into core. **Tier 2** rules are orchestrated external CLIs. **Tier 3** rules exist strictly as opt-in presets.

---

### A. Algorithmic Trading, DeFi & Quantitative Systems

In financial engineering, a single floating-point rounding error, unthrottled API burst, or missing kill-switch can liquidate an entire portfolio in seconds.

| Check / Invariant | Tier Classification | Implementation Mechanism |
| :--- | :--- | :--- |
| **Client-side pricing tampering** | **Tier 1 (Core)** | `berry:billing-client-trusted-price` (AST check on route handlers) |
| **Floating-point currency math** | **Tier 3 (Preset: `trading`)** | AST visitor detecting `+ - * /` on currency identifiers |
| **Missing automated kill-switch** | **Tier 3 (Preset: `trading`)** | AST rule requiring circuit-breaker condition in order loops |
| **DeFi Smart Contract flaws** | **Tier 2 (Adapter)** | Orchestrates **Slither** / **Mythril** via clean subprocess |
| **Exchange API schema validation**| **Tier 2 (Adapter)** | CCXT unified contract runner |

---

### B. Autonomous AI Agents, Tool-Calling & Multi-Agent Swarms

Agentic systems introduce dynamic vulnerabilities where models interact with external APIs, databases, and filesystem tooling.

| Check / Invariant | Tier Classification | Implementation Mechanism |
| :--- | :--- | :--- |
| **Unbounded agent execution loop** | **Tier 1 (Core)** | `berry:ai-unbounded-agent-loop` (verifies loop counter/timeout) |
| **Unsafe output sink (`eval`/`exec`)**| **Tier 1 (Core)** | `berry:ai-unsafe-output-sink` (sinks fed by model output) |
| **MCP stdio JSON-RPC pollution** | **Tier 1 (Core)** | `berry:mcp-stdio-stdout-pollution` (flags raw stdout prints) |
| **Unauthenticated MCP SSE bind** | **Tier 1 (Core)** | `berry:mcp-unauthenticated-bind` (flags 0.0.0.0 without auth) |
| **MCP Manifest security flags** | **Tier 1 (Core)** | `berry:mcp-env-secret-flag` (checks `isSecret: true`) |
| **Prompt injection red-teaming** | **Tier 2 (Adapter)** | Orchestrates **promptfoo** / **garak** during `--exec` scans |
| **Tool manifest poisoned schemas** | **Tier 2 (Adapter)** | Orchestrates **mcp-scan** (Invariant Labs) |

---

### C. LLM Training, Fine-Tuning & Quantization Pipelines

Training pipelines represent immense compute investments. Failures that emerge late in training cause catastrophic loss of GPU budgets.

| Check / Invariant | Tier Classification | Implementation Mechanism |
| :--- | :--- | :--- |
| **Non-atomic model checkpoints** | **Tier 3 (Preset: `ml`)** | AST check requiring atomic file rename pattern on `torch.save` |
| **Missing gradient clipping** | **Tier 3 (Preset: `ml`)** | Verifies `clip_grad_norm_` presence before optimizer step |
| **Training dataset contamination**| **Tier 2 (Adapter)** | Orchestrates **Cleanlab** dataset validator |
| **Model card / license conflict**| **Tier 2 (Adapter)** | Hugging Face Hub CLI metadata checker |

---

### D. Game Development & Interactive 2D/3D Systems

Web and native games require strict real-time performance and memory hygiene to avoid crashing browser tabs or mobile devices.

| Check / Invariant | Tier Classification | Implementation Mechanism |
| :--- | :--- | :--- |
| **Three.js GPU memory leaks** | **Tier 3 (Preset: `games`)** | AST check verifying `.dispose()` in component unmounts |
| **glTF/GLB asset corruption** | **Tier 2 (Adapter)** | Orchestrates official Khronos **glTF-Validator** CLI |
| **Texture dimension bombs** | **Tier 3 (Preset: `games`)** | File asset scanner checking power-of-two and GPU formats |
| **Multiplayer client-trust state**| **Tier 3 (Preset: `games`)** | Flags server state updates from unvalidated client coordinates |

---

### E. Video Generation, Audio & Multimedia Pipelines

Multimedia processing involves intensive CPU/GPU pipelines and complex subprocess invocations (e.g., FFmpeg).

| Check / Invariant | Tier Classification | Implementation Mechanism |
| :--- | :--- | :--- |
| **FFmpeg shell injection** | **Tier 1 (Core)** | `berry:ops-shell-injection` (enforces `execFile` parameter arrays) |
| **Unbounded transcode timeouts** | **Tier 3 (Preset: `media`)** | AST check enforcing max duration / kill timers on transcode jobs |
| **Uncleaned temp file leaks** | **Tier 3 (Preset: `media`)** | AST check verifying temp file creation inside `try/finally` blocks |
| **Media container integrity** | **Tier 2 (Adapter)** | Orchestrates **mediainfo** / **ffprobe** CLI |

---

### F. Automated Content Posting & Social Distribution

Automated social and marketing engines operate under strict third-party platform policies and rate limits.

| Check / Invariant | Tier Classification | Implementation Mechanism |
| :--- | :--- | :--- |
| **Hardcoded localhost URLs** | **Tier 1 (Core)** | `berry:ops-hardcoded-localhost-url` (flags localhost in OAuth/webhooks) |
| **Duplicate post replay** | **Tier 3 (Preset: `social`)**| Checks for client deduplication idempotency keys |
| **Unhandled OAuth token refresh**| **Tier 3 (Preset: `social`)**| Enforces `401 Unauthorized` token refresh handling |

---

## 6. The "Pre-Flight Plan Gate" Engine (`berry-check plan`)

The core architectural innovation that eliminates **Adversarial LLM Ping-Pong** is the **Machine-Readable Invariant Contract**.

### The Flow

```bash
npx berry-check plan docs/feature-spec.md
```

```text
  BERRYCHECK PLAN GATE — Spec Analysis
  ────────────────────────────────────────────────────────────────────────────
  Analyzed: docs/feature-spec.md
  Detected Plan Surfaces: billing, aiLlm, authDb
  Repository Capability Graph: express, postgres, prisma, @google/genai

  INVARIANT CONTRACT REQUIRED FOR SHIP:
  ────────────────────────────────────────────────────────────────────────────
  [Billing & Revenue Integrity]
    ✓ Rule: berry:billing-rawbody-order
      Must register raw-body webhook handler before express.json().
    ✓ Rule: berry:billing-missing-idempotency
      Must store event.id in unique database constraint before executing credit.
    ✓ Rule: berry:billing-incomplete-lifecycle
      Must handle customer.subscription.deleted to revoke access.

  [AI Cost & Agent Safety]
    ✓ Rule: berry:ai-unbounded-tokens
      Must pass max_output_tokens in all ai.interactions.create calls.
    ✓ Rule: berry:ai-route-no-ratelimit
      Must apply rate limiter middleware on new route /api/generate.

  [Database & Data Safety]
    ✓ Rule: berry:db-missing-rls
      New table "GenerationAudit" must declare ENABLE ROW LEVEL SECURITY.

  Deterministic Contract written to: .berrycheck/plan-contract.json
```

---

### Machine-Readable Schema: `.berrycheck/plan-contract.json`

The emitted contract is a rigid, unambiguous JSON file that both human engineers and AI coding agents can consume:

```json
{
  "$schema": "https://raw.githubusercontent.com/brusnyak/berry-check/main/schemas/plan-contract.v1.json",
  "version": "1.0.0",
  "specFile": "docs/feature-spec.md",
  "specHash": "sha256-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "generatedAt": "2026-12-16T19:40:00Z",
  "invariants": [
    {
      "id": "berry:billing-rawbody-order",
      "surface": "billing",
      "severity": "high",
      "assertion": "Webhook raw-body middleware must precede express.json() in route registration order",
      "targetFiles": ["src/server.ts", "src/routes/billing.ts"],
      "verifier": "ast:middleware-order"
    },
    {
      "id": "berry:billing-missing-idempotency",
      "surface": "billing",
      "severity": "high",
      "assertion": "Webhook handler must record event.id before executing financial mutations",
      "targetFiles": ["src/routes/billing.ts"],
      "verifier": "ast:idempotency-check"
    },
    {
      "id": "berry:ai-unbounded-tokens",
      "surface": "aiLlm",
      "severity": "medium",
      "assertion": "Model generation calls must specify max_output_tokens or max_tokens",
      "targetFiles": ["src/services/ai.ts"],
      "verifier": "ast:call-argument"
    },
    {
      "id": "berry:db-missing-rls",
      "surface": "authDb",
      "severity": "high",
      "assertion": "New SQL tables containing user_id or tenant_id must declare ENABLE ROW LEVEL SECURITY",
      "targetFiles": ["prisma/schema.prisma", "migrations/*.sql"],
      "verifier": "ast:sql-rls"
    }
  ]
}
```

### How the Agent Uses the Contract

1. **Prompt Injection:** When prompting an agent (Cursor, Devin, Claude Code) to build a feature, pass `.berrycheck/plan-contract.json` into the context.
2. **Deterministic Goal:** The system prompt instructs the agent:
   > *"Your task is to implement the feature specified in `docs/feature-spec.md`. You must satisfy all invariants in `.berrycheck/plan-contract.json`. Before completing your work, run `npx berry-check scan --diff` and ensure exit code 0."*
3. **No Reviewer Debate:** The agent executes code edits, runs the check, fixes any flagged lines, and passes the gate.
4. **Zero Ping-Pong:** The verification is mathematical, fast, and final.

---

## 7. BerryCheck as an MCP (Model Context Protocol) Server

To provide native integration with modern agent environments (Cursor, Windsurf, Claude Code, Gemini CLI, Devin), BerryCheck ships with an integrated Model Context Protocol server.

### Configuration (`.mcp.json`)

```json
{
  "mcpServers": {
    "berrycheck": {
      "command": "npx",
      "args": ["berry-check", "mcp"]
    }
  }
}
```

### Exposed MCP Tools

1. **`berrycheck_inspect_capabilities`**
   - **Input:** `{ "path"?: string }`
   - **Output:** Capability graph, active surfaces, detected frameworks/databases, and available adapters.
   - **Use Case:** Agent queries repository context before generating architecture proposals.

2. **`berrycheck_validate_plan`**
   - **Input:** `{ "specPath": string }` or `{ "planMarkdown": string }`
   - **Output:** Required invariant contract with exact rule IDs and assertion targets.
   - **Use Case:** Agent validates its own drafted plan before touching code files.

3. **`berrycheck_verify_diff`**
   - **Input:** `{ "stagedOnly"?: boolean, "failOn"?: "low" | "medium" | "high" | "critical" }`
   - **Output:** Structured findings with line numbers, code snippets, why explanations, and exact code fix blocks.
   - **Use Case:** Agent verifies modified files in-flight during development loops.

4. **`berrycheck_explain_rule`**
   - **Input:** `{ "ruleId": string }`
   - **Output:** Full rule rationale, threat model, vulnerable code sample, and secure remediation example.
   - **Use Case:** Agent obtains instant, authoritative remediation instructions when fixing a flagged issue.

---

## 8. Implementation Roadmap

### Phase 1: Core AST Precision & CI Hardening (v0.2.0)
- [ ] **TypeScript AST Migration:** Upgrade route parsing in `billing.ts` and `aiLlm.ts` to TypeScript Compiler API AST visitors for 100% syntactic precision.
- [ ] **Official GitHub Action (`brusnyak/berry-check-action`):** Publish automated GitHub Action with native PR annotations and SARIF summary reporting.
- [ ] **Automated Pin Maintenance:** Scheduled CI pipeline validating and updating SHA-256 binary release pins for Gitleaks, Ruff, Opengrep, and Trivy.

### Phase 2: Spec & Plan Invariant Gate (v0.3.0)
- [ ] **`berry-check plan <file>` Command:** Markdown AST parser (`unist`/`remark`) that maps spec intentions against the repo capability graph and writes `.berrycheck/plan-contract.json`.
- [ ] **Contract Conformance Checker:** Diff-time verification confirming that all plan invariants are accounted for in the git diff.

### Phase 3: Pluggable Presets Architecture (v0.4.0)
- [ ] **Decoupled Preset Engine:** Add support for `extends: ["@berrycheck/preset-trading"]` in `.berrycheck.json` without bundling any domain bloat into the core CLI.
- [ ] **Preset: Trading (`@berrycheck/preset-trading`):** Floating-point currency detection, order clamping, and exchange rate-limit validation.
- [ ] **Preset: Games & 3D (`@berrycheck/preset-games`):** Three.js memory leak detection and glTF-Validator adapter integration.
- [ ] **Preset: Media (`@berrycheck/preset-media`):** Transcode duration enforcement and temporary file cleanup verification.

### Phase 4: Autonomous Agent Protocol (v0.5.0)
- [ ] **BerryCheck Native MCP Server (`berry-check mcp`):** Standard JSON-RPC stdio server exposing capability inspection, plan validation, diff verification, and rule explanation.
- [ ] **Agent System Prompt Templates:** Zero-config instructions for Cursor, Claude Code, and Windsurf to anchor agent behavior to BerryCheck ship gates.

---

## 9. Conclusion

By evolving from a static scanner into a **Deterministic Pre-Flight Plan & Ship Gate**, BerryCheck solves the single biggest bottleneck of AI-era engineering: **unanchored LLM hallucination and debate during planning and review.**

With the **4-Question Anti-Bloat Gatekeeper**, a strict **Three-Tier Architecture**, and **mathematically verifiable invariant contracts**, BerryCheck remains sub-millisecond, lightweight, and bloat-free while serving as the authoritative ship standard for modern startups, financial algorithms, autonomous agents, and production systems.
