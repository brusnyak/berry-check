# Audit Reproduction — 2026-12-28 (lead, seeded fixtures, live runs)

Every claim below was reproduced by execution (`dist/cli.js` built from the
uncommitted Pi changes on `agent/ideal-state-p0`), not by reading. Fixture
dirs were created under the system temp dir and trashed after.

| # | Claim | Reproduction | Result |
|---|---|---|---|
| A1 | Bare default is overview, exit 0 | fixture A, `node dist/cli.js . --format json` | exit 0, overview keys |
| A2 | Overview version leaks from CWD target pkg | fixture A `package.json` version `9.9.9`, run with cwd=A | reported `version='9.9.9'` (tool is 0.3.0) |
| A3 | Overview ignores `.berrycheck.json` `ignore[]` | A has `ignore:["examples/**"]`, bad JWT in `examples/bad.ts` | overview risks include `examples/bad.ts` |
| A6 | Scan honours the same `ignore[]` (contrast) | `scan . --no-download --offline --format json` on A | no `examples/` findings |
| A4 | Marketing invents a web entrypoint | A is a CLI pkg with an *empty* `public/` dir | `publicEntrypoint: true`, "accessible via browser" |
| A5 | CI steps always empty | A workflow with 2 `run:` steps | `ci.hasCI=true, steps=[]` |
| A7/A8 | Overview `--format agent` is lossy; scan's is structured | both `--format agent` on A | overview agent: no risk paths, no `unverified`; scan agent JSON has `topActions/filesToTouch/nextCommands/unverifiedChecks/valueDigest` |
| B | Gate flags silently swallowed by bare default | `. --diff --strict --fail-on critical`, `. --format sarif`, `. --adapter gitleaks` on this repo | all print overview, **exit 0**; explicit `scan --format sarif` emits real SARIF |
| C | Self-overview risks are tests + detector strings | `overview --format json` on this repo, group risk paths | tests:4, src:6 (`rules.ts` bad-examples, `roast.ts` fixtures, `jsGraph.ts` detector strings) — despite `.berrycheck.json` ignoring `tests/**` and `**/*.test.*` |
| D | Fallback specs float unpinned | regex over `src/adapters/catalog.ts` `npxCommand` values | 21/22 floating: `npx --yes ai-shipcheck`, `uvx ruff`, `go run …@latest`, … |
| D2 | SHA-pinned cache covers only 4 tools | keys of `BINARY_PINS` in `src/adapters/binary-pins.ts` | `gitleaks, ruff, trivy, opengrep` |
| E | Published `npx berry-check` today has no overview | empty dir, `npx --yes berry-check --help` | no `overview` in help (npm `latest` = 0.3.0) |

`npm run lint` clean. Full `npm test` **unverified**: hung >2 min, killed (SIGTERM 143).

## Reconsidered design (owner correction accepted)

The intent — berry-check present at *every* step of dev work — is right;
the defect is one overloaded default, not the overview itself. Berry's
stages (`VISION.md` §2) each get their own cheap entry point:

| Step | Command | Who/when |
|---|---|---|
| Orient (new repo / session start) | `npx berry-check <target>` (no flags) → overview | human + agent kickoff |
| Inner loop (every edit) | `npx berry-check check-files <files> --format agent` | agent, while coding |
| Spec before risky change | `npx berry-check plan|roast <spec.md>` | agent/human |
| Pre-ship / CI gate | any gate flag (`--diff --strict --fail-on …`, `--format sarif`, `--adapter`, `--fix-plan`) → **scan semantics** | CI, hooks |
| Post-deploy | `npx berry-check probe <url> [--checkly]` | staged smoke |

**Decision:** flag-aware default. No flags → overview (owner philosophy,
BRIEF Core 2). Any gate flag → scan. Overview `--format agent` must become
structured JSON carrying risks + an explicit `unverified`/native-only note
(the honesty contract applies to overview too). This keeps "overview from
the get-go" and makes the exit-0 overview unable to masquerade as a passed
gate. Rejected: bare=scan (violates stated philosophy), bare=overview+full
scan (adapter downloads make orient slow; that's what `scan` is for).

**Competitor edge per step:** specialists own single stages (ai-shipcheck,
agents-shipgate, Semgrep/Opengrep, Snyk, Gitleaks/Trivy, promptfoo/garak,
Checkly downstream). Berry wins only where it *reuses* those existing tools
and adds what none of them have: one evidence contract across stages
(dedup, `unverified` never `clean`, agent JSON, MCP tools) plus native
semantic rules (Stripe webhook idempotency/raw-body order, MCP stdio
corruption, LLM denial-of-wallet). Building new parsers/scanners would
forfeit that; the fleet packets below reuse, pin, and route.

Work packets for the fleet: `docs/PI-FLEET.md`.
