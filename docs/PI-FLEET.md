# Pi Fleet — berry-check hardening packets (2026-12-28)

Lead mode (`~/ai-context/rules/delegation.md`): one writer per worktree,
max 2 writers at once, read-only reviewers beside them, lead re-runs every
gate and drives the real CLI. Evidence base: `docs/AUDIT-REPRO-2026-12-28.md`
(all rows reproduced live — workers do not re-litigate them).
**Governing protocol: Superpowers subagent-driven-development + ECC
continuous-agent-loop + Anthropic verification-subagent pattern**, adapted
to external Pi workers (a standalone `fleet-lead` skill fork was rejected
by skill_mgr similarity gate vs `orchestration` — protocol lives here).
Per packet: fresh implementer → **separate blackbox task reviewer**
(fresh key, brief+report+diff-package file, Spec ✅/❌ and Quality ✅/❌
verdicts, full suite + one negative probe) → fix loop capped at 3 rounds
→ ledger line → merge-queue landing (gate re-run on merged tree).
Foundations land first; workers never touch generated files (`dist/`,
lockfiles) or merge; lead regenerates hot files at merge time.
Recovery on repeated failure (ECC): freeze, reduce scope to the failing
unit, replay with explicit acceptance criteria.

## Cleanup (owner rule — integration, applies to every packet)

Per `~/ai-context/rules/cleanup.md`, carried in every worker brief and
checked by the lead at landing and close-out:

1. Whoever starts something ends it in the same task: before reporting
   done, stop your own processes/terminals/workers, remove your
   worktrees/test branches/temp dirs with `~/.claude/scripts/trash`
   (never `rm -r`).
2. Temp files go in ONE `mktemp -d` folder per packet (lead specs and
   review packages included) so removal is one trash operation.
3. Leave running only what the owner asked to keep — named in the report
   with how to stop it. Never stop/delete what you did not start; list
   it and ask.
4. Lead close-out (after final review lands): stop remaining fleet
   workers via Orca, remove packet worktrees + merged branches, trash
   the packet temp dir, run `~/ai-context/scripts/cleanup` (report
   leftovers; `--apply` only for stale agent temp dirs), and log the
   change with `~/.claude/scripts/ticket log`. Every packet report
   lists what was removed and what remains.
5. **Enforcement (added 2026-12-28 after P1/P3/verifier died with the
   machine): a landing is not complete until cleanup ran.** Per packet,
   after merge the lead immediately: confirms the worktree diff is fully
   landed (`git cherry <lead> <branch>` shows `-`), then
   `git worktree remove <path>` + `git branch -D <branch>`, trashes the
   packet's temp files (specs, review packages) with
   `~/.claude/scripts/trash`, and records removed/remains in the ledger.
   Dead terminals from exited workers are closed, not left listed.
   Unmerged worktrees (in-flight packets) are NEVER removed — partial
   work lives there; name them as "remains" in every report until landed.

## Load monitoring (launch gate — added 2026-12-28)

Root cause of the 2026-12-28 triple worker loss: the machine rebooted
(uptime minutes, load avg 24/45 on 8 cores); every terminal host died at
once and a relaunch landed in overload. Monitoring is a gate, not a vibe:

1. **Before every launch wave**, the lead checks and records in the ledger:
   `uptime` (load avg vs `sysctl -n hw.ncpu`), `python3
   ~/ai-context/litellm/load.py --minutes 10` (per-NIM-key calls/rpm/fail;
   skip keys in cooldown), `~/ai-context/scripts/agent-usage` (before/after
   totals), and live worker count (`worker-list`).
2. **Hold conditions — do not launch/restart while any holds:** 1-min load
   > 2× cores; machine uptime < 15 min (post-reboot settling); a key shows
   rising fail rate in load.py; more than **2 writers** already live.
   Stagger relaunches one worker at a time, strongest-idle key first.
3. **While running:** one full build/test suite at a time lead-side;
   workers' context % visible in worker-read — a worker passing ~30%
   context gets a ledger checkpoint and a fresh-session handoff, not
   more pasted history. Simultaneous exits = suspect host (reboot/OOM)
   first: `uptime` + `orca status` before blaming workers.
4. **Recovery (ECC):** freeze launches, preserve partial worktrees
   untouched, relaunch each fallen worker in its own worktree with a
   resume brief naming its partial files (dispatch the brief as the
   first message; verify delivery with one worker-read).

### Enforcement (scripts, not intentions)

- `scripts/fleet-gate.sh [--key NIM_n]` — the checks above as code:
  uptime ≥15m, 1-min load < 2×cores, live berry writers < 2, gateway
  key health via `load.py --json` when up, key-collision fingerprint
  (sha256 of candidate key vs every running pi argv `--api-key`; values
  never printed), local lock check. Exit 1 = HOLD.
- `scripts/fleet-launch.sh <packet> <NIM_n> <worktree> <title>` — the
  ONLY sanctioned launch path: gate → atomic per-key lock in
  `.fleet/locks/` → Orca terminal with the fnox command. Manual
  `terminal create` launches bypass the gate and are a protocol defect.
- `scripts/fleet-release.sh <NIM_n>` — refuses while that key is live in
  any pi process; then trashes the lock. Lead releases at landing +
  close-out cleanup.
- Known blind spot (2026-12-28): LiteLLM gateway down ⇒ `load.py` sees
  no direct-Pi calls; other sessions launching pi with env-injected keys
  (not argv) are invisible to fingerprinting. Mitigated by locks +
  writer counts, not eliminated — another reason for max 2 writers.

## Step 0 — lead only, before any worker

1. Review + commit the current uncommitted base on `agent/ideal-state-p0`
   locally (owner approval; do **not** push). Workers start from a clean
   checkout of that commit.
2. `~/ai-context/scripts/agent-usage` — record usage before and after.
3. One worktree + `agent/pkt-N` branch per packet; packets P1…P6 touch
   disjoint files (matrix below). Run **one build/test suite at a time**.

## Verified launch recipe (smoke-tested 2026-12-28, NIM_1 → `OK`)

Pi's default provider is NVIDIA Nemotron (`~/.pi/agent/settings.json`).
Per-worker key via fnox — never print the key, never commit it:

```bash
fnox exec --only NIM_1 -- sh -c 'pi -p --no-session --provider nvidia --model nvidia/nemotron-3.5-super-vl-120b-a12b --api-key "$NIM_1" "Read @docs/PI-FLEET-P1.md and carry out the packet completely. Stop only PIDs you started; never pkill/killall."'
```

Key assignment: P1→NIM_1, P2→NIM_2, P3→NIM_3, P4→NIM_4, P5→NIM_5, P6→NIM_6,
reviewer→NIM_7 (read-only). Swap the `NIM_n` in both `--only` and `$NIM_n`.
Each packet also lives as a standalone file `docs/fleet/P<N>.md` (<2500
bytes, with its own `Gate:` line) so a worker reads exactly one spec.
Rules for every worker: reproduce-first with a failing test, smallest
complete fix, no new dependencies, no committing, report what did *not*
reproduce. Two failed tries → stop, hand back to lead.

## Packets

| # | Job | May change | Gate (bare command) |
|---|---|---|---|
| P1 | Flag-aware default: bare→overview; any gate flag (`--diff/--strict/--fail-on/--adapter/--category/--exec/--fix-plan/--audit-pack/--baseline`, `--format sarif\|markdown`)→scan; `--format agent\|json` on bare→overview structured (P3 shape). Add `tests/cli-routing.test.ts` first (red), then fix `parseArgs`/dispatch in `src/cli.ts`. Repro rows B, E. | `src/cli.ts`, `tests/cli-routing.test.ts` | `npx vitest run tests/cli-routing.test.ts` |
| P2 | Overview honours target config: `loadConfig(targetDir)` instead of `DEFAULT_CONFIG`; apply `ignore[]`; native-analyzer findings in ignored paths excluded; tool version from the package's own `package.json` resolved relative to the module (not CWD). Repro rows A2, A3, C. | `src/overview/generator.ts`, `src/overview/helpers.ts`, tests | `npx vitest run tests/overview-config.test.ts` |
| P3 | Overview agent format = structured JSON (schema `berrycheck/overview/1`): surfaces+risk evidence (`path:line, ruleId`), `unverified` list (native-only note + what scan would add), `gate: "not-run"` marker. Keep text/JSON formatters. Depends on P2 types. Repro row A7. | `src/overview/formatters.ts`, `src/overview/types.ts`, tests | `npx vitest run tests/overview-agent.test.ts` |
| P4 | Marketing/CI honesty: bare `public/` alone ≠ web entrypoint (require framework entrypoint files); parse workflow step names from YAML lines (`- run:`/`- uses:`) instead of the dead JSON read; positioning tests incl. CLI+public negative case. Repro rows A4, A5. | `src/overview/generator.ts` (marketing/CI block only — after P2 merges), tests | `npx vitest run tests/overview-marketing.test.ts` |
| P5 | Pin every fallback spec in `src/adapters/catalog.ts` (`pkg@x.y.z`, `go run pkg@vX.Y.Z`, `uvx pkg@x.y.z`) from upstream release facts — verify each version exists, never guess; add catalog test asserting zero `@latest`/floating specs; extend `BINARY_PINS` only where an official release asset+sha256 is verifiable (osv-scanner first). Repro rows D, D2. | `src/adapters/catalog.ts`, `src/adapters/binary-pins.ts`, `tests/adapter-pins.test.ts` | `npx vitest run tests/adapter-pins.test.ts` |
| P6 | Docs sync (after P1–P5 merge): README Usage/sample-output, `docs/CLI.md`, `VISION.md:190` one-command wording, `docs/BRIEF.md` hostile-audit section — describe flag-aware contract and stage commands exactly as built. | `README.md`, `docs/CLI.md`, `VISION.md`, `docs/BRIEF.md` | `git diff --check` |

Merge order: P1, P2 → P3 → P4 (shares generator with P2, sequential) ∥ P5 ∥ P6 last.
Then reviewer packet (NIM_7, `--ro`-equivalent: pi with tools read-only is
not a flag — instruct "read-only, edit nothing"): audit merged diff vs
`docs/AUDIT-REPRO-2026-12-28.md` rows A2–D2, file:line findings. Lead then
runs: `npm run lint`, targeted vitest files, `npm run build`,
`node dist/cli.js .` + `--format sarif` flag-routing check, one foreign
repo, and updates `NEXT_STEPS.md` before any commit.
