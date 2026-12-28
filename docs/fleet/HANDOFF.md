# Fleet handoff — resume playbook (written 2026-12-28 by outgoing lead)

A fresh OpenCode session inherits: repo AGENTS.md (→ read NEXT_STEPS.md),
git history, docs/fleet/{LEDGER,PI-FLEET}.md, .fleet locks + Orca
worktrees on disk. It does NOT inherit live dispatch state or wake
playbooks — run `sh scripts/fleet-status.sh` first; it prints gate
verdict, locks (packet+handle per key), worktrees, live dispatches.

## Live state at handoff (verify with fleet-status.sh, don't trust this)

- Branch `agent/ideal-state-p0` @ `0e673a7` (local only, never pushed).
  Landed: P2 `1c76f2b`, P4 `90b6466` (+PASS review), P3 `e73cb4f` (+PASS review).
- In flight: P1 re-review `pkt1v` ctx_bc0be0cc0c2e (NIM_3 lock,
  term_181c11cd) reviewing fix `0e1e004`; P5 fix round 1 `pkt5`
  ctx_8071557fdde4 (NIM_5 lock, term_8e1de9bb) pinning fallbackCommands.
- Implemented, unlanded: P1 `9615943`+`0e1e004` (brusnyak/pkt1),
  P5 `5cfa115` (brusnyak/pkt5, pre-fix). Queued: P6 docs packet
  (docs/fleet/P6.md, NIM_7), final whole-branch review, dist rebuild.

## Wake playbooks (per worker_done)

Implementer done → (1) diff review in its worktree (packet files only;
exclude dist/ + worker NEXT_STEPS), (2) re-run its Gate yourself,
(3) commit on worker branch, (4) dispatch fresh-key verifier (read-only
worktree at that commit, brief+report+diff-package file, Spec+Quality
verdicts, full suite + negative probe), (5) PASS → merge queue step;
FAIL → fix loop to same worktree (cap 3, then ruling in LEDGER).
Verifier done PASS → cherry-pick to lead branch, re-run gate+lint on
merged tree, ledger line, cleanup terminal+lock+worktree+branch.
Verifier FAIL → fix brief quotes finding verbatim; scoped re-review of
fix diff only. Escalation `exited` → check worktree partial state,
restart in place via fleet-launch + worker-start --task --terminal +
send resume brief (name partial files); `lost` → worker-show first,
check if superseded before restarting anything.

## Commands cheat sheet

- Status: `sh scripts/fleet-status.sh` · gate: `sh scripts/fleet-gate.sh --key NIM_n`
- Launch (ONLY path): `sh scripts/fleet-launch.sh <pkt> <NIM_n> <wt-path> <title>`
  then `orca terminal wait --for tui-idle`, `orca orchestration worker-start
  --environment local --task <id> --terminal <handle> --json`.
  ORCA=/Applications/Orca.app/Contents/Resources/bin/orca (or $ORCA_CLI_COMMAND).
- Release: close terminal first (check worker-read tail for follow-up
  activity!), then `sh scripts/fleet-release.sh NIM_n`.
- Review package: `git diff <base> <head> > <file>` (never paste diffs).
- Cleanup: `git worktree remove` + `git branch -D` after `git cherry`
  shows `-`; temps via `~/.claude/scripts/trash` (never rm -r);
  `~/ai-context/scripts/cleanup` to list leftovers; ticket-log at end.

## Pitfalls learned the hard way

- Machine reboot kills ALL terminals at once — check `uptime` before
  blaming workers; gate refuses launches <15m uptime or load ≥2×cores.
- LiteLLM gateway may be DOWN ⇒ load.py blind to direct-Pi keys; key
  safety = fleet locks + argv sha256 fingerprint in fleet-gate.sh.
- Other sessions' pi processes exist (Nina) — never stop what you didn't start.
- Settled worker + queued send = follow-up task on same terminal;
  closing it mid-work looks like a lost worker. Check tail before close.
- Temp files in session temp vanish on reboot — specs/packages are
  regenerable from docs/fleet/P*.md + git diff; regenerate, don't mourn.
- Workers rebuild dist/ via npm install prepare — always exclude dist
  from worker commits; lead rebuilds once at close-out.

## Close-out checklist (after P6 + final review)

Rebuild dist (`npm run build`), pass full verification, release all key
locks, remove remaining worktrees/branches, trash packet temps, run
cleanup script, `ticket log`, update NEXT_STEPS + LEDGER, commit.
Do NOT push without explicit owner instruction.
