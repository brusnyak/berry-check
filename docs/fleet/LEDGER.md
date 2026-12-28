# SDD ledger — plan: docs/PI-FLEET.md (berry-check hardening packets P1–P6)

Protocol: Superpowers subagent-driven-development + ECC continuous-agent-loop
+ Anthropic verification-subagent pattern, adapted to external Pi workers
(see docs/PI-FLEET.md). Cleanup rule integrated there (owner rule
2026-12-25): stop what you started, one mktemp dir per packet, trash
never rm -r, report removed/remains, ticket-log at close-out.

## Rulings
- Ruling: standalone `fleet-lead` skill fork dropped — skill_mgr similarity
  gate (0.38 ≥ 0.35 vs `orchestration`) unregistered it; protocol lives in
  docs/PI-FLEET.md instead of a competing skill — cost if wrong: discoverability.
- Ruling: Pi implementers run in parallel across packets (SDD's in-session
  serial rule relaxed) — justified by one-worktree-per-packet isolation +
  disjoint file ownership; lead landing stays serial (merge queue).
- Ruling: per-task blackbox reviewer required from P4-verify onward;
  P2 landed lead-only (diff review + gate re-run) before adoption —
  retro-verified by the same protocol at final whole-branch review.

## Completions
- Task P2: complete (commits e06c6e4..1c76f2b, lead-reviewed, gate 2 passed + lint clean)
- Task P4: complete (commits 553023a..90b6466, lead-reviewed, merged gate 5 passed + lint clean)
- Task P4 review: clean (verifier pkt4v ctx_3901908caee9 NIM_6 — Spec PASS, Quality PASS; 5/5 tests + lint run by verifier, own negative probe public/+vite.config.ts=true and dash-less run: lines not harvested; Minors parked: weak positioning assertion tests/overview-marketing.test.ts:66, safeExec git stderr noise pre-existing; verifier dist regen restored, worktree left clean)

- Task P5: implemented (commit 5cfa115 on brusnyak/pkt5, base 1c76f2b; lead gate re-run adapter-pins+auto-run 13 passed, lint clean; worker dist/ excluded) — blackbox verification pkt5v ctx_07b922f862bb (NIM_6) dispatched; landing blocked on verdict. Lead-noted open questions for verifier: fallbackCommands pipx specs and installCommand @latest strings.

- Ruling (2026-12-28 reboot incident): machine rebooted (uptime 8 min, load avg 24/45/25 on 8 cores) killing P1/P3/P5-verifier terminals simultaneously; P1 restart dispatch ctx_217f839b09aa abandoned in overload. Partial work preserved (pkt1 cli.ts+test, pkt3 formatters/types+test, pkt5v read-only clean). Load gate + enforced cleanup added to PI-FLEET. Relaunches HELD until 1-min load <16 and falling, then staggered one at a time. Cleanup applied: pkt2/pkt4/pkt4v worktrees+branches removed (landed as 1c76f2b/90b6466); remains = pkt1, pkt3, pkt5, pkt5v worktrees.

- Ruling (enforcement): load/cleanup rules are code now — scripts/fleet-gate.sh (refuses: proven HOLD at uptime 9m, GO path tested), fleet-launch.sh (only launch path: gate → key lock → terminal), fleet-release.sh (refuses while key live). LiteLLM gateway DOWN at adoption time (load.py blind to direct-Pi); key collision via argv sha256 fingerprint + locks. Relaunches resume staggered under gate once uptime ≥15m.

- Enforcement proven live: gate refused 10× during settling (uptime<15m, one load spike 17.18), opened at 15m/load 8.0; wrapper double-count bug found+fixed (count comm=pi only). Relaunched under gate+locks: P1 ctx_f4f3aa8c6f83 (NIM_1), P3 ctx_5617fcaba9cb (NIM_3), resume briefs verified via worker-read. pkt5v HELD by writer-cap gate until a slot frees.

- Task P3: implemented (commit a61273a on brusnyak/pkt3, base 1c76f2b; lead gate re-run agent+config 3 passed, lint clean; predecessor dist/ excluded) — blackbox verification pkt3v ctx_19e96961b363 (NIM_6 lock) dispatched; landing blocked on verdict. NIM_3 released after closing settled P3 terminal (release correctly refused while pi live).

- Task P1: implemented (commit 9615943 on brusnyak/pkt1, base e06c6e4; lead gate re-run cli-routing 33 passed, lint clean; dist not rebuilt by worker) — blackbox verification pkt1v ctx_f794db3875d6 (NIM_3 lock) dispatched; landing blocked on verdict. NIM_1 released (settled terminal closed first).

- Ruling (terminal close): after worker_done, check worker-read for follow-up activity BEFORE closing the terminal — a queued coordinator send arrives as a follow-up task on the settled worker; closing killed P1's follow-up audit (escalation ctx_0ca4b37ac710, superseded by pkt1v verifier, no work lost: 9615943 intact).

- Task P3: complete (commits 1c76f2b..e73cb4f via cherry-pick a61273a; verifier Spec PASS + Quality PASS, no findings; merged-tree gate agent+config+marketing 6 passed, lint clean). Cleanup: pkt3/pkt3v worktrees+branches removed, NIM_6 released then re-acquired by pkt5v.
- Task P5-verifier relaunched: ctx_e520a943ba3a (NIM_6 lock, pkt5v, review package regenerated post-reboot) — previous verifier died in reboot incident.

- Task P1 review: FAIL (verifier ctx_f794db3875d6 — Spec FAIL, Quality FAIL; bare --baseline false-green: hasGateFlags checks writeBaselinePath only, src/cli.ts:377-388; probes b/c/d conformed). Fix loop round 1: new task_0405dcfee921 dispatch ctx_c90b6ee1579a (pkt1, NIM_1 lock) — add baselinePath to hasGateFlags + routing test case. Re-review by fresh verifier after fix diff. NIM_3 released (pkt1v terminal closed after verdict).
- Task P1 fix round 1: implemented (commit 0e1e004 on brusnyak/pkt1; lead gate re-run cli-routing 35 passed, lint clean) — scoped re-review pkt1v ctx_bc0be0cc0c2e (NIM_3 lock, worktree ff'd to 0e1e004) dispatched; landing blocked on verdict. NIM_1 released (fix terminal closed after no-follow-up check).
- Task P1: complete (commits e9542af..8d5c637 via cherry-picks 9615943+0e1e004; re-review Spec PASS + Quality PASS; merged-tree gate cli-routing+overview suites 41 passed, lint clean). Cleanup: pkt1/pkt1v worktrees+branches removed, NIM_3 released (verifier terminal closed after idle check).
- Task P5 review: FAIL (verifier ctx_e520a943ba3a — npxCommand pins + osv sha256 PASS, versions spot-verified upstream; Spec FAIL: fallbackCommands pipx/uvx specs at catalog.ts:45,63,182,267,285,319,354 unpinned + test misses pipx/fallbackCommands. Quality PASS otherwise.) Fix loop round 1: task_c8c36bfcd896 dispatch ctx_8071557fdde4 (pkt5, NIM_5 lock) — pin fallbackCommands in verified runner syntax + extend test. NIM_6 released (verifier terminal closed after no-follow-up-activity check).
- Task P5 fix round 1: implemented (commit 2b85c26 on brusnyak/pkt5; lead gate re-run adapter-pins+auto-run 13 passed, lint clean; mcp-scan@0.4.3 kept distinct from snyk-agent-scan@0.7.5 per PyPI) — scoped re-review pkt5v ctx_0aee2036a276 (NIM_6 lock, worktree ff'd to 2b85c26) dispatched; landing blocked on verdict. NIM_5 released (fix terminal closed after no-follow-up check).
- Task P5: complete (commits 5f72fd6..0164462 via cherry-picks 5cfa115+2b85c26; re-review Spec PASS + Quality PASS — 30/30 specs pinned, isFloating flags pipx/uvx/npx/go floating forms, mcp-scan@0.4.3 on PyPI, pipx pin syntax smoke exit 0; merged-tree gate 6 files/54 passed, lint clean). Cleanup: pkt5/pkt5v worktrees+branches removed, NIM_6+NIM_5 released.
- Task P6 (docs sync) dispatched: task_5558551fdaee ctx_a5b8193307c4 (pkt6, NIM_7 lock) against landed flag-aware CLI.
- Task P6: complete (commits 6fcc463..848865b via cherry-pick bb76a47; verifier Spec PASS + Quality PASS; parked Minor: --offline not fully fail-closed — Tier-3 fallback ignores offline without --no-allow-npx, pre-existing). Cleanup: pkt6/pkt6v removed, NIM_7+NIM_1 released.
- Lead dist rebuild: 607052a (npm run build; probes: bare overview exit0, --strict NO-GO exit1, agent schema JSON, sarif exit1).
- Final whole-branch review dispatched: task_28248375f348 ctx_441784db7d97 (pktF, NIM_2 lock) at 607052a.
- Final review verdict: Spec PASS + Quality PASS (all AUDIT-REPRO rows fixed; own probes incl foreign-cwd version 0.3.0). One Important: --offline not fail-closed (registry allowFallback ignores offline; Tier-3 downloads still run). Fix wave (lead): fallbackAllowed() helper in runner.ts used at all 6 sites — commit 3668c16 (+dist), lead gate 6 files/57 passed, lint clean. Scoped re-review follow-up ctx_a84ee515f785 dispatched to same verifier.
- Task FINAL: complete (re-review Spec PASS + Quality PASS on 3668c16; lead final gate 6 files/57 passed + lint clean + built-CLI probes bare=0/strict+sarif=1/agent=schema). Close-out cleanup executed: all fleet terminals closed, NIM_1-7 locks released/trashed, all packet worktrees+branches removed, session temp specs/packages trashed, cleanup script = 0 stale/no idle agents, ticket T-20261228-05 done. Branch NOT pushed (owner decides push/tag/publish + optional notch bridge).
- Task P6: implemented (commit bb76a47 on brusnyak/pkt6; lead spot-check claims vs hasGateFlags/forceScan + diff --check clean) — blackbox verification pkt6v ctx_b858a10a0e75 (NIM_1 lock) dispatched; landing blocked on verdict. NIM_7 released (settled terminal closed after no-follow-up check).

- Ship-prep 0.4.0 (lead, 2026-12-28): suite 188/188 green (fixed keep-going recursion via --no-battery; compare-tool explicit scan + adapter-skip mirroring + ruff S,B,ASYNC; auth TLS regex word boundary + regression test; self-config ignores own rule/fixture files; probe version from shared version.ts). CHANGELOG added, version 0.4.0 + dist rebuilt, npm pack dry-run 36 files incl CHANGELOG. Probes: bare overview exit0, strict exit1, agent schema berrycheck/overview/1, SARIF 2.1.0, foreign ShipCheck overview0/scan1(117), probe --checkly no-key exit1 unverified. Branch NOT pushed; owner-gated push/merge/tag v0.4.0/publish remains.
- P1-verify pkt1v ctx_f794db3875d6 (NIM_3) · P5-verify pkt5v ctx_e520a943ba3a (NIM_6)
- Queued: P6 docs (NIM_7 after verifier), final whole-branch review, dist rebuild, cleanup close-out.
