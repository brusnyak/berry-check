# Shippable wrap-up — prompt + checklist (2026-12-28)

State: **0.4.0 ship prep DONE** (2026-12-28) on `agent/ideal-state-p0`,
**not pushed**; npm `latest` is still 0.3.0 (pre-fleet code). Blockers 1–4
below are resolved (suite 188/188 green, CHANGELOG + 0.4.0 bump + rebuilt
dist, self-scan CONDITIONAL GO exit 0). Only blocker 5 (owner-gated push/
merge/tag/publish) remains. Docs: `docs/ROAST-POST-FLEET.md` (evidence +
ideal), `docs/AGENT-USAGE.md` (agent contract), `docs/fleet/LEDGER.md`
(verdicts).

## Blockers to shippable (resolved 2026-12-28 except #5 owner-gated)

1. **Full suite not green:** 5 pre-existing `compare-tool.test.ts` env
   failures; suite didn't complete clean in 240s. CI runs `npm test` —
   a red suite blocks the publish job's `needs`.
2. **Self-scan NO-GO:** own repo reports 8 blocking auth findings, all
   detector/rule-definition strings. Users will hit the same class on
   security-tool repos; generic repos are fine. Fix via config template
   + string-literal awareness (packet S1 below), or accept + document.
3. **Version/tag:** code is 0.3.0 but published 0.3.0 predates the fleet
   work. Needs a bump (0.4.0 — flag-aware default is a behavior change)
   and a `v*` tag (ci-cd.yml publish job triggers on tags only).
4. **No CHANGELOG.md** — add one section for 0.4.0 summarizing P1–P6.
5. **Branch unpushed:** owner-gated push + merge decision.

Already done: dist rebuilt+committed, docs synced (P6), fleet scripts
in repo, final whole-branch review PASS.

## Next packets after ship (from ROAST-POST-FLEET achievable ideal)

S1 self-hosting FP fix (config template + literal de-noising) ·
S2 marketing→evidence signals (metadata/docs/analytics/meta, file:line) ·
S3 content tier (cspell + markdownlint pinned) ·
S4 shellcheck/hadolint binary pins ·
S5 mypy/deptry/staticcheck pinned adapters ·
S6 opt-in browser probe ring (playwright/lighthouse behind `--exec`) ·
S7 compare-tool suite green/quarantined.
Dream (explicitly out of core): market/demand truth, SEO/conversion,
own per-language parsers, single readiness score.

## The wrap-up prompt (copy-paste to a fresh agent session)

```text
You are finishing berry-check (~/Developer/berry-check, branch
agent/ideal-state-p0 @3e11eea, local only) into a shippable release.
Read first: NEXT_STEPS.md, docs/fleet/HANDOFF.md, docs/AGENT-USAGE.md,
docs/ROAST-POST-FLEET.md, docs/fleet/LEDGER.md. Run
`sh scripts/fleet-status.sh` and quote its output.

Goal: release-ready 0.4.0. Work the blockers in docs/SHIP-PROMPT.md
order: (1) make `npm test` green — fix or explicitly quarantine the 5
compare-tool env failures with a failing-test-first repro, never delete
a check that catches a real bug; (2) add CHANGELOG.md (0.4.0 section:
flag-aware default, overview integrity, pinned fallbacks incl
fallbackCommands, --offline fail-closed, agent JSON schema); (3) bump
package.json + lockfile to 0.4.0 (npm version), regenerate dist via
`npm run build`, run `npm run lint`, full `npm test`, and CLI probes:
bare `.` exit 0 overview, `. --strict` exit 1 scan, `--format agent`
schema berrycheck/overview/1, `--format sarif` real SARIF, one foreign
repo overview+scan; (4) verify `npm pack --dry-run` contents.

Hard rules: do NOT push, tag, or publish — stop at a clean committed
branch and report the exact owner commands (`git push origin
agent/ideal-state-p0`, merge, `git tag v0.4.0 && git push origin
v0.4.0`, then `npm view berry-check version`). No new dependencies
without justification. One writer, gates re-run by you personally
before claiming done; label anything unrun as unverified. Update
NEXT_STEPS.md + LEDGER.md with what landed and what remains (S1–S7).
```

Owner-gated after the prompt runs: push branch → merge to main →
tag `v0.4.0` → watch publish job → `npm view berry-check version` →
smoke `npx berry-check@0.4.0 .` on a foreign repo.
