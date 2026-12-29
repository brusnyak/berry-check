# Using berry-check reliably from an agent (contract)

Berry-check is an **evidence layer for coding agents**, not an oracle:
deterministic findings with file:line, honest `unverified` gaps, and
per-command exit codes. Agents that follow this contract get signal;
agents that treat every exit 0 as "pass" get fooled. (Overview exit 0
means "overview printed", never "gate passed".)

## Stage → command (the whole playbook)

| When | Command | Format | Exit semantics |
|---|---|---|---|
| Start / unfamiliar repo / session kickoff | `npx berry-check <target> --format agent` | overview JSON, schema `berrycheck/overview/1`, `gate:"not-run"`, `unverifiedChecks` | 0 = overview printed. **Not a quality signal.** |
| After every edit (inner loop) | `npx berry-check check-files <changed-files> --format agent` | scan JSON: `verdict`, `exitCode`, `topActions`, `filesToTouch`, `nextCommands`, `unverifiedChecks`, `valueDigest` | 0 GO/CONDITIONAL · 1 NO-GO · 2 error |
| Before risky change (billing/auth/AI/MCP/egress) | `npx berry-check plan <spec.md>` / `roast <spec.md> [--repro]` | contract JSON / roast report | plan: contract produced · roast: 1 only on contradictions/high hygiene; GAPS FOUND alone = 0 — **read the body** |
| Before finishing a task | `npx berry-check . --diff --format agent` | scan JSON (bare + gate flag ⇒ scan) | 0/1/2 as above; resolve blocking `topActions` |
| Pre-ship / CI gate | `npx berry-check scan . [--strict] [--oss-only] --format sarif\|json` | SARIF for GitHub Code Scanning, JSON for machines | 1 on NO-GO (or CONDITIONAL with `--strict`) |
| Post-deploy | `npx berry-check probe <url> [--checkly]` | pretty/JSON | 1 whenever anything is unverified (incl. missing key) |

MCP alternative (when `.mcp.json` registered): `berrycheck_inspect_capabilities`,
`berrycheck_validate_plan`, `berrycheck_roast_plan`, `berrycheck_verify_diff`,
`berrycheck_check_files`, `berrycheck_explain_rule` — same semantics.

## Reliability rules for agents

1. **Routing:** bare `berry-check <target>` = overview. Adding any gate
   flag (`--diff --strict --fail-on --adapter --category --exec
   --fix-plan --audit-pack --baseline --write-baseline`) or
   `--format sarif|markdown` routes it to **scan**. Explicit `overview`
   subcommand always stays overview; explicit `scan` always scans.
2. **Machine formats only:** `--format agent` or `--format json` in
   automation. Pretty text is for humans (emoji, no schema).
3. **`unverified` ≠ clean.** A category with no executed
   language-capable check reports `not assessed`/`unverified`, never
   clean. Report unverified items as open risks, don't summarize them away.
4. **Install once per repo, then go local:**
   `npx berry-check init --agent all --hooks --ci --mcp` installs hooks/CI
   that call `npx --no-install berry-check …`. Bare `npx berry-check`
   fetches the *published* npm version, which may lag this repo — assert
   `berry-check --version` matches the repo's `package.json` in CI logs,
   and pin `berry-check@<version>` in published workflows.
5. **Adapter downloads happen on first scan** (pinned binaries + pinned
   fallbacks; network + tens of seconds possible). For hermetic runs:
   `--offline` (fails closed: local + verified cache only, Tier-3
   fallbacks disabled), `--no-download` (local + npx fallbacks only),
   `--oss-only` (license-clean CI: skips source-available adapters).
6. **Scope before you complain about speed:** default scan is seconds
   warm; use `--diff`, `--adapter <id>`, or `--category "<name>"` when
   iterating. `check-files` is the sub-second inner-loop tool.
7. **Secrets:** berry needs no keys for static scan. Only `probe
   --checkly` (`CHECKLY_API_KEY`) and `--ai-review` (`GEMINI_API_KEY`)
   take keys — via env/fnox, never argv, never committed.
8. **False positives belong in config:** `.berrycheck.json` `ignore[]`
   (honored by both scan and overview) and `rules.disable[]`. Fix the
   config, don't argue with the finding inline.
9. **Trust hierarchy:** `check-files`/scan JSON `topActions` +
   `exactFix` > pretty text > overview recommendations (heuristics).
   Overview recommendations are starting points, not findings.

## Minimal playbook for a coding task

```bash
npx berry-check <target> --format agent                      # orient (once)
npx berry-check plan <spec.md>                               # if touching billing/auth/AI/MCP
# ... edit ...
npx berry-check check-files <changed> --format agent         # after each edit batch; fix topActions
npx berry-check . --diff --format agent                      # before declaring done; exit 0 required
npx berry-check scan . --format sarif                        # pre-ship/CI artifact
```
