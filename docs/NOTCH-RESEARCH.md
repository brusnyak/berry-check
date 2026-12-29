# Notch / Dynamic Island status overview — research (2026-12-28)

Scope: **orchestration-side only — NOT berry-check roadmap.** Berry-check
does not own notch work; this note lives here for convenience and as the
input to a separate bridge/issue. Berry's own next steps are in
docs/ROAST-POST-FLEET.md.

Question: minimalistic glanceable overview of fleet/agent work in the
macOS notch, with a Windows equivalent despite Windows having no notch.
Is there an open-source solution, or should this be contributed to Orca?

## What exists (checked live via GitHub, 2026-12-28)

| Project | Platform | Agent status | Integration surface | License / maturity |
|---|---|---|---|---|
| `HeyyCzer/windows-island` | Windows 10/11 | Claude Code/Codex/Antigravity sessions, permission answers in-island | **Local HTTP API** `127.0.0.1:5199` (`POST /activity`, `POST /notify`, `DELETE /activity/{id}`, `GET /status`) + sandboxed plugin SDK (HTML/JS + `plugin.json`, marketplace) | GPL-3.0, 46★, active (449 commits) |
| `Hoemr/agent-monitor` | macOS island+pet+tray, Windows tray/pet | Codex/Claude/DSH/ZCode/Antigravity via per-tool local-file adapters; verified session jumps | Adapter guide for adding a source; reads tools' local session DBs | **No license file**, 4★, v0.9.0, 29 commits — legally awkward to fork/ship |
| `TheBoredTeam/boring.notch` | macOS | none (music/calendar/HUD) | Extension system still unchecked roadmap; no public API | GPL-3.0, 11.7k★, very active — closed surface |
| `6fmh/winisland`, `goprocker/Islet`, `MoFeng2223/BrimDeck`, `KurianJose7586/notch` | Windows | varying Claude/Codex status | mostly app-internal | smaller/newer |

Orca (`stablyai/orca`, open source): plugin system exists
(`orca-plugin-authoring`: panels, commands, Node workers reacting to
workspace/agent events) but plugins live inside Orca's UI — they cannot
own a native notch/island window. A native island fed by orchestration
events is an upstream feature; relevant hook: discussion #17239
"native orchestration API for plugins".

## Verdict

1. **Windows is solved today, no fork needed.** windows-island's local
   API is exactly the surface a fleet reporter needs: one Live Activity
   per dispatch (`id`, title=packet, subtitle=worker/key, progress),
   updated/deleted by the lead at landing. Separate process over HTTP ⇒
   GPL-clean regardless of our license.
2. **macOS has no equivalent open surface yet.** BoringNotch is closed
   (no API/extensions shipped); agent-monitor has the island + adapter
   architecture but no license and doesn't know Orca/Pi sessions.
3. **Contributing to Orca is the right long-term home** (state, events,
   and worker graph already live there) but it is an upstream feature,
   not a plugin — expect a discussion/PR cycle, not a weekend patch.

## Recommended path (packet-sized, in order)

1. `scripts/fleet-island.py` reporter (this repo): polls
   `orca orchestration worker-list --json` + `.fleet/locks/`, posts/
   updates one activity per dispatch to `127.0.0.1:5199/activity`
   (Windows), deletes on worker_done/landing. Lead runs it; fleet-gate
   style: single instance via the same lock dir.
2. Same state emitted as a JSON file (`.fleet/island-state.json`) so a
   future macOS adapter (agent-monitor-style) or an Orca plugin can
   consume identical data.
3. Upstream: issue on stablyai/orca proposing a native island surface
   over orchestration events, linking the bridge prototype + discussion
   #17239. If agent-monitor adds a license, an Orca adapter there is the
   macOS bridge in the meantime.

Unverified hands-on: neither app was installed/tested on this machine
(macOS) during research; Windows API taken from upstream docs/README.
