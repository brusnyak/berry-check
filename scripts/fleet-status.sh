#!/bin/sh
# fleet-status.sh — one-command live snapshot for a resuming lead.
# Run this first in a fresh session. Prints: load gate verdict, key locks,
# worktrees, live dispatches of the current run, git state.
set -u
cd "$(cd "$(dirname "$0")/.." && pwd)"
ORCA="${ORCA_CLI_COMMAND:-/Applications/Orca.app/Contents/Resources/bin/orca}"
echo "== gate"; sh scripts/fleet-gate.sh; echo "gate_exit=$?"
echo "== locks (.fleet/locks)"
for d in .fleet/locks/*/; do
  [ -d "$d" ] || continue
  echo "$(basename "$d"): $(tr '\n' ' ' < "$d/info.txt" 2>/dev/null) handle=$(cat "$d/handle.txt" 2>/dev/null)"
done
echo "== worktrees"; git worktree list
echo "== live dispatches (run_5e9b4d640038, non-terminal states)"
"$ORCA" orchestration worker-list --environment local --run run_5e9b4d640038 --json 2>/dev/null | python3 -c "
import json,sys
d=json.load(sys.stdin)
seen=set()
def walk(o):
    if isinstance(o,dict):
        if 'dispatchId' in o and o.get('state') in ('ready','running'):
            k=(o.get('dispatchId'),o.get('taskId'))
            if k not in seen: seen.add(k); print(' ',k[0],o.get('state'),k[1])
        for v in o.values(): walk(v)
    elif isinstance(o,list):
        for v in o: walk(v)
walk(d)
print('  (none ready/running)' if not seen else '')"
echo "== git"; git log --oneline -4; git status --short; git branch --show-current
echo "== load"; uptime; python3 "$HOME/ai-context/litellm/load.py" --minutes 10 2>/dev/null | head -4
