#!/bin/sh
# fleet-launch.sh <packet> <NIM_n> <worktree-path> <title>
# The ONLY sanctioned way to start a fleet Pi worker: runs fleet-gate.sh,
# takes the per-key lock, then creates the Orca terminal running
# `fnox exec --only NIM_n -- pi ...`. Prints the terminal handle.
# Release with scripts/fleet-release.sh <NIM_n> (removes lock after the
# worker settles; closing the terminal is done via Orca worker-stop).
set -eu
packet="${1:?packet name}"; key="${2:?key NIM_n}"; wt="${3:?worktree path}"; title="${4:?terminal title}"
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
sh scripts/fleet-gate.sh --key "$key"
mkdir -p .fleet/locks
lock=".fleet/locks/$key.lock"
if ! mkdir "$lock" 2>/dev/null; then echo "fleet-launch: lock $lock exists" >&2; exit 1; fi
printf 'packet=%s title=%s started=%s\n' "$packet" "$title" "$(date -u +%FT%TZ)" > "$lock/info.txt"
ORCA="${ORCA_CLI_COMMAND:-/Applications/Orca.app/Contents/Resources/bin/orca}"
handle=$("$ORCA" terminal create --worktree "path:$wt" --title "$title" \
  --command "fnox exec --only $key -- sh -c 'exec pi --approve --provider nvidia --model nvidia/nemotron-3.5-super-vl-120b-a12b --api-key \"\$$key\"'" \
  --json 2>/dev/null | python3 -c "
import json,sys
d=json.load(sys.stdin)
def find(o):
    if isinstance(o,dict):
        if o.get('title')=='$title' and o.get('handle'): return o['handle']
        for v in o.values():
            r=find(v)
            if r: return r
    elif isinstance(o,list):
        for v in o:
            r=find(v)
            if r: return r
print(find(d) or '')")
if [ -z "$handle" ]; then
  rmdir "$lock"; echo "fleet-launch: terminal create failed, lock released" >&2; exit 1
fi
echo "$handle" > "$lock/handle.txt"
echo "fleet-launch: packet=$packet key=$key handle=$handle lock=$lock"
