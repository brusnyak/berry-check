#!/bin/sh
# fleet-release.sh <NIM_n> — release a key lock after its worker settled.
# Refuses while a pi process with that key is still running (fingerprint
# match), so a lock can never be freed under a live worker.
set -eu
key="${1:?key NIM_n}"
repo=$(cd "$(dirname "$0")/.." && pwd); cd "$repo"
lock=".fleet/locks/$key.lock"
[ -d "$lock" ] || { echo "fleet-release: no lock for $key"; exit 0; }
want=$(fnox exec --only "$key" -- sh -c "printf %s \"\$$key\"" 2>/dev/null | shasum -a 256 | awk '{print $1}')
for pid in $(pgrep -f "pi .*--provider" 2>/dev/null); do
  val=$(ps -o command= -p "$pid" 2>/dev/null | sed -E 's/.*--api-key ([^ ]+).*/\1/')
  case "$val" in *"--api-key"*) continue ;; esac
  [ -n "$val" ] || continue
  got=$(printf %s "$val" | shasum -a 256 | awk '{print $1}')
  if [ "$got" = "$want" ]; then echo "fleet-release: REFUSE $key still live in pi pid $pid" >&2; exit 1; fi
done
"$HOME/.claude/scripts/trash" "$lock"
echo "fleet-release: $key released"
