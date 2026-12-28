#!/bin/sh
# fleet-gate.sh [--key NIM_n] — refuse launches when the host/keys cannot take them.
# Enforcement for docs/PI-FLEET.md load gate. Exit 1 = HOLD (prints reasons).
# Checks: uptime>=15min, 1-min load < 2*cores, live berry Pi writers < 2,
# gateway key health (if gateway up), and key collision with ANY running
# pi process (argv --api-key fingerprinted by sha256; values never printed).
set -u
KEY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --key) KEY="$2"; shift 2 ;;
    *) echo "usage: fleet-gate.sh [--key NIM_n]" >&2; exit 64 ;;
  esac
done
fail=0
say() { echo "fleet-gate: $*"; }
# uptime minutes from kern.boottime
now=$(date +%s)
boot=$(sysctl -n kern.boottime | awk '{for(i=1;i<=NF;i++) if($i=="sec"){v=$(i+2); sub(/,/,"",v); print v}}')
case "${boot:-0}" in (*[!0-9]*|"") boot=0 ;; esac
up_min=$(( (now - boot) / 60 ))
if [ "$up_min" -lt 15 ]; then say "HOLD uptime ${up_min}m < 15m (post-reboot settling)"; fail=1; fi
cores=$(sysctl -n hw.ncpu)
load1=$(sysctl -n vm.loadavg | awk '{print $2}')
over=$(awk -v l="$load1" -v c="$cores" 'BEGIN{print (l >= 2*c) ? 1 : 0}')
if [ "$over" = 1 ]; then say "HOLD 1-min load $load1 >= 2*cores ($cores)"; fail=1; fi
# live berry Pi writers: pi procs whose cwd is under our Orca workspaces
writers=0
for pid in $(pgrep -f "pi --approve" 2>/dev/null); do
  comm=$(ps -o comm= -p "$pid" 2>/dev/null | awk '{print $1}')
  case "$comm" in */pi|pi) ;; *) continue ;; esac  # skip fnox/timeout wrappers (same argv text)
  cwd=$(lsof -p "$pid" -a -d cwd -Fn 2>/dev/null | sed -n 's/^n//p')
  case "$cwd" in *orca/workspaces/berry-check*) writers=$((writers+1)) ;; esac
done
if [ "$writers" -ge 2 ]; then say "HOLD $writers berry Pi writers already live (max 2)"; fail=1; fi
# gateway health for the requested key (only if gateway logging has rows)
if [ -n "$KEY" ]; then
  if [ -f "$HOME/ai-context/litellm/usage.jsonl" ]; then
    row=$(python3 "$HOME/ai-context/litellm/load.py" --minutes 10 --json 2>/dev/null | python3 -c "
import json,sys
try: d=json.load(sys.stdin)['keys']
except Exception: d={}
r=d.get('$KEY')
print('absent' if r is None else f\"calls={r['calls']} fail={r['failed']} lim={r['limited']}\")" 2>/dev/null)
    case "$row" in
      absent|"") : ;;  # gateway down or key idle there: local fingerprint check below still applies
      *fail=0*) say "gateway $KEY $row" ;;
      *) say "HOLD gateway $KEY $row (failing/limited recently)"; fail=1 ;;
    esac
  fi
  # key collision: fingerprint candidate key via fnox, compare to running pi argv
  want=$(fnox exec --only "$KEY" -- sh -c "printf %s \"\$$KEY\"" 2>/dev/null | shasum -a 256 | awk '{print $1}')
  if [ -n "$want" ]; then
    for pid in $(pgrep -f "pi .*--provider" 2>/dev/null); do
      val=$(ps -o command= -p "$pid" 2>/dev/null | sed -E 's/.*--api-key ([^ ]+).*/\1/')
      case "$val" in *"--api-key"*) continue ;; esac
      [ -n "$val" ] || continue
      got=$(printf %s "$val" | shasum -a 256 | awk '{print $1}')
      if [ "$got" = "$want" ]; then
        say "HOLD key $KEY already in use by pi pid $pid"; fail=1
      fi
    done
  fi
  # local lock (fleet-launch.sh)
  if [ -e ".fleet/locks/$KEY.lock" ]; then say "HOLD key $KEY locked by .fleet/locks/$KEY.lock"; fail=1; fi
fi
if [ "$fail" = 1 ]; then say "VERDICT HOLD"; exit 1; fi
say "VERDICT GO uptime=${up_min}m load1=$load1 cores=$cores writers=$writers ${KEY:+key=$KEY free}"
exit 0
