#!/bin/bash
set -euo pipefail

cd "$(dirname "$(readlink -f "$0")")/.."
PY="./venv/bin/python"
state_dir="${WATCHDOG_STATE_DIR:-/var/lib/watchdog}"

exec 9>"$state_dir/.pass.lock"
flock -n 9 || exit 0

status=0
"$PY" watchdog/collect.py | "$PY" watchdog/delta.py >/dev/null || status=$?
if [ "$status" -eq 0 ]; then
    "$PY" watchdog/notify.py --drain || status=$?
    "$PY" watchdog/followup.py || status=$?
fi
exit "$status"
