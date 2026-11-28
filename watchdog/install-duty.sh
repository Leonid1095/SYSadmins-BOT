#!/usr/bin/env bash
# Enable the central installation's diagnosis, pilot and weekly restore test.
set -euo pipefail

repo="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
units=/etc/systemd/system
lib=/usr/local/lib/watchdog
pilot=/usr/local/lib/watchdog-pilot

[[ $(id -u) -eq 0 && $repo == /home/plg/telegram-server-bot ]]
systemctl is-enabled --quiet watchdog.timer
systemctl is-enabled --quiet bot-agent.service
getent group watchdog >/dev/null

install -d -m 0755 -o root -g root "$lib" "$pilot"
install -m 0644 -o root -g root "$repo/watchdog/agent_pilot.py" "$repo/agent_auth.py" "$pilot/"
install -m 0755 -o root -g root "$repo/ops/offsite/verify-remote-restore.sh" "$lib/"
systemd-analyze verify --recursive-errors=no \
    "$repo"/watchdog/systemd/watchdog-duty.{service,timer} \
    "$repo"/watchdog/systemd/watchdog-agent-pilot.{service,timer} \
    "$repo"/ops/offsite/plgames-offsite-restore-test.{service,timer}

/usr/bin/python3 -E -s -B "$pilot/agent_pilot.py" --check
install -m 0644 -o root -g root \
    "$repo"/watchdog/systemd/watchdog-duty.{service,timer} \
    "$repo"/watchdog/systemd/watchdog-agent-pilot.{service,timer} \
    "$repo"/ops/offsite/plgames-offsite-restore-test.service "$units/"
systemctl daemon-reload

spool=/mnt/hdd/plgames-ops/offsite-spool
if ! jq -e --slurpfile remote "$spool/last-success.json" \
    '.host_pg_restored and .restored_plgamesbot_sqlite and .all_sha256 and
     .snapshot == $remote[0].snapshot' "$spool/last-restore.json" >/dev/null 2>&1; then
    systemctl start plgames-offsite-restore-test.service
fi
install -m 0644 -o root -g root "$repo/ops/offsite/plgames-offsite-restore-test.timer" "$units/"

systemctl daemon-reload
systemctl start watchdog-duty.service watchdog-agent-pilot.service
systemctl enable --now watchdog-duty.timer watchdog-agent-pilot.timer plgames-offsite-restore-test.timer
install -d -m 0755 -o root -g root "$units/watchdog.service.d"
install -m 0644 -o root -g root "$repo/watchdog/duty-main.conf" "$units/watchdog.service.d/96-duty.conf"
systemctl daemon-reload
systemctl start watchdog.service
