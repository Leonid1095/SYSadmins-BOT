#!/usr/bin/env bash
set -euo pipefail
umask 077
spool=/mnt/hdd/plgames-ops/offsite-spool
findmnt -rn -M /mnt/hdd -t ext4 >/dev/null
case "${1:-}" in
    ''|--write-receipt) ;;
    *) printf 'Expected --write-receipt or no argument\n' >&2; exit 2 ;;
esac
exec 9>"$spool/.restore.lock"
flock -n 9 || exit 75
receipt="$spool/last-success.json"
tag=$(jq -er '.snapshot | select(test("^offsite-[0-9]{8}T[0-9]{6}Z$"))' "$receipt")
signature=$(jq -er '.sha256sums | select(test("^[0-9a-f]{64}$"))' "$receipt")
repo=$(git -C /home/plg/ops/offsite-repo remote get-url origin)
if [[ ! "$repo" =~ ^https://github\.com/([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+)$ ]]; then
    printf 'Unexpected backup remote\n' >&2
    exit 1
fi
repo=${BASH_REMATCH[1]%.git}
work=$(mktemp -d "$spool/.restore-check.XXXXXX")
pgbin=$(pg_config --bindir)
cleanup() {
    if [ -f "$work/pgdata/postmaster.pid" ]; then
        "$pgbin/pg_ctl" -D "$work/pgdata" -t 30 -m immediate stop >/dev/null || return 1
    fi
    find "$work" -depth -delete
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cd -- "$work"
mkdir -m 0700 "$work/gnupg"
export GNUPGHOME="$work/gnupg"
/home/plg/.local/bin/gh release download "$tag" --repo "$repo" --dir "$work"
printf '%s  SHA256SUMS\n' "$signature" | sha256sum -c --status -
sha256sum -c --status SHA256SUMS
. /home/plg/ops/offsite-backup.env
export -n OFFSITE_PASSPHRASE
cat slice.tar.gz.gpg.* |
    gpg --batch --no-symkey-cache --passphrase-fd 3 --decrypt 3<<<"$OFFSITE_PASSPHRASE" |
    python3 -c '
import gzip, re, shutil, sys, tarfile
verified = set()
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|gz") as archive:
    for file in archive:
        name = file.name.removeprefix("./")
        if name == "sqlite/plgamesbot.db.gz":
            if not file.isfile() or "bot" in verified:
                raise ValueError("Invalid bot SQLite member")
            with gzip.GzipFile(fileobj=archive.extractfile(file)) as source, open("bot.db", "xb") as target:
                shutil.copyfileobj(source, target)
            verified.add("bot")
        if re.fullmatch(r"databases/postgres_host_[0-9]{8}_[0-9]{4}\.sql\.gz", name):
            if not file.isfile() or "host-pg" in verified:
                raise ValueError("Invalid host PostgreSQL member")
            with gzip.GzipFile(fileobj=archive.extractfile(file)) as source:
                header = source.read(65536)
                if b"PostgreSQL database cluster dump" not in header:
                    raise ValueError("Unexpected host PostgreSQL format")
                with open("host.sql", "xb") as target:
                    target.write(header)
                    shutil.copyfileobj(source, target)
            verified.add("host-pg")
while sys.stdin.buffer.read(1024 * 1024):
    pass
if verified != {"bot", "host-pg"}:
    raise ValueError("Required archives are missing")
'
test "$(sqlite3 -readonly bot.db 'PRAGMA quick_check;')" = ok
test "$(sqlite3 -readonly bot.db "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('streamers','alert_queue');")" = 2
# The socket and data live in the private work directory. No network listener.
mkdir -m 0700 "$work/pgsocket"
restore_role=offsite_verify_$(date -u +%Y%m%d%H%M%S)
"$pgbin/initdb" -D "$work/pgdata" -U "$restore_role" --auth=trust > "$work/pg-init.log" 2>&1
"$pgbin/pg_ctl" -D "$work/pgdata" -l "$work/pg-server.log" -w \
    -o "-c listen_addresses='' -c unix_socket_directories=$work/pgsocket" start > "$work/pg-start.log" 2>&1
"$pgbin/psql" -X --no-password --set=ON_ERROR_STOP=1 --host="$work/pgsocket" --username="$restore_role" \
    --dbname=postgres --file="$work/host.sql" > "$work/pg-restore.log" 2>&1 || {
        awk '/^psql:.*ERROR:/ {print "SQL restore error at dump line " substr($0, 1, index($0, ": ERROR:")-1); exit}' "$work/pg-restore.log" >&2
        exit 1
    }
pg_databases=$("$pgbin/psql" -XAt --no-password --host="$work/pgsocket" --username="$restore_role" --dbname=postgres \
    --command='SELECT count(*) FROM pg_database WHERE NOT datistemplate;')
[[ "$pg_databases" =~ ^[1-9][0-9]*$ ]]
report=$(jq -nc --arg snapshot "$tag" --arg checked_at "$(date -u +%FT%TZ)" --argjson pg_databases "$pg_databases" \
    '{snapshot:$snapshot,checked_at:$checked_at,remote_download:true,all_sha256:true,gpg_decryption:true,restored_plgamesbot_sqlite:true,host_pg_dump_validated:true,host_pg_restored:true,host_pg_database_count:$pg_databases}')
if [ "${1:-}" = --write-receipt ]; then
    printf '%s\n' "$report" > "$work/restore-receipt.json"
    mv -T -- "$work/restore-receipt.json" "$spool/last-restore.json"
fi
printf '%s\n' "$report"
