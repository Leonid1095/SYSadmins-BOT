#!/bin/bash
# ============================================================
# install-monitor.sh — ставит проактивный monitor.sh на сервер
# (Вариант A: каждый сервер мониторит себя и шлёт алерты).
#
# Пример (Telegram):
#   wget -qO- https://raw.githubusercontent.com/Leonid1095/SYSadmins-BOT/main/install-monitor.sh \
#     | bash -s -- --token-file /run/private/telegram-token --owner <ID>
#
# С резервным каналом ntfy:
#   ... --ntfy-url http://ntfy.example.com --ntfy-topic server-alerts
# ============================================================
set -euo pipefail

REPO_RAW="https://raw.githubusercontent.com/Leonid1095/SYSadmins-BOT"
REPO_API="https://api.github.com/repos/Leonid1095/SYSadmins-BOT/commits/main"
REVISION="${INSTALL_REVISION:-}"
INSTALL_DIR="/opt/server-monitor"
TOKEN="${TELEGRAM_TOKEN:-}"; OWNER="${OWNER_ID:-}"
NTFY_URL="${NTFY_URL:-}"; NTFY_TOPIC="${NTFY_TOPIC:-}"; NTFY_TOKEN="${NTFY_TOKEN:-}"

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --token-file|--ntfy-token-file|--owner|--ntfy-url|--ntfy-topic|--dir)
            [ "$#" -ge 2 ] && [[ "$2" != --* ]] \
                || { echo "Параметру $1 нужно значение" >&2; exit 1; } ;;
    esac
    case "$1" in
        --token|--ntfy-token)
            echo "Секрет в аргументе виден в ps. Используйте TELEGRAM_TOKEN/NTFY_TOKEN или --token-file/--ntfy-token-file." >&2
            exit 1 ;;
        --token-file) TOKEN="$(cat -- "$2")"; shift ;;
        --ntfy-token-file) NTFY_TOKEN="$(cat -- "$2")"; shift ;;
        --owner)      OWNER="$2"; shift ;;
        --ntfy-url)   NTFY_URL="$2"; shift ;;
        --ntfy-topic) NTFY_TOPIC="$2"; shift ;;
        --dir)        INSTALL_DIR="$2"; shift ;;
        *) echo "Неизвестный параметр: $1" >&2; exit 1 ;;
    esac
    shift
done

[ "$(id -u)" -eq 0 ] || { echo "❌ Запустите под root (sudo)"; exit 1; }
if [ -z "$TOKEN" ] && [ -z "$NTFY_URL" ]; then
    echo "❌ Нужен хотя бы один канал: TELEGRAM_TOKEN/--token-file или --ntfy-url"; exit 1
fi
if [ -n "$TOKEN" ] && [ -z "$OWNER" ]; then
    echo "❌ С Telegram обязателен --owner (ваш Telegram id)"; exit 1
fi

# Paths appear in root crontab, values in sourced shell files: validate first.
[[ "$INSTALL_DIR" =~ ^/[A-Za-z0-9_./-]+$ ]] && [[ "$INSTALL_DIR" != / ]] \
    || { echo "Недопустимый каталог установки" >&2; exit 1; }
for VALUE in "$TOKEN" "$OWNER" "$NTFY_URL" "$NTFY_TOPIC" "$NTFY_TOKEN"; do
    [[ "$VALUE" != *$'\n'* && "$VALUE" != *$'\r'* ]] \
        || { echo "Параметры не должны содержать перевод строки" >&2; exit 1; }
done

# Зависимости
command -v curl    >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq curl; }
command -v python3 >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq python3; }

# A root cron may execute files only from a root-controlled path.
python3 - "$INSTALL_DIR" <<'PYTHON'
from pathlib import Path
import stat
import sys

path = Path(sys.argv[1])
if ".." in path.parts:
    raise SystemExit("Каталог установки должен быть указан без '..'.")
for entry in reversed((path, *path.parents)):
    try:
        info = entry.lstat()
    except FileNotFoundError:
        continue
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise SystemExit(f"Root-крону нужен каталог с защищёнными правами: {entry}")
PYTHON

if [ -z "$REVISION" ]; then
    REVISION=$(curl -fsSL --connect-timeout 15 --max-time 30 "$REPO_API" |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["sha"])')
fi
[[ "$REVISION" =~ ^[a-f0-9]{40}$ ]] || { echo "Нужен полный SHA ревизии." >&2; exit 1; }

echo "INFO: установка в $INSTALL_DIR ..."
mkdir -p "$INSTALL_DIR"
STAGE=$(mktemp -d "$INSTALL_DIR/.install.XXXXXX")
for file in monitor.sh alert_settings.py; do
    curl -fsSL --connect-timeout 15 --max-time 60 --retry 2 \
        "$REPO_RAW/$REVISION/$file" -o "$STAGE/$file"
done
bash -n "$STAGE/monitor.sh"
python3 -c 'import sys; compile(open(sys.argv[1], encoding="utf-8").read(), sys.argv[1], "exec")' \
    "$STAGE/alert_settings.py"
chmod 700 "$STAGE/monitor.sh"
chmod 644 "$STAGE/alert_settings.py"
mv -- "$STAGE/alert_settings.py" "$INSTALL_DIR/alert_settings.py"
mv -- "$STAGE/monitor.sh" "$INSTALL_DIR/monitor.sh"
rmdir "$STAGE"

# Секреты — в env-файл вне каталога установки (0600, root). В .py их не пишем:
# так токен не попадёт ни в репозиторий, ни в бэкап каталога, ни в чей-то git add.
ENV_FILE="/etc/server-monitor.env"
umask 077
: > "$ENV_FILE"
chmod 600 "$ENV_FILE"
chown root:root "$ENV_FILE"
{
    [ -n "$TOKEN" ] && printf 'TELEGRAM_TOKEN=%q\n' "$TOKEN"
    [ -n "$OWNER" ] && printf 'OWNER_ID=%q\n' "$OWNER"
} >> "$ENV_FILE"

# Подчищаем наследие прежних установок: там токен лежал прямо в config.py.
if [ -f "$INSTALL_DIR/config.py" ]; then
    shred -u "$INSTALL_DIR/config.py" 2>/dev/null || rm -f "$INSTALL_DIR/config.py"
    echo "INFO: старый config.py с секретом удалён — токен теперь в $ENV_FILE"
fi

# monitor.local.conf (создаём один раз, не затираем существующий)
if [ ! -f "$INSTALL_DIR/monitor.local.conf" ]; then
    {
        [ -n "$NTFY_URL" ]   && printf 'NTFY_URL=%q\n' "$NTFY_URL"
        [ -n "$NTFY_TOPIC" ] && printf 'NTFY_TOPIC=%q\n' "$NTFY_TOPIC"
        [ -n "$NTFY_TOKEN" ] && printf 'NTFY_TOKEN=%q\n' "$NTFY_TOKEN"
        echo '# ENDPOINTS=("https://ваш-домен")'
        echo '# CRITICAL_SERVICES="nginx postgresql docker fail2ban ssh"'
    } > "$INSTALL_DIR/monitor.local.conf"
    chmod 600 "$INSTALL_DIR/monitor.local.conf"
fi

# cron (root, каждые 5 минут), идемпотентно
CRON_LINE="*/5 * * * * $INSTALL_DIR/monitor.sh >> /var/log/server-monitor.log 2>&1"
( crontab -l 2>/dev/null | grep -vF "$INSTALL_DIR/monitor.sh"; echo "$CRON_LINE" ) | crontab -

echo "✅ Установлено. Тестовый прогон (если найдёт проблему — придёт алерт):"
"$INSTALL_DIR/monitor.sh"
echo "✅ Готово. Cron: $CRON_LINE"
echo "   Правьте пороги/эндпоинты в $INSTALL_DIR/monitor.local.conf"
