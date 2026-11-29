#!/usr/bin/env bash
# Еженедельная проверка стенда ALIS (alis.lkds-room.ru) с уведомлением в Telegram.
#
# Сама проверка живёт в репозитории макета — /home/plg/alis/ops/check.sh.
# Здесь только обвязка: лог, анти-дребезг и отправка. Разделено намеренно:
# репозиторий общий с автором макета, а токен бота и раскладка этого сервера —
# наше внутреннее дело.
#
# Cron: 40 6 * * 1 /home/plg/ops/alis-check-cron.sh
set -uo pipefail
export HOME=/home/plg
export PATH="/usr/local/bin:/usr/bin:/bin"

CHECK=/home/plg/alis/ops/check.sh
LOG=/home/plg/logs/alis/check.log
STATE=/home/plg/logs/alis/.check-state
# api.telegram.org напрямую с этого сервера недоступен — только через локальный прокси
TG_PROXY=http://127.0.0.1:18443

mkdir -p "$(dirname "$LOG")"
ts=$(date -u +%FT%TZ)

out="$("$CHECK" --quiet 2>&1)"
rc=$?

if [ "$rc" = "0" ]; then
    echo "[$ts] ok" >> "$LOG"
    rm -f "$STATE"          # выздоровели — снимаем анти-дребезг
    exit 0
fi

{ echo "[$ts] ПРОБЛЕМА:"; echo "$out"; } >> "$LOG"

# Анти-дребезг: не долбить телеграм одной и той же бедой чаще раза в 6 часов.
now=$(date -u +%s)
previous=""
if [ -r "$STATE" ]; then
    read -r previous < "$STATE"
fi
if [[ "$previous" =~ ^[0-9]{1,11}$ ]] && ((now - 10#$previous < 21600)); then
    echo "[$ts] уведомление подавлено (та же проблема, <6ч)" >> "$LOG"
    exit 1
fi

token=$(cd /home/plg/telegram-server-bot 2>/dev/null && python3 -c "import config;print(config.TELEGRAM_TOKEN)" 2>/dev/null)
owner=$(cd /home/plg/telegram-server-bot 2>/dev/null && python3 -c "import config;print(config.OWNER_ID)" 2>/dev/null)

if [[ "$token" =~ ^[0-9]+:[A-Za-z0-9_-]+$ && "$owner" =~ ^[0-9]+$ ]]; then
    # curl получает URL по stdin, чтобы токен не попадал в аргументы процесса.
    if response=$(printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$token" |
        curl --config - --fail --silent --max-time 15 --proxy "$TG_PROXY" \
            --data-urlencode "chat_id=${owner}" --data-urlencode "text=⚠️ Не удалось проверить работу тестового ALIS.

Откройте alis.lkds-room.ru и проверьте, что стенд доступен.") && printf '%s' "$response" |
        python3 -c 'import json, sys; sys.exit(json.load(sys.stdin).get("ok") is not True)' 2>/dev/null; then
        echo "$now" > "$STATE"
        echo "[$ts] уведомление доставлено" >> "$LOG"
    else
        echo "[$ts] УВЕДОМЛЕНИЕ НЕ ДОШЛО. Telegram не подтвердил отправку." >> "$LOG"
    fi
else
    echo "[$ts] токен/owner телеграм-бота не прочитались — уведомить некому" >> "$LOG"
fi
exit 1
