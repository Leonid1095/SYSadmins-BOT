#!/bin/bash

# Останавливаем выполнение скрипта при любой ошибке
set -euo pipefail
umask 022  # код и venv должны читаться выделенным пользователем агента

# --- Переменные ---
# URL вашего agent.py на GitHub. Убедитесь, что он верный.
REPO_RAW="https://raw.githubusercontent.com/Leonid1095/SYSadmins-BOT"
REPO_API="https://api.github.com/repos/Leonid1095/SYSadmins-BOT/commits/main"
REVISION="${INSTALL_REVISION:-}"

# Директория для установки
INSTALL_DIR="/opt/botagent"

# Имя сервиса systemd
SERVICE_NAME="bot-agent.service"

# --- Функции ---
echo_info() {
    echo "INFO: $1"
}

echo_success() {
    echo "✅ SUCCESS: $1"
}

echo_error() {
    echo "❌ ERROR: $1" >&2
    exit 1
}

# --- Логика скрипта ---

# 1. Получение секретного ключа.
#
# Основной путь — переменная окружения SECRET_KEY. Ключ в аргументе (--key)
# попадает в /proc/<pid>/cmdline, а он читается ЛЮБЫМ пользователем машины: пока
# идёт установка, ключ агента видно в обычном `ps`. Окружение процесса лежит в
# /proc/<pid>/environ, доступном только владельцу и root. Тот же урок уже
# разобран в ops/README.md про токен в строке curl.
#
# --key-file читает ключ из файла, не добавляя его в argv.
SECRET_KEY="${SECRET_KEY:-}"
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --key-file|--allow-from)
            [ "$#" -ge 2 ] && [[ "$2" != --* ]] \
                || { echo "Параметру $1 нужно значение" >&2; exit 1; } ;;
    esac
    case $1 in
        --key)
            echo_error "Ключ в аргументе виден в ps. Используйте SECRET_KEY или --key-file." ;;
        --key-file)
            [ -r "$2" ] || echo_error "Не читается файл ключа: $2"
            SECRET_KEY="$(tr -d '\r\n' < "$2")"; shift ;;
        --allow-from)
            # Можно указать несколько раз или через запятую: центральный сервер
            # ходит к агенту двумя маршрутами (напрямую и через мост), и наружу
            # они выходят с РАЗНЫХ адресов. Один адрес закрыл бы второй маршрут.
            ALLOW_FROM="${ALLOW_FROM:+$ALLOW_FROM,}$2"; shift ;;
        *) echo_error "Неизвестный параметр: $1" ;;
    esac
    shift
done

if [ -z "$SECRET_KEY" ]; then
    echo_error "Не задан секретный ключ. Пример: SECRET_KEY=ВАШ_КЛЮЧ bash install.sh"
fi

# Адрес центрального сервера, которому разрешён доступ к метрикам.
# Раньше скрипт лишь советовал закрыть порт последней строкой вывода — и совет,
# разумеется, не выполнялся: агент на Риге оказался за фаерволом, который не
# пускал вообще никого, и сервер полгода не наблюдался, хотя формально «агент
# установлен». Правило по умолчанию надёжнее совета.
ALLOW_FROM="${ALLOW_FROM:-}"

echo_info "Начало установки агента мониторинга..."

[ "$(id -u)" -eq 0 ] || echo_error "Запустите под root"
# Keep the supported key format representable identically in systemd env files.
[[ "$SECRET_KEY" =~ ^[A-Za-z0-9_.:-]{16,256}$ ]] \
    || echo_error "Ключ: 16–256 символов A–Z, a–z, 0–9, _, ., :, -"

python3 -c 'import sys; raise SystemExit(sys.version_info < (3, 10))' \
    || echo_error "Нужен Python 3.10 или новее"

# 2. Установка зависимостей
echo_info "Обновление пакетов и установка зависимостей (python3-venv, wget)..."
apt-get update > /dev/null
apt-get install -y python3-venv wget > /dev/null
echo_success "Зависимости установлены."

# Prepare a fresh release beside the running one. Venv entry points keep
# their original absolute path and the old release stays available for rollback.
if [ -z "$REVISION" ]; then
    REVISION=$(wget -q --timeout=20 -O - "$REPO_API" |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["sha"])')
fi
[[ "$REVISION" =~ ^[a-f0-9]{40}$ ]] || echo_error "Нужен полный SHA ревизии"

echo_info "Подготовка агента в отдельном каталоге..."
[ ! -L "$INSTALL_DIR" ] && [ ! -L "$INSTALL_DIR/releases" ] ||
    echo_error "Каталог установки не должен быть символической ссылкой"
install -d -m 755 -o root -g root "$INSTALL_DIR" "$INSTALL_DIR/releases"
RELEASE=$(mktemp -d "$INSTALL_DIR/releases/agent.XXXXXX")
chmod 755 "$RELEASE"
cd "$RELEASE"

echo_info "Скачивание агента из одной ревизии..."
# agent_auth.py обязателен: агент проверяет подпись запроса, а не принимает
# секрет заголовком — иначе ключ уходил бы по HTTP открытым текстом.
for f in agent.py agent_auth.py requirements-agent.txt; do
    wget -q --timeout=30 --tries=3 -O "$RELEASE/$f" "$REPO_RAW/$REVISION/$f" \
        || echo_error "Не удалось скачать $f"
done
chmod 644 "$RELEASE/agent.py" "$RELEASE/agent_auth.py"
echo_success "Скрипт агента скачан."

# 4. Настройка виртуального окружения и установка библиотек
echo_info "Создание виртуального окружения..."
python3 -m venv venv
venv/bin/python -m pip install --quiet --upgrade "pip>=26.2"
echo_info "Установка Flask, psutil и gunicorn (фиксированные версии)..."
# Версии в requirements-agent.txt; старые 22.x уязвимы к request smuggling.
venv/bin/pip install --quiet --no-cache-dir -r "$RELEASE/requirements-agent.txt"
echo_success "Виртуальное окружение настроено."

# 5. Создание файла сервиса systemd
echo_info "Создание сервиса systemd ($SERVICE_NAME)..."

# Секретный ключ — в отдельном файле с правами 0600 (не виден в самом юните)
ENV_FILE="$RELEASE/agent.env"
install -m 600 -o root -g root /dev/null "$ENV_FILE"
printf 'SECRET_KEY=%s\n' "$SECRET_KEY" > "$ENV_FILE"

# A loopback installation can be exposed by a trusted TLS proxy or tunnel.
# Direct access requires an already active firewall and an explicit source list.
LISTEN_ADDR="127.0.0.1"
if [ -n "$ALLOW_FROM" ]; then
    command -v ufw >/dev/null && LC_ALL=C ufw status | grep -q '^Status: active' ||
        echo_error "Для прямого доступа нужен активный ufw. Для туннеля уберите --allow-from."
    SOURCES=$(python3 - "$ALLOW_FROM" <<'PYTHON'
import ipaddress
import sys

for address in sys.argv[1].split(","):
    print(ipaddress.ip_network(address.strip(), strict=False))
PYTHON
)
    # Place the catch-all ahead of any historic broad rule, then allow the
    # intended sources above it. Configure it before exposing the new service.
    ufw insert 1 deny 5000/tcp >/dev/null
    while IFS= read -r SRC; do
        ufw insert 1 allow from "$SRC" to any port 5000 proto tcp >/dev/null
    done <<< "$SOURCES"
    LISTEN_ADDR="0.0.0.0"
fi

# Используем cat с HEREDOC для создания файла. Это удобно и наглядно.
# Отдельный пользователь: агент только читает телеметрию, root ему не нужен,
# а порт 5000 смотрит наружу — это первое, что попробуют сломать.
AGENT_USER="botagent"
id "$AGENT_USER" >/dev/null 2>&1 || useradd --system --no-create-home \
    --home-dir /nonexistent --shell /usr/sbin/nologin "$AGENT_USER"
# Код и venv не должны изменяться процессом, принимающим запросы из сети.
chown -R root:root "$RELEASE"
chmod 755 "$RELEASE"
chown root:root "$ENV_FILE"
chmod 600 "$ENV_FILE"

UNIT_STAGE="$RELEASE/$SERVICE_NAME"
cat <<EOF > "$UNIT_STAGE"
[Unit]
Description=Telegram Bot Agent for Server Monitoring (Gunicorn)
After=network.target

[Service]
User=$AGENT_USER
Group=$AGENT_USER
WorkingDirectory=$RELEASE
EnvironmentFile=$ENV_FILE
ExecStart=$RELEASE/venv/bin/gunicorn --workers 1 --bind $LISTEN_ADDR:5000 agent:app
Restart=always
RestartSec=3
# Агент только читает телеметрию — привилегии ему не нужны ни в каком виде.
NoNewPrivileges=yes
CapabilityBoundingSet=
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectControlGroups=yes
ProtectKernelTunables=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
EOF

echo_success "Файл сервиса создан."

# 6. Запуск сервиса
echo_info "Перезагрузка systemd и запуск сервиса..."
systemd-analyze verify --recursive-errors=no "$UNIT_STAGE"
UNIT_PATH="/etc/systemd/system/$SERVICE_NAME"
if [ -e "$UNIT_PATH" ]; then
    install -m 644 "$UNIT_PATH" "$RELEASE/previous.service"
fi
UNIT_NEW="/etc/systemd/system/.$SERVICE_NAME.new"
install -m 644 "$UNIT_STAGE" "$UNIT_NEW"
mv -- "$UNIT_NEW" "$UNIT_PATH"
if ! systemctl daemon-reload || ! systemctl restart "$SERVICE_NAME" ||
        ! systemctl is-active --quiet "$SERVICE_NAME"; then
    if [ -f "$RELEASE/previous.service" ]; then
        install -m 644 "$RELEASE/previous.service" "$UNIT_NEW"
        mv -- "$UNIT_NEW" "$UNIT_PATH"
        systemctl daemon-reload
        systemctl restart "$SERVICE_NAME"
    else
        systemctl stop "$SERVICE_NAME"
        unlink "$UNIT_PATH"
        systemctl daemon-reload
    fi
    echo_error "Агент не запустился. Выполнен возврат к предыдущей установке."
fi
systemctl enable "$SERVICE_NAME" > /dev/null
echo_success "Сервис агента запущен и добавлен в автозагрузку. Адрес: $LISTEN_ADDR:5000."
