# Внешний контроль доступности PLGames

Контур работает на отдельном узле с собственными DNS и выходом в интернет.
Он каждую минуту делает HTTPS-запрос к публичным адресам центра и двум
контрольным адресам за пределами центра. Внешний наблюдатель пользуется
обычной проверкой TLS, принимает только HTTP 2xx и следует редиректам
в пределах исходного домена. Запрос просит свежий ответ через
`Cache-Control: no-cache`. При выборе новой цели подтвердите с наблюдателя,
что запрос действительно достигает центра и результат не живёт
в независимом публичном кэше.

## Сигналы и доставка

- Инцидент открывается после трёх последовательных проверок, если три из
  четырёх целей недоступны, а хотя бы один контрольный адрес отвечает.
  Это подтверждает внешнюю недоступность из точки наблюдения. Причину
  проверяют по консоли или по независимому маршруту.
- Поломка всех контрольных адресов сбрасывает серию измерений. Уже открытый
  инцидент остаётся открытым. Одной пробы после восстановления недостаточно.
  Для закрытия нужны две доступные пробы подряд. Возвращение ниже порога
  недоступности отображается с явным числом ответивших сервисов.
- О каждом открытом инциденте доставляется одна сводка после подтверждения
  Telegram. Сбой транспорта сохраняет очередь и повтор откладывается
  с нарастающей паузой. Отправитель допускает до трёх новых инцидентов за
  час и не делает запросы доставки чаще раза в 45 секунд. После
  восстановления Сторож редактирует исходную
  сводку. Инцидент, закрывшийся до доставки, остаётся только в состоянии
  наблюдения. При разрыве соединения после приёма запроса Telegram может
  доставить повтор, поскольку Bot API не предоставляет ключ идемпотентности.
- Состояние находится в `/var/lib/plgames-external-watch/state.json`.
  Рабочая диагностика доступна в журнале `plgames-external-watch.service`.
  Отдельный отправитель принимает только свежий снимок с ожидаемыми
  проверками. Он хранит подтверждённый `message_id` и очередь повторов в
  `/var/lib/plgames-external-watch-dispatch/receipts.json`. Его журнал
  доступен по имени `plgames-external-watch-dispatch.service`.

## Установка наблюдателя

На независимом Linux-узле с Python 3.10+ и systemd выполните от root
из этого каталога. Новый файл настроек проверьте до включения таймера.

```sh
install -d -m 0755 /usr/local/libexec/plgames-external-watch /etc/plgames-external-watch
install -m 0755 external_watch.py /usr/local/libexec/plgames-external-watch/external_watch.py
install -m 0644 settings.example.json /etc/plgames-external-watch/settings.json
install -m 0644 plgames-external-watch.service plgames-external-watch.timer /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/plgames-external-watch.service /etc/systemd/system/plgames-external-watch.timer
python3 /usr/local/libexec/plgames-external-watch/external_watch.py --probe-only
systemctl daemon-reload
systemctl enable --now plgames-external-watch.timer
```

Таймер запускает программу от изолированной динамической учётной записи
с записью только в каталог состояния. Учётная запись пробника не получает
учётные данные Telegram. При обновлениях сохраните действующий
`settings.json`. Одноразовая команда `--probe-only` подходит для
подтверждения целей. Проверьте журнал после двух тиков таймера.

## Подключение независимого Telegram

Отправитель работает отдельной службой с изолированной динамической
учётной записью. systemd передаёт ей снимок наблюдений и реквизиты только
на время запуска. Для существующего одобренного отправителя на узле
можно использовать локальный файл root (режим `0600`) с полями
`TG_TOKEN` и `TG_CHAT`. Служба читает эти поля как строки. Для
отдельного бота укажите root-файл JSON с полями `token` и целочисленным
`chat_id`. Реквизиты остаются вне Git, аргументов процесса и журнала.

Установите отправитель и файлы systemd из этого каталога.

```sh
install -m 0755 external_dispatch.py /usr/local/libexec/plgames-external-watch/external_dispatch.py
install -m 0644 plgames-external-watch-dispatch.service plgames-external-watch-dispatch.timer /etc/systemd/system/
install -d -m 0755 /etc/systemd/system/plgames-external-watch-dispatch.service.d
```

Добавьте drop-in отправителя с одним из вариантов `LoadCredential`.
Путь к существующему локальному файлу задаётся при установке.

```ini
[Service]
LoadCredential=telegram-env:/etc/approved-sender/telegram.env
```

Для отдельного JSON-файла используйте
`LoadCredential=telegram:/etc/plgames-external-watch/telegram.json`.
Откройте чат с выбранным ботом. Перед включением таймера проверьте
доступность бота и чата. Команда обращается только к `getMe` и `getChat`.

```sh
systemd-run --wait --pipe --quiet --property=DynamicUser=yes \
  --property=LoadCredential=telegram-env:/etc/approved-sender/telegram.env \
  /usr/bin/python3 /usr/local/libexec/plgames-external-watch/external_dispatch.py --check-transport
systemd-analyze verify /etc/systemd/system/plgames-external-watch-dispatch.service /etc/systemd/system/plgames-external-watch-dispatch.timer
systemctl daemon-reload
systemctl enable --now plgames-external-watch-dispatch.timer
```

При отключении остановите оба таймера командой
`systemctl disable --now plgames-external-watch-dispatch.timer plgames-external-watch.timer`.
Локальные тесты выполняются командой
`python3 -m unittest discover -s ops/external-watch`. Они проверяют полный
отказ наблюдаемых адресов, потерю контрольной пробы, восстановление,
подтверждение Telegram и повтор при отказе доставки на заглушках.

## Приёмка 28 ноября 2026

Оба таймера включены на узле в Нидерландах. Четыре целевых запроса дали
HTTP 200 по прямому соединению с публичным входом центрального хоста.
Обе независимые контрольные цели дали HTTP 200. Сервер прислал
`no-store` для OpenTeam и страницы входа OmniRoute. Проверка Telegram
через действующий локальный источник подтвердила бота и чат. Сценарий
доставки, повтор и редактирование после восстановления проверены
на заглушках. Синтетических сообщений в боевой чат не отправляли.
