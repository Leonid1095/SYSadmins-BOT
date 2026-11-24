#!/usr/bin/env python3
"""Доставка разбора владельцу — с кнопками вариантов.

Кнопка не исполняет действие. Она лишь называет боту номер варианта внутри
инцидента; что этот номер значит, бот прочитает из verdict.json, а исполнит
root-хелпер, который заново всё проверит. Поэтому в callback_data нет ни команд,
ни имён целей: перехваченная или подделанная кнопка не даёт ничего сверх того,
что уже разрешено каталогом.

Токен берём из окружения — его отдаёт systemd через EnvironmentFile, не открывая
процессу сам файл.
"""

import html
import re
import time
import safe_files
from ai import scrub
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import alert_settings  # noqa: E402

API = "https://api.telegram.org"
TIMEOUT = 20

SEVERITY_MARK = {"crit": "🔴", "warn": "🟡", "info": "🔵", "resolved": "🟢"}
KIND_NAME = {
    "disk": "Диск", "memory": "Память", "cpu": "Процессор",
    "temperature": "Температура", "systemd": "Служба", "docker": "Контейнер",
    "http": "Сайт", "cert": "Сертификат", "smart": "Здоровье диска",
    "remote": "Удалённый сервер",
    "plgamesbot": "Канал", "plgamesbot_public": "Витрина",
    "civ4": "Рассинхрон в игре",
}

# Для этих видов ключ совпадает с названием и повторять его незачем: строка
# «Память: memory — ...» выглядела отладочным выводом, а не сообщением человеку.
KIND_IS_THE_KEY = {"memory", "cpu", "temperature"}

# А здесь наоборот: имя объекта владелец придумал сам, и оно говорит больше
# любого нашего слова. «Удалённый сервер Второй сервер» — не название, а склейка.
KEY_IS_ENOUGH = {"remote"}

# У сайтов и сертификатов ключ — полный URL. Схема и хвостовой слэш в строке
# уведомления не несут ничего: домен и так узнаётся.
def short_target(key):
    return re.sub(r"^https?://", "", str(key)).rstrip("/")


def subject_of(event):
    """О чём эта строка — словами. Общее для уведомления и для напоминания,
    иначе одно и то же событие называлось бы в них по-разному."""
    kind_id = event.get("kind")
    kind = KIND_NAME.get(kind_id, kind_id or "?")
    key = str(event.get("key") or "")

    if kind_id in KEY_IS_ENOUGH and key:
        return key
    if kind_id in KIND_IS_THE_KEY or key == kind_id or not key:
        return kind
    if kind_id in ("http", "cert"):
        return f"{kind} {short_target(key)}"
    return f"{kind} {KEY_NAME.get(key, key)}"

# Внутренние имена целей, у которых есть человеческое название.
KEY_NAME = {"root": "корневого раздела", "hdd": "с бэкапами"}

# Куда переехало состояние — словами. Владельцу важно не название полосы,
# а направление: стало хуже или отпустило.
DIRECTION = {
    "ok": "вернулось в норму",
    "warn": "стало хуже",
    "crit": "стало плохо",
    "resolved": "вернулось в норму",
    "flapping": "скачет туда-сюда",
}


def esc(value):
    """Экранируем три символа, а не четыре: кавычка в тексте безвредна, а
    &quot; вместо неё владелец читает как мусор в цитате из лога."""
    return html.escape(str(value), quote=False)


def describe_event(event):
    """Одна строка «что изменилось», написанная для человека."""
    mark = SEVERITY_MARK.get(event.get("severity"), "•")
    subject = f"<b>{esc(subject_of(event))}</b>"

    # У списочных событий направление уже сидит в самом описании: «упала»,
    # «снова запущен». Приписывать к нему «стало плохо» — говорить дважды.
    where = "" if event.get("list_field") else \
        DIRECTION.get(event.get("to") or event.get("severity"), "")
    if event.get("severity") == "resolved" and event.get("to") == "warn" and where:
        mark = SEVERITY_MARK["warn"]
        where = "стало лучше, предупреждение ещё действует"
    detail = str(event.get("detail") or "")

    line = f"{mark} {subject}"
    if where:
        line += f" — {where}"
    if detail:
        line += f": {esc(detail)}"
    return line


def _proxy_opener():
    """Telegram у провайдера заблокирован — ходим тем же мостом, что и бот."""
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if not proxy:
        return urllib.request.build_opener()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({"https": proxy, "http": proxy}))


def api_call(token, method, payload):
    data = urllib.parse.urlencode(
        {k: v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
         for k, v in payload.items() if v is not None}
    ).encode()
    req = urllib.request.Request(f"{API}/bot{token}/{method}", data=data)
    try:
        with _proxy_opener().open(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        try:
            return json.loads(exc.read(65536).decode() or "{}")
        except (ValueError, UnicodeError):
            return {"ok": False, "description": f"Telegram HTTP {exc.code}"}
    except Exception as exc:
        return {"ok": False, "description": scrub(f"{type(exc).__name__}: {exc}")}


def render(result):
    """Собирает текст уведомления. HTML, а не MarkdownV2: экранировать надо
    ровно три символа, и содержимое логов не превратит сообщение в кашу.

    Порядок — как в суточной сводке (`ops/report-format/FORMAT.md`): сначала
    вывод, потом что можно сделать, и только потом техническая часть, свёрнутая
    под спойлер. Кнопки под сообщением списком не читаются: у кнопки есть
    только название, а «почему» живёт в вердикте — значит, без блока в тексте
    владелец видит четыре названия без объяснений.
    """
    verdict = result["verdict"]
    mark = SEVERITY_MARK.get(verdict["severity"], "⚪️")
    options = verdict.get("options") or []

    lines = [f"{mark} <b>{esc(verdict['headline'])}</b>", ""]
    if verdict.get("explanation"):
        lines += [esc(verdict["explanation"]), ""]

    # Пометка о слабом разборе. Крит разбирается сильной моделью, но суточный
    # потолок таких разборов конечен, и владелец должен знать, что этот разбор
    # сделан обычной моделью, — иначе он поверит ему ровно так же. Ставим
    # сразу после вывода: это меняет доверие ко всему дальше.
    if result.get("meta", {}).get("crit_budget_exhausted"):
        lines += ["<i>Суточный запас усиленных разборов исчерпан — "
                  "это разбор обычной моделью.</i>", ""]

    # Что можно сделать — до технической части.
    actions = [o for o in options if o.get("action") != "nothing"]
    nothing = next((o for o in options if o.get("action") == "nothing"), None)
    if actions or nothing:
        lines.append("<b>Что можно сделать:</b>")
        for option in actions:
            why = esc(option.get("why") or "")
            label = esc(option.get("label") or option.get("action") or "")
            lines.append(f"• {label}" + (f" — {why}" if why else ""))
        if nothing:
            label = esc(nothing.get("label") or "Ничего не делать")
            lines.append(f"• {label}")
        lines.append("")

    # Техническая часть — под спойлер. Это то, по чему ничего не решается:
    # владелец открывает её, только если захотел копнуть.
    lines.append("<i>Что изменилось:</i>")
    lines.append("<tg-spoiler>")
    for event in result.get("events", [])[:8]:
        lines.append(describe_event(event))
    lines.append("</tg-spoiler>")

    # Подсказка про диалог. Без неё возможность не существует: владелец не
    # догадается, что на сообщение бота вообще можно отвечать.
    lines += ["", "<i>Ответьте на это сообщение, чтобы спросить подробнее.</i>"]
    # Идентификатор нужен не только для порядка: по нему бот находит инцидент,
    # когда владелец отвечает на сообщение. Отдельного хранилища для связи
    # «сообщение → инцидент» поэтому не требуется.
    lines += [f"<code>{esc(result['incident'])}</code>"]
    return "\n".join(lines)


def keyboard(result):
    """Кнопки вариантов. В callback_data — только номер варианта."""
    incident = result["incident"]
    rows = []
    for index, option in enumerate(result["verdict"]["options"]):
        rows.append([{
            "text": option["label"],
            "callback_data": f"wd:{incident}:{index}",
        }])
    return {"inline_keyboard": rows} if rows else None


PENDING_DIR = os.path.join(os.environ.get("WATCHDOG_STATE_DIR", "/var/lib/watchdog"),
                           "pending-notifications")
PENDING_KEEP_SECONDS = 24 * 3600


def _message_text(result):
    text = render(result)
    # Telegram counts characters after entity parsing. A conservative fallback
    # keeps valid HTML and the incident ID even for large batches/long details.
    plain = html.unescape(re.sub(r"<[^>]*>", "", text))
    if len(plain.encode("utf-16-le")) // 2 <= 3800:
        return text
    incident = str(result["incident"])
    return esc(plain[:1500]) + "\n…\n" + f"<code>{esc(incident)}</code>"


def main():
    result = json.load(sys.stdin)
    if not alert_settings.load()["enabled"]:
        return 0
    if result.get("analysed"):
        os.makedirs(PENDING_DIR, mode=0o750, exist_ok=True)
        name = str(result.get("incident", ""))
        if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z(?:-[0-9]{1,3})?", name):
            print("notify: некорректный ID инцидента", file=sys.stderr)
            return 1
        safe_files.atomic_json(os.path.join(PENDING_DIR, name + ".json"), result)

    token = os.environ.get("TELEGRAM_TOKEN", "")
    owner = os.environ.get("OWNER_ID", "")
    if not token or not owner:
        print("notify: TELEGRAM_TOKEN или OWNER_ID не заданы", file=sys.stderr)
        return 1
    try:
        names = sorted(os.listdir(PENDING_DIR))
    except FileNotFoundError:
        return 0
    status = 0
    for name in names[:5]:
        path = os.path.join(PENDING_DIR, name)
        if not name.endswith(".json"):
            continue
        try:
            if time.time() - os.stat(path, follow_symlinks=False).st_mtime > PENDING_KEEP_SECONDS:
                os.unlink(path)
                continue
            pending = safe_files.read_json(path, limit=2_000_000)
            response = api_call(token, "sendMessage", {
                "chat_id": owner,
                "text": _message_text(pending),
                "parse_mode": "HTML",
                "reply_markup": keyboard(pending),
                "disable_web_page_preview": "true",
            })
            if not response.get("ok"):
                print(f"notify: не доставлено — {scrub(str(response.get('description')))}",
                      file=sys.stderr)
                status = 1
                continue
            message_id = response["result"]["message_id"]
            remember(pending.get("incident_dir"), message_id)
            os.unlink(path)
            print(json.dumps({"delivered": True, "incident": pending["incident"],
                              "message_id": message_id}, ensure_ascii=False))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"notify: сбой очереди — {scrub(str(exc))}", file=sys.stderr)
            status = 1
    return status


def remember(incident_dir, message_id):
    """Кладёт номер сообщения рядом с вердиктом. Не вышло — не беда:
    напоминание уйдёт отдельным сообщением, а не пропадёт."""
    if not incident_dir:
        return
    path = os.path.join(incident_dir, "message.json")
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"message_id": message_id}, f)
        os.chmod(path, 0o640)
    except OSError as exc:
        print(f"notify: номер сообщения не сохранён — {exc}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
