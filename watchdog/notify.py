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

from datetime import datetime, timezone
import html
import re
import time
import safe_files
import alert_policy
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
    "civ4": "Civilization",
    "coverage": "Мониторинг", "offsite": "Резервная копия", "restart_loop": "Служба",
    "external_sites": "Доступ снаружи", "pilot": "Локальный агент",
}

# Для этих видов ключ совпадает с названием и повторять его незачем: строка
# «Память: memory — ...» выглядела отладочным выводом, а не сообщением человеку.
KIND_IS_THE_KEY = {"memory", "cpu", "temperature"}

# А здесь наоборот: имя объекта владелец придумал сам, и оно говорит больше
# любого нашего слова. «Удалённый сервер Второй сервер» — не название, а склейка.
KEY_IS_ENOUGH = {"remote", "coverage", "offsite"}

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
    if kind_id in ("http", "cert", "external_sites"):
        return f"{kind} {short_target(key)}"
    if kind_id == "civ4" and re.fullmatch(r"game\d*", key):
        return f"{kind}, комната {key.removeprefix('game') or '1'}"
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


def plain_notice(result):
    events = result["events"]
    severity = result["verdict"]["severity"]
    titles = {"crit": "Нужно внимание", "warn": "Есть проблема", "resolved": "Работа восстановлена"}
    title = titles.get(severity, "Состояние изменилось")
    lines = [f"{SEVERITY_MARK.get(severity, '⚪️')} <b>{title}</b>", ""]
    for event in events[:4]:
        lines.append(f"• <b>{esc(alert_subject(event))}</b> — {esc(alert_detail(event))}")
    if result.get("awaiting_data"):
        names = ", ".join(esc(alert_subject(event)) for event in result["awaiting_data"][:3])
        lines.append(f"• Пока нет свежих данных по этим проверкам — {names}.")
    if len(events) > 4:
        lines.append(f"• Других изменений — {len(events) - 4}.")
    decision = result.get("duty_decision") or {}
    diagnosis = decision.get("diagnosis") or {}
    if any(str(cause).startswith("Локальный маршрут отвечает.") for cause in diagnosis.get("causes", ())):
        lines += ["", "На самом сервере сайт отвечает. Сбой подтверждён при проверке из интернета."]
    elif diagnosis.get("summary") or diagnosis.get("checks"):
        lines += ["", "Сторож собрал дополнительные данные о сбое."]
    review = result.get("triage") or decision.get("review") or {}
    if review.get("persisted"):
        lines += ["", "Проблема сохраняется после повторной проверки."]
    elif review.get("status") == "reviewed" and review.get("confidence") == "limited":
        lines += ["", "Пока не хватает данных, чтобы понять причину."]
    elif review and review.get("status") != "reviewed":
        lines += ["", "Сторож пока не смог подтвердить причину."]
    if events and severity in ("crit", "warn"):
        first = next((event for event in events if event.get("severity") == "crit"), events[0])
        step = ALERT_STEPS.get(first.get("kind"), "Ответьте на сообщение, чтобы узнать подробности.")
        if first.get("slot") == "offsite.restore":
            step = "Выберите копию для повторной проверки восстановления."
        label = "Нужно ваше решение" if decision.get("question") else "Что делать"
        lines += ["", f"<b>{label}</b>", esc(step)]
    lines += ["", "<i>Ответьте на сообщение, если нужны подробности.</i>", incident_ref(result)]
    return "\n".join(lines)


ALERT_STEPS = {
    "disk": "Решите, что можно перенести с диска, пока на нём есть место.",
    "cpu": "Проверьте, какая задача нагружает сервер и можно ли её отложить.",
    "memory": "Проверьте, какую задачу можно остановить или перенести.",
    "temperature": "Проверьте охлаждение сервера.",
    "systemd": "Запросите причину остановки перед перезапуском службы.",
    "docker": "Запросите причину сбоя перед перезапуском приложения.",
    "restart_loop": "Проверьте, что изменилось перед первым сбоем.",
    "http": "Проверьте, открывается ли сайт у вас.",
    "external_sites": "Проверьте, открывается ли сайт из другой сети.",
    "cert": "Проверьте, когда будет продлена защита соединения с сайтом.",
    "smart": "Проверьте, что резервная копия доступна, и запланируйте проверку диска.",
    "remote": "Проверьте сервер через панель хостинга.",
    "coverage": "Проверьте, можно ли получить данные вручную.",
    "offsite": "Проверьте, когда в последний раз удалось сохранить копию вне сервера.",
    "pilot": "Проверьте службу, которая передаёт данные о сервере.",
    "plgamesbot": "Проверьте, отвечает ли бот в чате канала.",
    "plgamesbot_public": "Проверьте публичный список каналов.",
    "civ4": "Попросите игроков, у которых сбилась игра, переподключиться.",
}


def incident_ref(result):
    return f"<tg-spoiler>Номер события {esc(result['incident'])}</tg-spoiler>"


def alert_subject(event):
    kind = event.get("kind")
    key = str(event.get("key") or "")
    if kind == "disk":
        return {"root": "Системный диск", "hdd": "Диск с резервными копиями"}.get(key, "Диск")
    if kind == "pilot":
        return "Проверки сервера"
    if kind == "offsite":
        return "Проверка восстановления" if event.get("slot") == "offsite.restore" else "Внешняя резервная копия"
    if kind in ("http", "external_sites", "cert"):
        return short_target(key.partition("?")[0]) or "Сайт"
    if kind in ("systemd", "restart_loop", "docker"):
        title = "Приложение" if kind == "docker" else "Служба"
        return f"{title} {key.removesuffix('.service')}" if key else title
    return subject_of(event) if kind in KIND_NAME else "Проверка сервера"


def alert_detail(event):
    kind = event.get("kind")
    detail = str(event.get("detail") or "")
    ended = event.get("to") == "ok" or (event.get("severity") == "resolved" and event.get("to") != "warn")
    if ended:
        return "снова в норме."
    if event.get("flapping"):
        return "работа нестабильна."
    if kind in ("http", "external_sites"):
        code = re.search(r"\bHTTP ([1-5]\d\d)\b", detail)
        if code and code[1] in ("401", "403"):
            return "при проверке сайт отказал в доступе."
        if code and code[1] == "404":
            return "проверяемая страница не открывается."
        return "сайт не прошёл проверку из интернета." if kind == "external_sites" else "сайт не прошёл проверку доступности."
    if kind == "cert":
        days = re.search(r"-?\d+", detail)
        if days and int(days[0]) > 0:
            return f"защиту соединения нужно продлить в ближайшие дни. Осталось дней — {days[0]}."
        return "срок защиты соединения истёк." if days else "не удалось подтвердить срок защиты соединения."
    if kind == "remote" and (event.get("slot", "").endswith(".reachable") or not re.search(r"\d+\s*[%°]", detail)):
        return "сервер перестал присылать данные. Его доступность пока не подтверждена."
    if kind in ("disk", "memory", "cpu", "temperature", "remote"):
        metric = re.search(r"-?\d+(?:[.,]\d+)?\s*[%°]", detail)
        if metric:
            value = metric[0].replace(" ", "")
            if "подкачка" in detail:
                return "оперативная память почти заполнена. Сервер может работать медленнее."
            if value.endswith("°"):
                return f"температура поднялась до {value}C."
            if "памят" in detail:
                return f"оперативная память заполнена на {value}."
            if event.get("slot", "").endswith(".load_per_core_pct"):
                return "задачи ждут, пока освободится процессор."
            if "процессор" in detail:
                return f"нагрузка на процессор высокая. Последний замер — {value}."
            return f"занято {value} места."
    if kind == "offsite" and event.get("slot") == "offsite.restore":
        return "успешное восстановление из резервной копии пока не подтверждено."
    return {
        "systemd": "служба остановилась.",
        "docker": "приложение не отвечает на проверку." if event.get("list_field") == "unhealthy" else "приложение остановилось или не может запуститься.",
        "restart_loop": "служба несколько раз перезапустилась. Стабильная работа пока не подтверждена.",
        "coverage": "данные перестали обновляться. Состояние пока неизвестно.",
        "offsite": "свежая копия вне сервера пока не подтверждена.",
        "smart": "проверка диска обнаружила проблему.",
        "pilot": "не удаётся подтвердить, что служба проверок работает.",
        "plgamesbot": "бот в чате канала перестал подавать признаки работы.",
        "plgamesbot_public": "есть проблема с публичным списком каналов.",
        "civ4": "состояние игры у участников разошлось.",
    }.get(kind, "проверка обнаружила отклонение.")


def render(result):
    """Собирает текст уведомления. HTML, а не MarkdownV2: экранировать надо
    ровно три символа, и содержимое логов не превратит сообщение в кашу.

    Порядок — как в суточной сводке (`ops/report-format/FORMAT.md`): сначала
    вывод, потом что можно сделать, и только потом техническая часть, свёрнутая
    под спойлер. Кнопки под сообщением списком не читаются: у кнопки есть
    только название, а «почему» живёт в вердикте — значит, без блока в тексте
    владелец видит четыре названия без объяснений.
    """
    if result.get("meta", {}).get("fact_only"):
        return plain_notice(result)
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

    return deliver()


def drain():
    """Transfer the durable state outbox before attempting Telegram."""
    import analyst
    import delta

    if not alert_settings.load()["enabled"]:
        return 0
    state = delta.load_state()
    if not state:
        return 1
    entries = state.get("outbox") or []
    for entry in entries:
        name = entry["id"]
        if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z(?:-[0-9]{1,3})?", name):
            raise ValueError("Некорректный ID события в очереди")
        os.makedirs(PENDING_DIR, mode=0o750, exist_ok=True)
        path = os.path.join(PENDING_DIR, name + ".json")
        if not os.path.exists(path):
            result = analyst.prepare_notice(entry)
            safe_files.atomic_json(path, result)
    if entries:
        state["outbox"] = []
        delta.save_state(state)
    analyst.prune_incidents()
    return deliver(state)


def drain_with_health():
    """Record the queue pass and a read-only check of the Telegram route."""
    from delta import STATE_DIR

    status = 1
    try:
        result = drain()
        if result:
            return result
        if alert_settings.load()["enabled"]:
            health = api_call(os.environ.get("TELEGRAM_TOKEN", ""), "getMe", {})
            if health.get("ok") is not True:
                print("notify: Telegram не подтвердил доступность канала", file=sys.stderr)
                return status
        status = 0
        return status
    finally:
        safe_files.atomic_json(os.path.join(STATE_DIR, "delivery-pass.json"),
                               {"ok": status == 0, "checked_at": time.time()})


def deduplicate_pending(notices):
    """Keep only one durable notice for each active target before sending."""
    from analyst import notice_verdict

    assigned, result = set(), []
    for path, notice in notices:
        events = notice["events"]
        unique = [event for event in events if alert_policy.target_id(event) not in assigned]
        if len(unique) != len(events):
            still_unknown = notice.get("awaiting_data") or []
            if unique or still_unknown:
                safe_files.atomic_json(path, dict(notice, events=unique + still_unknown))
            else:
                os.unlink(path)
            if not unique:
                continue
            notice = dict(notice, events=unique, verdict=notice_verdict(unique))
        assigned.update(alert_policy.target_id(event) for event in unique)
        result.append((path, notice))
    return result


def deliver(state=None):
    import duty
    import triage

    token = os.environ.get("TELEGRAM_TOKEN", "")
    owner = os.environ.get("OWNER_ID", "")
    if not token or not owner:
        print("notify: TELEGRAM_TOKEN или OWNER_ID не заданы", file=sys.stderr)
        return 1
    try:
        names = sorted(name for name in os.listdir(PENDING_DIR) if name.endswith(".json"))
    except FileNotFoundError:
        return 0
    managed = state is not None and duty.enabled()
    now = time.time()
    status = 0
    notices = []
    for name in names:
        path = os.path.join(PENDING_DIR, name)
        try:
            pending = safe_files.read_json(path, limit=2_000_000)
            if not isinstance(pending, dict) or not isinstance(pending.get("verdict"), dict):
                raise ValueError("некорректное уведомление")
            if time.time() - os.stat(path, follow_symlinks=False).st_mtime > PENDING_KEEP_SECONDS:
                os.unlink(path)
                continue
            incident_dir = pending.get("incident_dir")
            if incident_dir and os.path.isfile(os.path.join(incident_dir, "message.json")):
                os.unlink(path)
                continue
            if state is not None:
                original = pending
                pending = current_notice(original, state)
                if pending is None:
                    if managed:
                        events = original.get("events") or []
                        verified = events and all(
                            alert_policy.band_at(event, state["bands"], state["facts"]) == "ok"
                            for event in events)
                        duty.record(original, "recovered" if verified else "expired",
                                    "Состояние проверено новым снимком." if verified
                                    else "Истёк срок доставки предупреждения.", now)
                    os.unlink(path)
                    continue
                if not pending:
                    continue
            notices.append((path, pending))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"notify: сбой очереди — {scrub(str(exc))}", file=sys.stderr)
            status = 1

    def priority(item):
        notice = item[1]
        return notice["verdict"].get("severity") != "crit", -len(notice.get("events") or [])

    notices.sort(key=priority)
    if state is not None:
        try:
            notices = deduplicate_pending(notices)
        except (OSError, ValueError) as exc:
            print(f"notify: не удалось убрать повтор — {scrub(str(exc))}", file=sys.stderr)
            return 1
        notices.sort(key=priority)
    attempts = 0
    urgent_reviews = []
    delivered = duty.delivered(
        state["facts"], state["bands"], state.get("recent_transitions") or (),
    ) if managed and notices else {}
    for path, pending in notices:
        if attempts >= 3:
            break
        try:
            reply = None
            if managed:
                pending, reply = prepare_decision(path, pending, delivered, state, now)
                if not pending:
                    continue
            critical = pending["verdict"]["severity"] == "crit"
            meta = pending.get("meta", {})
            if not managed and meta.get("review_group") and not critical:
                report = triage.review(pending)
                if triage.can_wait(pending, report):
                    if time.time() - report["at"] < triage.RECHECK_SECONDS:
                        continue
                    report = dict(report, persisted=True)
                verdict = dict(pending["verdict"], headline="Сторож просит проверить")
                pending = dict(pending, triage=report, verdict=verdict)
            if state is not None and meta.get("fact_only"):
                safe_files.atomic_json(os.path.join(pending["incident_dir"], "verdict.json"),
                                       pending)
            attempts += 1
            response = api_call(token, "sendMessage", {
                "chat_id": owner,
                "text": _message_text(pending),
                "parse_mode": "HTML",
                "reply_markup": keyboard(pending),
                "reply_parameters": {"message_id": reply, "allow_sending_without_reply": True} if reply else None,
                "disable_web_page_preview": "true",
            })
            if not response.get("ok"):
                print(f"notify: не доставлено — {scrub(str(response.get('description')))}",
                      file=sys.stderr)
                status = 1
                if response.get("error_code") == 429:
                    break
                continue
            message_id = response["result"]["message_id"]
            remember(pending.get("incident_dir"), message_id)
            os.unlink(path)
            if managed:
                duty.record(pending, "notified", pending["duty_decision"]["question"], now)
                for event in pending["events"]:
                    delivered[alert_policy.target_id(event)] = {
                        "incident": pending["incident"], "message": message_id, "severity": event["severity"],
                    }
            print(json.dumps({"delivered": True, "incident": pending["incident"],
                              "message_id": message_id}, ensure_ascii=False))
            if not managed and critical and meta.get("review_group"):
                urgent_reviews.append((pending, message_id))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"notify: сбой очереди — {scrub(str(exc))}", file=sys.stderr)
            status = 1
    for pending, message_id in urgent_reviews:
        report = triage.review(pending)
        if report.get("status") != "reviewed":
            continue
        amended = dict(pending, triage=report)
        response = api_call(token, "editMessageText", {
            "chat_id": owner, "message_id": message_id, "text": _message_text(amended),
            "parse_mode": "HTML", "reply_markup": keyboard(amended),
            "disable_web_page_preview": "true",
        })
        if response.get("ok"):
            try:
                safe_files.atomic_json(os.path.join(pending["incident_dir"], "verdict.json"), amended)
            except OSError as exc:
                print(f"notify: разбор не записан — {scrub(str(exc))}", file=sys.stderr)
    return status


def prepare_decision(path, notice, delivered, state, now):
    import duty
    from analyst import notice_verdict

    events, linked = duty.unique_events(notice, delivered)
    if not events:
        unknown = notice.get("awaiting_data") or []
        duty.record(notice, "linked", f"Уже есть карточка {linked[0]['incident']}.", now)
        if unknown:
            safe_files.atomic_json(path, dict(notice, events=unknown))
        else:
            os.unlink(path)
        return None, None

    if len(events) != len(notice["events"]):
        notice = dict(notice, events=events, verdict=notice_verdict(events))
        safe_files.atomic_json(path, dict(notice, events=events + (notice.get("awaiting_data") or [])))
    diagnosis, review = duty.reports(notice["incident"], events, now)
    hold = duty.on_hold(notice, state["facts"], diagnosis, review, now)
    if hold:
        duty.record(notice, "observing", hold, now)
        return None, None
    pending = dict(notice, duty_decision=duty.decision(notice, diagnosis, review))
    duty.record(pending, "requires_owner", pending["duty_decision"]["question"], now)
    reply = linked[0]["message"] if linked else None
    return pending, reply


def current_notice(pending, state):
    """Remove recovered observations, hold unknown ones for the next pass."""
    from analyst import notice_verdict
    from delta import describe, describe_list
    from followup import value_at

    if not pending.get("events"):
        return None
    facts, bands = state["facts"], state["bands"]
    valid, unknown = [], []
    for event in pending["events"]:
        band = alert_policy.band_at(event, bands, facts)
        if band is None:
            if event.get("severity") in ("crit", "warn"):
                unknown.append(event)
        elif band != "ok" and event.get("severity") in ("crit", "warn"):
            detail = event["detail"]
            field = event.get("list_field")
            if event["kind"] == "docker" and band != event["to"]:
                section = facts["docker"]
                field = next((kind for kind in ("unhealthy", "restarting", "stopped")
                              if event["key"] in (section.get(kind) or [])), field)
                detail = describe_list(field, recovered=False)
            if event.get("slot"):
                value, metric = value_at(event["slot"], facts)
                if metric in alert_policy.STATUS_ROWS and value:
                    detail = value
                elif metric == "http":
                    detail = f"Сайт ответил ошибкой HTTP {value}." if value else "Сайт не ответил."
                elif metric in ("pct", "used_pct", "util_pct", "load_per_core_pct",
                                "disk_pct", "mem_pct", "cpu_pct", "cpu_c", "gpu_temp") and value is not None:
                    detail = describe(metric, event["key"], value)
            valid.append(dict(event, to=band, severity=band, detail=detail, list_field=field))
    if not valid:
        return {} if unknown else None

    created = datetime.fromisoformat(pending["created_at"])
    age = (datetime.now(timezone.utc) - created).total_seconds()
    if age > 60 * 60 and all(event["to"] == "warn" for event in valid):
        return None
    # Legacy pending messages contain conclusions tied to the old snapshot.
    meta = {"fact_only": True}
    if pending.get("meta", {}).get("review_group"):
        meta["review_group"] = True
    return dict(pending, events=valid, awaiting_data=unknown, verdict=notice_verdict(valid),
                meta=meta)


def remember(incident_dir, message_id):
    if not incident_dir:
        return
    path = os.path.join(incident_dir, "message.json")
    safe_files.atomic_json(path, {
        "message_id": message_id,
        "sent_at": datetime.now(timezone.utc).timestamp(),
    })


if __name__ == "__main__":
    sys.exit(drain_with_health() if sys.argv[1:] == ["--drain"] else main())
