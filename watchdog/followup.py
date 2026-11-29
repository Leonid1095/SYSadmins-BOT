#!/usr/bin/env python3
"""Дожим: напоминание о крите, на который никто не ответил.

Зачем это вообще. Критичный инцидент был ровно одним сообщением. Не заметили
ночью — тишина: никто не напомнит, а через две недели каталог инцидента
вычистится вместе с разбором. При этом аудит фиксирует нажатия, то есть
молчание владельца ничем не отличалось от «принял к сведению».

Как устроено. У инцидента появляется состояние:

    new → acknowledged (нажата любая кнопка или задан вопрос)
        → closed       (объект вернулся в норму сам)

Пока крит в `new`, напоминание уходит с растущей паузой — 10 мин, 30 мин, час,
дальше каждые три часа, не больше шести раз, потом сторож сообщает, что
перестаёт напоминать. В каждом напоминании — сколько прошло времени и
**сдвинулось ли что-нибудь**: «диск ушёл с 94% на 96%» полезнее, чем повтор
исходного текста.

Признак «отреагировал» не хранится отдельно, а выводится из следов, которые
владелец уже оставляет: `choices.jsonl` (нажатие, включая «ничего не делать») и
`dialogue.jsonl` (вопрос аналитику). Второй писатель через границу прав нам не
нужен — эти файлы пишет бот, а дожим их только читает.

Признак «закрылось само» берётся из снимка сторожа: `state.json` содержит и
текущие полосы, и последние факты, то есть ровно то, по чему делался вывод о
поломке. Отдельный опрос системы не нужен и был бы вторым источником правды.

> Известное ограничение, принятое сознательно. Напоминания идут тем же каналом,
> что и первое сообщение: Telegram через мост на 127.0.0.1:18443. Отвалится мост
> или сеть — не придёт ни исходное сообщение, ни один дожим. Запасной канал
> (ntfy/email) обвязан в monitor.sh и сторожем не используется. Отдельно: при
> по-настоящему умирающей машине сторож может не запуститься вовсе — на этот
> случай остаётся более грубый, но живучий monitor.sh из root-крона.
"""

import json
import os
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import alert_policy  # noqa: E402
import safe_files  # noqa: E402
import delta   # noqa: E402 — названия состояний общие с уведомлением
import notify  # noqa: E402 — доставка и разбор события общие с первым сообщением

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import alert_settings  # noqa: E402

STATE_DIR = os.environ.get("WATCHDOG_STATE_DIR", "/var/lib/watchdog")
STATE_FILE = os.path.join(STATE_DIR, "state.json")
INCIDENTS_DIR = os.path.join(STATE_DIR, "incidents")

# One reminder after a sustained critical incident. An old alert is never
# reactivated when the bot restarts or the channel comes back.
SCHEDULE = (30 * 60,)
STALE_AFTER = 4 * 3600
EDIT_AFTER = 24 * 3600

# Единицы измерения по имени поля — чтобы «94» превращалось в «94%», а не в
# голое число рядом со словом «было».
UNITS = {
    "pct": "%", "used_pct": "%", "swap_pct": "%", "load_per_core_pct": "%",
    "cpu_c": "°C", "disk_pct": "%", "mem_pct": "%", "cpu_pct": "%", "util_pct": "%",
}


# --- Адресация значений в снимке --------------------------------------------

def _split_slot(slot):
    """Разбирает адрес объекта на голову и остаток.

    Разбирать целиком по точкам нельзя: в адресе сертификата и сайта сидит URL,
    а в нём точек сколько угодно."""
    head, _, rest = (slot or "").partition(".")
    return head, rest


def value_at(slot, facts):
    """Текущее значение объекта по его адресу из события.

    Возвращает пару (значение, имя поля) или (None, None), если в снимке такого
    объекта уже нет — например, сайт убрали из списка проверяемых.
    """
    head, rest = _split_slot(slot)
    if not head or not rest:
        return None, None

    if head == "cert":
        entry = (facts.get("endpoints") or {}).get(rest) or {}
        return entry.get("cert_days"), "cert_days"
    if head == "http":
        entry = (facts.get("endpoints") or {}).get(rest) or {}
        return entry.get("http"), "http"
    if head == "smart":
        return (facts.get("smart") or {}).get(rest), "smart"
    if head in alert_policy.STATUS_ROWS:
        row = (facts.get(head) or {}).get(rest) or {}
        return row.get("detail"), head
    if head == "civ4":
        row = (facts.get("civ4") or {}).get(rest) or {}
        episodes = row.get("episodes") or []
        if episodes:
            seconds = max(int(episode.get("sec") or 0) for episode in episodes)
            return f"рассинхрон до {seconds // 60} мин", "civ4"
        return "рассинхрона нет", "civ4"
    if head == "remote":
        name, _, field = rest.rpartition(".")
        entry = (facts.get("remote") or {}).get(name) or {}
        return entry.get(field), field

    # Числовые разделы: "disk.root.pct", "memory.memory.used_pct".
    name, _, field = rest.rpartition(".")
    section = facts.get(head)
    if not isinstance(section, dict) or not field:
        return None, None
    if name == head:                      # память и процессор лежат плоско
        return section.get(field), field
    entry = section.get(name)
    return (entry.get(field) if isinstance(entry, dict) else None), field


def _fmt(field, value):
    if value is None:
        return "нет данных"
    if field == "reachable":
        return "данные поступают" if value else "данные не поступают"
    if field == "cert_days":
        return f"{value} дн."
    if field == "http":
        return "сайт отвечает" if alert_policy.http_ok(value) else "сайт не проходит проверку"
    return f"{value}{UNITS.get(field, '')}"


# --- Состояние объекта прямо сейчас -----------------------------------------

def still_broken(event, bands, facts):
    """Missing observations leave the incident open."""
    if event.get("severity") == "resolved":
        return False
    return alert_policy.band_at(event, bands, facts) != "ok"


def movement(event, then_facts, now_facts):
    """Одна строка: сдвинулось ли что-нибудь с момента инцидента."""
    subject = notify.alert_subject(event)
    key = str(event.get("key") or "")

    list_field = event.get("list_field")
    if list_field:
        section = (now_facts.get(event.get("kind")) or {}).get(list_field) or []
        if key in section:
            return f"{subject} — {notify.alert_detail(event)}"
        # Без «сам»: у службы и контейнера разный род, и приписка ломалась бы
        # грамматикой на ровном месте. «Снова работает» и так говорит о том,
        # что вмешательства не было.
        return f"{subject}: {delta.describe_list(list_field, True)}"

    slot = event.get("slot")
    if not slot:
        return f"{subject} — {notify.alert_detail(event)}"

    was, field = value_at(slot, then_facts)
    now, field_now = value_at(slot, now_facts)
    field = field_now or field
    if now is None:
        return f"{subject} — свежих данных пока нет."
    if field in ("http", "reachable", "smart") or field in alert_policy.STATUS_ROWS:
        return f"{subject} — {notify.alert_detail(event)}"
    if was == now:
        return f"{subject}: без изменений, {_fmt(field, now)}"
    return f"{subject}: было {_fmt(field, was)}, сейчас {_fmt(field, now)}"


# --- Учёт напоминаний --------------------------------------------------------

def _read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return default


def _write_json(path, data, mode=0o640):
    safe_files.atomic_json(path, data, mode)


def acknowledged(incident_dir):
    """Владелец как-то отреагировал: нажал кнопку или спросил.

    Оба следа оставляет бот, дожим их только читает. Отдельного признака не
    заводим: он немедленно разошёлся бы с этими файлами.
    """
    for name in ("choices.jsonl", "dialogue.jsonl"):
        path = os.path.join(incident_dir, name)
        try:
            if os.path.getsize(path) > 0:
                return True
        except OSError:
            continue
    return False


def _created_ts(result, incident_dir):
    stamp = result.get("created_at")
    if stamp:
        try:
            return datetime.fromisoformat(stamp).timestamp()
        except ValueError:
            pass
    try:
        return os.path.getmtime(os.path.join(incident_dir, "verdict.json"))
    except OSError:
        return time.time()


def humanize(seconds):
    minutes = int(seconds // 60)
    if minutes < 60:
        return f"{minutes} мин"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} ч" + (f" {minutes} мин" if minutes else "")
    days, hours = divmod(hours, 24)
    return f"{days} сут" + (f" {hours} ч" if hours else "")


# --- Сообщения ---------------------------------------------------------------

def render_reminder(result, moves, elapsed, is_last):
    lines = [f"🔴 <b>Проблема остаётся {humanize(elapsed)}</b>", ""]
    lines.extend(f"• {notify.esc(move)}" for move in moves[:5])
    lines += ["", "<i>Ответьте на сообщение, если нужны подробности.</i>", notify.incident_ref(result)]
    return "\n".join(lines)


def edit_status(token, owner, message_id, result, bands, facts, recovered):
    title = "Работа восстановлена" if recovered else "Стало лучше. Проблема ещё остаётся"
    mark = "🟢" if recovered else "🟡"
    lines = [f"{mark} <b>{title}</b>", ""]
    for event in result["events"][:5]:
        subject = notify.esc(notify.alert_subject(event))
        if recovered:
            lines.append(f"• {subject}")
        else:
            band = alert_policy.band_at(event, bands, facts)
            if band == "warn":
                lines.append(f"• {notify.esc(movement(event, {}, facts))}")
    lines.extend(["", notify.incident_ref(result)])
    response = notify.api_call(token, "editMessageText", {
        "chat_id": owner, "message_id": message_id, "text": "\n".join(lines),
        "parse_mode": "HTML", "reply_markup": {"inline_keyboard": []},
    })
    if response.get("ok"):
        return True
    description = str(response.get("description", "")).lower()
    return any(text in description for text in (
        "message is not modified", "message to edit not found", "message can't be edited",
    ))


def send(token, owner, text, reply_to=None, keyboard=None):
    response = notify.api_call(token, "sendMessage", {
        "chat_id": owner,
        "text": text,
        "parse_mode": "HTML",
        "reply_to_message_id": str(reply_to) if reply_to else None,
        "reply_markup": keyboard,
        "disable_web_page_preview": "true",
    })
    if not response.get("ok"):
        print(f"followup: не доставлено — {response.get('description')}", file=sys.stderr)
        return None
    return response["result"]["message_id"]


# --- Основной проход ---------------------------------------------------------

def due(track, created_ts, now):
    """Пора ли напоминать и последнее ли это напоминание."""
    sent = track.get("sent", 0)
    if sent >= len(SCHEDULE):
        return False, False
    since = track.get("last_at") or created_ts
    if now - since < SCHEDULE[sent]:
        return False, False
    return True, sent + 1 == len(SCHEDULE)


def attach_diagnosis(result, events, original, now, token, owner):
    import duty

    previous = result.get("duty_decision") or {}
    diagnosis, review = duty.reports(result["incident"], events, now)
    fresh_diagnosis = diagnosis and not previous.get("diagnosis")
    fresh_review = review.get("status") == "reviewed" and previous.get("review", {}).get("status") != "reviewed"
    if not (fresh_diagnosis or fresh_review):
        return
    amended = dict(result, duty_decision=duty.decision(
        result, diagnosis or previous.get("diagnosis", {}), review or previous.get("review", {})))
    reply = notify.api_call(token, "editMessageText", {
        "chat_id": owner, "message_id": original, "text": notify._message_text(amended),
        "parse_mode": "HTML", "reply_markup": notify.keyboard(amended),
        "disable_web_page_preview": "true",
    })
    if reply.get("ok") or "message is not modified" in str(reply.get("description", "")).lower():
        _write_json(os.path.join(result["incident_dir"], "verdict.json"), amended)
        duty.record(amended, "notified", amended["duty_decision"]["question"], now)


def process(incident_dir, bands, facts, now, token, owner, reminded=None):
    import duty

    result = _read_json(os.path.join(incident_dir, "verdict.json"))
    if not isinstance(result, dict) or "verdict" not in result:
        return "нет вердикта"

    path = os.path.join(incident_dir, "followup.json")
    track = _read_json(path, {}) or {}
    if track.get("state") in ("closed", "stale"):
        return track["state"]

    observed = (result.get("events") or []) + (result.get("awaiting_data") or [])
    events = [event for event in observed
              if event.get("severity") in ("crit", "warn")]
    if not events:
        return "нет событий"
    elapsed = now - _created_ts(result, incident_dir)
    receipt = _read_json(os.path.join(incident_dir, "message.json"), {}) or {}
    original = receipt.get("message_id")
    if elapsed > EDIT_AFTER:
        track.update(state="stale", at=now)
        _write_json(path, track)
        return "просрочен"

    current = [alert_policy.band_at(event, bands, facts) for event in events]
    if original and duty.enabled():
        decision = result.get("duty_decision")
        if decision and not duty.read(os.path.join(incident_dir, "duty.json")):
            duty.record(result, "notified", decision["question"], now)
        verified = {alert_policy.target_id(event) for event, band in zip(events, current) if band == "ok"}
        recorded = set(track.get("verified_recovered") or ())
        if verified - recorded:
            track["verified_recovered"] = sorted(recorded | verified)
            _write_json(path, track)
    if all(band == "ok" for band in current):
        if result.get("duty_decision"):
            duty.record(result, "recovered", "Рабочая функция подтверждена свежими данными.", now)
        if original and not edit_status(token, owner, original, result, bands, facts, recovered=True):
            return "не доставлено"
        track.update(state="closed", at=now)
        _write_json(path, track)
        return "closed"

    informational = all(option.get("action") == "nothing"
                        for option in result.get("verdict", {}).get("options", []))
    if (original and duty.enabled() and result.get("meta", {}).get("fact_only") and informational
            and all(band in ("warn", "crit") for band in current)
            and not acknowledged(incident_dir)):
        attach_diagnosis(result, events, original, now, token, owner)

    was_critical = any(event.get("severity") == "crit" for event in events)
    if not was_critical:
        return "не крит"
    if None in current and "crit" not in current:
        return "нет данных"
    if "crit" not in current:
        if original and track.get("displayed_band") != "warn":
            if not edit_status(token, owner, original, result, bands, facts, recovered=False):
                return "не доставлено"
            track["displayed_band"] = "warn"
            _write_json(path, track)
        return "предупреждение"
    if track.get("state") == "acknowledged":
        return "acknowledged"
    if acknowledged(incident_dir):
        track.update(state="acknowledged", at=now)
        _write_json(path, track)
        return "acknowledged"
    if track.get("sent", 0) >= len(SCHEDULE):
        return "exhausted"
    if elapsed > STALE_AFTER:
        return "окно напоминаний прошло"
    since = max(receipt.get("sent_at", 0), _created_ts(result, incident_dir))
    if not original or not due(track, since, now)[0]:
        return "ждём"

    active = [event for event, band in zip(events, current) if band == "crit"]
    keys = {alert_policy.target_id(event) for event in active}
    if reminded is not None and keys <= reminded:
        track.update(state="exhausted", sent=1, at=now)
        _write_json(path, track)
        return "exhausted"
    then = _read_json(os.path.join(incident_dir, "facts.json"), {}) or {}
    then_facts = then.get("facts") if isinstance(then.get("facts"), dict) else then
    moves = [movement(event, then_facts, facts) for event in active]
    message_id = send(token, owner, render_reminder(result, moves, elapsed, True),
                      reply_to=original, keyboard=notify.keyboard(result))
    if message_id is None:
        return "не доставлено"

    if reminded is not None:
        reminded.update(keys)
    track.update(sent=1, last_at=now, reply_to=original, state="exhausted")
    _write_json(path, track)
    return "напомнили"


def main():
    if not alert_settings.load()["enabled"]:
        return 0
    token = os.environ.get("TELEGRAM_TOKEN", "")
    owner = os.environ.get("OWNER_ID", "")
    if not token or not owner:
        print("followup: TELEGRAM_TOKEN или OWNER_ID не заданы", file=sys.stderr)
        return 1

    state = _read_json(STATE_FILE, {}) or {}
    bands, facts = state.get("bands") or {}, state.get("facts") or {}
    if not bands:
        # Снимка нет — судить не о чем. Молчим, а не напоминаем вслепую.
        return 0

    now = time.time()
    try:
        names = sorted(os.listdir(INCIDENTS_DIR), reverse=True)
    except OSError:
        return 0

    done = {}
    reminded = set()
    for name in names:
        path = os.path.join(INCIDENTS_DIR, name)
        if not os.path.isdir(path):
            continue
        try:
            done[name] = process(path, bands, facts, now, token, owner, reminded)
        except Exception as exc:   # один битый инцидент не должен глушить остальные
            print(f"followup: {name}: {type(exc).__name__}: {exc}", file=sys.stderr)
            done[name] = "сбой"

    interesting = {k: v for k, v in done.items()
                   if v in ("напомнили", "closed", "acknowledged", "сбой", "не доставлено")}
    if interesting:
        print(json.dumps(interesting, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
