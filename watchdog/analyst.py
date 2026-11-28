#!/usr/bin/env python3
"""Аналитик на Claude Agent SDK — единственное место, где просыпается модель.

Вызывается только при непустой дельте. В спокойный день этот файл не выполняет
ни строки, и подписка не расходуется.

Что модель может: читать файлы каталога инцидента, куда наши детекторы заранее
сложили факты и добранный контекст. Всё. У неё нет Bash, Write, Edit, сети и
подтягивания пользовательских настроек. Read-only здесь не обещание в промпте,
а отсутствие инструмента: даже полностью убеждённая инъекцией модель не найдёт,
чем воспользоваться.

Что модель отдаёт: разбор и варианты действий, названные идентификаторами из
каталога. Команду по идентификатору соберёт наш код, причём заново и уже без
участия модели.
"""

import asyncio
import json
import os
import re
import shutil
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ai              # noqa: E402 — вызов модели: провайдер выбирается данными
import catalog        # noqa: E402
import sandbox
import safe_files        # noqa: E402 — граница read-only, общая с диалогом
from deepen import deepen  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import alert_settings  # noqa: E402

STATE_DIR = os.environ.get("WATCHDOG_STATE_DIR", "/var/lib/watchdog")
INCIDENTS_DIR = os.path.join(STATE_DIR, "incidents")

# Модель и граница read-only живут в sandbox.py — там же, откуда их берёт диалог.
MAX_TURNS = int(os.environ.get("WATCHDOG_MAX_TURNS", "12"))

# Форма ответа — машиночитаемая. Провайдеры, которые понимают JSON Schema,
# получат её как схему; остальным она уходит словами в промпте.
#
# Схема намеренно мягкая: у варианта требуется только `action`. `label` и `why`
# `sanitize` достраивает из каталога сам, а жёсткое «обязательно» превращало
# в отказ целый разбор — 30.10.2026 модель не заполнила `why` у второго
# варианта, и вместо разбора пришло «аналитик не отработал». Цена ошибки
# формы не должна быть такой.
VERDICT_SCHEMA = {
    "type": "object",
    "properties": {
        "severity": {"type": "string", "enum": ["crit", "warn", "info"]},
        "headline": {"type": "string"},
        "explanation": {"type": "string"},
        "options": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "action": {"type": "string"},
                    "target": {"type": ["string", "null"]},
                    "label": {"type": "string"},
                    "why": {"type": "string"},
                },
                "required": ["action"],
            },
        },
    },
    "required": ["severity", "headline", "explanation", "options"],
}

# Сколько разборов в сутки позволено делать сильной моделью. Дребезжащий крит
# иначе выел бы общую подписку: подавление дребезга ловит частые скачки, но не
# череду разных критов подряд.
MAX_CRIT_UPGRADES_PER_DAY = int(os.environ.get("WATCHDOG_CRIT_PER_DAY", "8"))
KEEP_INCIDENTS_DAYS = 14

SYSTEM_PROMPT = f"""\
Ты — сторож сервера. Твоя работа: объяснить владельцу, что именно произошло,
насколько это срочно, и предложить, что с этим делать.

# Что у тебя есть

Рабочий каталог — это каталог инцидента. В нём:
* `events.json` — что изменилось с прошлой проверки (ради этого тебя и разбудили);
* `facts.json` — полный снимок состояния машины на сейчас;
* `context/` — заранее собранные логи и раскладки по затронутым объектам.

{{access}}

{sandbox.UNTRUSTED_INPUT_WARNING}

# Что вернуть

Ровно один объект JSON, без пояснений вокруг, без markdown-ограды:

{{
  "severity": "crit" | "warn" | "info",
  "headline": "одна строка, до 80 символов, суть без вводных",
  "explanation": "2-5 предложений: что произошло, почему, чем грозит",
  "options": [
    {{"action": "идентификатор", "target": "цель или null",
      "label": "текст кнопки, до 30 символов",
      "why": "одно предложение: что это даст"}}
  ]
}}

Правила по `options`:
* не больше четырёх вариантов, они станут кнопками в Telegram;
* последним всегда `{{"action": "nothing"}}` — право владельца ничего не делать;
* `action` — строго идентификатор из каталога ниже, ничего своего;
* если действия из каталога не подходят, оставь только `nothing` и объясни
  в `explanation`, что тут нужны руки и почему.

# Каналы PLGamesBot — особый случай

Часть событий приходит не про машину, а про каналы PLGamesBot: нашего бота
забанили в чужом чате, не дали прав модератора, или мы показываем такой канал
в публичном списке. Чинится это не с нашей стороны — команду `/unban` или
`/mod` набирает сам стример у себя в чате. Подходящего действия в каталоге нет
и быть не может, поэтому предлагай только `nothing`, а в `explanation` скажи
по делу: что именно должен набрать стример и есть ли у нас способ ему это
сказать (в `context/` написано, привязан ли у него Telegram).

# Каталог действий

{catalog.describe_for_model()}

# Тон

Пиши по-русски, как инженер инженеру: коротко, конкретно, без «возможно, стоит
рассмотреть». Если причина непонятна — так и скажи, и назови, что посмотреть
руками. Не выдумывай причин, которых не видно в данных.
"""


def new_incident_dir():
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = os.path.join(INCIDENTS_DIR, stamp)
    suffix = 0
    while os.path.exists(path):
        suffix += 1
        path = os.path.join(INCIDENTS_DIR, f"{stamp}-{suffix}")
    # Bot may append choices, but may not replace facts, verdicts or directories.
    os.makedirs(path, mode=0o750)
    os.chmod(path, 0o2750)
    fd = os.open(os.path.join(path, "choices.jsonl"),
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o660)
    os.fchmod(fd, 0o660)
    os.close(fd)
    return path


def prepare_notice(entry):
    """Store an immediately usable incident, even with every provider offline."""
    incident_id = entry["id"]
    path = os.path.join(INCIDENTS_DIR, incident_id)
    os.makedirs(path, mode=0o2750, exist_ok=True)
    os.chmod(path, 0o2750)
    choice_path = os.path.join(path, "choices.jsonl")
    try:
        fd = os.open(choice_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o660)
    except FileExistsError:
        pass
    else:
        try:
            os.fchmod(fd, 0o660)
        finally:
            os.close(fd)

    events = entry["events"]
    result = {
        "analysed": True,
        "incident": incident_id,
        "incident_dir": path,
        "created_at": entry["created_at"],
        "events": events,
        "verdict": notice_verdict(events),
        "meta": {"fact_only": True, "review_group": entry.get("review_group", False)},
    }
    safe_files.atomic_json(os.path.join(path, "events.json"), events)
    safe_files.atomic_json(os.path.join(path, "facts.json"), entry["snapshot"])
    safe_files.atomic_json(os.path.join(path, "verdict.json"), result)
    return result


def notice_verdict(events):
    severity = "crit" if any(event["to"] == "crit" for event in events) else "warn"
    options = []
    for event in events:
        target = event["key"]
        field = event.get("list_field")
        if (event["kind"] == "systemd" and field == "failed"
                and catalog.UNIT_RE.fullmatch(target) and not catalog.UNIT_DENY.match(target)):
            option = {"action": "restart_unit", "target": target, "label": "Перезапустить службу",
                      "why": "После проверки журнала можно перезапустить эту службу."}
        elif (event["kind"] == "docker" and field in ("stopped", "unhealthy")
              and catalog.CONTAINER_RE.fullmatch(target)):
            action = "start_container" if field == "stopped" else "restart_container"
            option = {"action": action, "target": target, "label": "Запустить контейнер" if field == "stopped"
                      else "Перезапустить контейнер", "why": "Действие доступно после проверки журнала."}
        else:
            continue
        options.append(option)
        break
    options.append({"action": "nothing", "target": None,
                    "label": "Понятно", "why": "Отметить прочитанным."})
    return {"severity": severity, "headline": "Требует внимания" if severity == "crit"
            else "Предупреждение", "options": options}


def prune_incidents():
    """Каталоги инцидентов не должны копиться вечно."""
    cutoff = time.time() - KEEP_INCIDENTS_DAYS * 86400
    try:
        entries = os.listdir(INCIDENTS_DIR)
    except OSError:
        return
    for name in entries:
        path = os.path.join(INCIDENTS_DIR, name)
        try:
            if os.path.isdir(path) and os.path.getmtime(path) < cutoff:
                shutil.rmtree(path, ignore_errors=True)
        except OSError:
            pass


def _write(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.chmod(path, 0o640)   # бот читает вердикт, писать в него ему незачем


def extract_json(text):
    """Достаёт объект JSON из ответа модели.

    Просим голый JSON, но модель вправе обрамить его оградой или предисловием,
    и падать из-за этого сторож не должен. Ищем последний сбалансированный
    объект: если предисловие есть, полезная нагрузка в конце.
    """
    text = re.sub(r"```(?:json)?\s*|\s*```", "", text)
    depth, start = 0, None
    candidates = []
    for i, ch in enumerate(text):
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0 and start is not None:
                candidates.append(text[start:i + 1])
    for chunk in reversed(candidates):
        try:
            return json.loads(chunk)
        except json.JSONDecodeError:
            continue
    return None


def sanitize(verdict, events):
    """Приводит ответ модели к тому, что мы готовы показать и исполнить.

    Модель могла назвать действие не из каталога, приписать цель туда, где её
    быть не должно, или забыть про `nothing`. Чиним молча: это не повод терять
    разбор целиком, но и доверять форме ответа на слово нельзя.
    """
    worst = {e.get("severity") for e in events}
    severity = "crit" if "crit" in worst else "warn" if "warn" in worst else "info"
    raw_options = verdict.get("options")
    options, seen = [], set()
    for raw in raw_options if isinstance(raw_options, list) else []:
        if not isinstance(raw, dict):
            continue
        action = raw.get("action")
        spec = catalog.ACTIONS.get(action) if isinstance(action, str) else None
        if spec is None:
            continue  # не из каталога — молча выбрасываем
        target = raw.get("target") if spec["target"] else None
        if spec["target"] and (not isinstance(target, str) or not target):
            continue  # действию нужна цель, а её не назвали
        if (action, target) in seen:
            continue
        seen.add((action, target))
        options.append({
            "action": action,
            "target": target,
            "label": str(raw.get("label") or spec["title"])[:30],
            "why": str(raw.get("why") or spec["purpose"])[:200],
        })
        if len(options) >= 4:
            break

    if not any(o["action"] == "nothing" for o in options):
        options = options[:3] + [{
            "action": "nothing", "target": None,
            "label": "Ничего не делать", "why": "Принять к сведению.",
        }]

    return {
        "severity": severity,
        "headline": str(verdict.get("headline") or "Изменилось состояние сервера")[:80],
        "explanation": str(verdict.get("explanation") or "").strip()[:2000],
        "options": options,
    }


async def analyse(incident_dir, events, model=None, tier="normal"):
    """Один заход модели. Возвращает текст ответа и служебные показатели.

    Провайдера выбирает `ai_config` — то есть файл `ai.json` рядом с этим
    модулем. Anthropic, MiniMax или любой OpenAI-совместимый адрес: смена
    выбора не требует правки кода.
    """
    prompt = (
        "Разберись, что произошло. Начни с events.json — это то, что изменилось. "
        "Затем посмотри facts.json и файлы в context/, относящиеся к затронутым "
        "объектам. Верни один объект JSON в оговорённом формате."
    )
    options = sandbox.options(cwd=incident_dir, system_prompt=SYSTEM_PROMPT,
                              max_turns=MAX_TURNS, model=model, tier=tier,
                              output_schema=VERDICT_SCHEMA)

    return await ai.run(prompt=prompt, options=options)


def _all_resolved(events):
    """Все события — про то, что стало лучше."""
    return bool(events) and all(e.get("severity") == "resolved" for e in events)


def _resolved_verdict(events):
    """Вердикт без модели для случая «всё вернулось в норму».

    Будить модель ради «проблемы больше нет» — плата за ничто: 30-40 секунд и
    токены, чтобы получить ответ, который известен заранее. Именно так появился
    инцидент 12:41 «Тревога по памяти снята» — полноценный разбор ради хорошей
    новости. Хорошую новость сообщаем сами, коротко.
    """
    what = ", ".join(str(e.get("key")) for e in events[:3])
    if len(events) > 3:
        what += f" и ещё {len(events) - 3}"
    return {
        "severity": "info",
        "headline": "Всё вернулось в норму",
        "explanation": (
            f"То, о чём приходило предупреждение, снова в порядке: {what}. "
            "Делать ничего не нужно — это сообщение просто закрывает прошлое."),
        "options": [{"action": "nothing", "target": None,
                     "label": "Понятно", "why": "Закрыть уведомление."}],
    }


BUDGET_FILE = ".crit-upgrades.json"


def choose_model(events, now=None):
    """Какой моделью разбирать этот инцидент.

    Обычная работа идёт на Sonnet: подписка общая с повседневными задачами
    владельца, и «контейнер моргнул» не стоит сильной модели. Но падение
    флагмана разбирать той же моделью — экономия не там, поэтому на настоящем
    крите берётся модель сильнее.

    Ограничитель обязателен. Подавление дребезга в delta.py ловит объект,
    скачущий туда-сюда, но не череду разных критов подряд: ночь, когда
    посыпалось всё сразу, без потолка выела бы подписку целиком.

    Исчерпанный потолок не отменяет разбор — он снижает его до обычной модели
    и ставит пометку. Молчание вместо разбора было бы худшим из исходов:
    именно в такую ночь уведомление и нужно.
    """
    if not any(e.get("severity") == "crit" for e in events):
        return {"model": sandbox.MODEL, "tier": "normal",
                "upgraded": False, "exhausted": False}

    path = os.path.join(STATE_DIR, BUDGET_FILE)
    today = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d")
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        data = {}
    except (OSError, json.JSONDecodeError):
        data = {"day": today, "count": MAX_CRIT_UPGRADES_PER_DAY}
    if not isinstance(data, dict):
        data = {"day": today, "count": MAX_CRIT_UPGRADES_PER_DAY}
    used = data.get("count", 0) if data.get("day") == today else 0
    if type(used) is not int or used < 0:
        used = MAX_CRIT_UPGRADES_PER_DAY

    if used >= MAX_CRIT_UPGRADES_PER_DAY:
        return {"model": sandbox.MODEL, "tier": "normal", "upgraded": False,
                "exhausted": True, "used": used, "limit": MAX_CRIT_UPGRADES_PER_DAY}

    # Счётчик увеличиваем до разбора, а не после. Разбор может не дойти до
    # конца, и тогда попытка окажется неучтённой — но потратит те же ресурсы.
    try:
        safe_files.atomic_json(path, {"day": today, "count": used + 1})
    except OSError:
        return {"model": sandbox.MODEL, "tier": "normal", "upgraded": False,
                "exhausted": True, "budget_error": True}
    return {"model": sandbox.MODEL_CRIT, "tier": "crit", "upgraded": True,
            "exhausted": False, "used": used + 1, "limit": MAX_CRIT_UPGRADES_PER_DAY}


def main():
    delta = json.load(sys.stdin)
    events = delta.get("events") or []

    if not events or not alert_settings.load()["enabled"]:
        # Ради этого всё и затевалось: тихий день не стоит ни одного токена.
        json.dump({"analysed": False, "reason": "дельты нет или уведомления отключены"},
                  sys.stdout, ensure_ascii=False)
        sys.stdout.write("\n")
        return 0

    os.makedirs(INCIDENTS_DIR, mode=0o2750, exist_ok=True)
    prune_incidents()

    incident_dir = new_incident_dir()
    _write(os.path.join(incident_dir, "events.json"), events)
    _write(os.path.join(incident_dir, "facts.json"), delta.get("snapshot", {}))
    files = deepen(events, os.path.join(incident_dir, "context"))

    if _all_resolved(events):
        # Хорошая новость модели не требует.
        verdict = _resolved_verdict(events)
        text, meta = "", {"skipped": "все события — возврат в норму"}
        result = {
            "analysed": True,
            "incident": os.path.basename(incident_dir),
            "incident_dir": incident_dir,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "events": events,
            "verdict": verdict,
            "context_files": files,
            "meta": meta,
        }
        _write(os.path.join(incident_dir, "verdict.json"), result)
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
        return 0

    choice = choose_model(events)
    try:
        text, meta = asyncio.run(analyse(incident_dir, events, choice["model"],
                                         choice["tier"]))
    except Exception as exc:
        # Модель недоступна — это не повод молчать о поломке. Отдаём сырые
        # события, чтобы уведомление всё равно ушло владельцу.
        verdict = {
            "severity": "crit" if any(e.get("severity") == "crit" for e in events) else "warn",
            "headline": "Изменилось состояние сервера (разбор недоступен)",
            "explanation": f"Аналитик не отработал: {type(exc).__name__}: {exc}. "
                           "События ниже приведены как есть.",
            "options": [{"action": "nothing", "target": None,
                         "label": "Ничего не делать", "why": "Принять к сведению."}],
        }
        text, meta = "", {"error": str(exc)}
    else:
        parsed = extract_json(text)
        if parsed is None:
            verdict = {
                "severity": "warn",
                "headline": "Изменилось состояние сервера",
                "explanation": (text.strip()[:1500] or "Модель не вернула разбор."),
                "options": [],
            }
        else:
            verdict = parsed
        verdict = sanitize(verdict, events)

    # Каким разбором это оказалось — видно и в вердикте, и в уведомлении.
    # Без этого «разобрано обычной моделью, потому что потолок исчерпан»
    # выглядело бы как «разобрано сильной», и доверять пометке было бы нельзя.
    # `model` и `provider` в meta — кто ответил на самом деле: при откате
    # основного провайдера это запасной, и это обязано быть видно.
    meta.update({"requested_model": choice["model"], "crit_upgrade": choice["upgraded"],
                 "crit_budget_exhausted": choice["exhausted"]})

    result = {
        "analysed": True,
        "incident": os.path.basename(incident_dir),
        "incident_dir": incident_dir,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "events": events,
        "verdict": verdict,
        "context_files": files,
        "meta": meta,
    }
    _write(os.path.join(incident_dir, "verdict.json"), result)
    json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
