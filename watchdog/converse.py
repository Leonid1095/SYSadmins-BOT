"""Диалог по инциденту: владелец спрашивает — аналитик отвечает.

Зачем. Разбор приходит одним сообщением и заканчивается тремя кнопками. Спросить
«почему упало?», «это уже было?», «что смотреть руками?» было нельзя — ответ в
Telegram просто проваливался в пустоту, потому что бот текстовые сообщения вне
диалога добавления сервера не обрабатывал вовсе.

Что здесь НЕ появляется. Ни одного нового полномочия. Тот же каталог инцидента
рабочим каталогом, те же отсутствие инструментов из `sandbox.py`, тот же пустой
`setting_sources`. Модель получает не права, а ходы. Поэтому диалог и сделан
первым: пользы много, граница безопасности не двигается.

Разговор — не пульт. Отсюда нельзя ничего выполнить: чтобы что-то изменилось,
владелец жмёт кнопку, действие сверяется с каталогом, а исполняет его root-хелпер,
проверяющий заявку заново. Соблазн «раз он понимает, пусть и сделает» закрыт
отсутствием инструмента, а не обещанием в промпте.

Бюджет. Подписка общая с повседневной работой владельца, поэтому число вопросов
ограничено и на инцидент, и на сутки. Упёршись в потолок, бот говорит об этом
прямо — молчание было бы неотличимо от поломки.

# Почему вопрос и ответ разнесены по файлам

Бот работает под `tgbot`, а подписка Claude привязана к `plg`: `.credentials.json`
читается только владельцем, а у `tgbot` вдобавок `HOME=/nonexistent`. Позвать
модель прямо из бота попросту нельзя.

Соблазнительное решение — дать боту `sudo -u plg` — тут неприемлемо: у `plg`
беспарольный sudo на всё, то есть «стать plg» и «стать root» это одно и то же.
Ровно от этого бот и отделяли.

Поэтому стороны общаются через отдельный каталог `ask/`, доступный обеим по
группе `watchdog`:

    бот (tgbot) → ask/<метка>.request → служба watchdog-ask (plg)
                → ask/<метка>.response → бот

Службу поднимает path-юнит systemd по появлению файла, так что ответ начинает
готовиться сразу, а не по таймеру.

Каталог именно плоский, и это не вкусовщина: `PathExistsGlob` в systemd следит
только за тем уровнем, где стоит шаблон. Проверено — файл в
`incidents/<id>/ask.request` служба не замечала вовсе, а тот же файл уровнем
выше запускал её мгновенно.

Права нигде не пересекаются: бот кладёт текст, `plg` его читает. Ничего
исполняемого через эту границу не ходит, а идентификатор происшествия из заявки
служба проверяет заново — своей же строгой проверкой формы.
"""

import asyncio
import json
import fcntl
import os
import sys
import re
import time
from datetime import datetime, timezone

import sandbox
import safe_files
from ai import run as ai_run, scrub

MAX_TURNS = int(os.environ.get("WATCHDOG_ASK_TURNS", "8"))

# Потолки. Инцидент разбирают, а не переписываются с ним неделями; суточный
# предел защищает подписку от случайного залипания на кнопке.
MAX_PER_INCIDENT = int(os.environ.get("WATCHDOG_ASK_PER_INCIDENT", "12"))
MAX_PER_DAY = int(os.environ.get("WATCHDOG_ASK_PER_DAY", "40"))

# Сколько последних пар вопрос-ответ показываем модели. Больше не нужно:
# полный контекст инцидента она и так перечитывает с диска.
HISTORY_DEPTH = 6

MAX_QUESTION_LEN = 1000
ANSWER_TIMEOUT = 120

SYSTEM_PROMPT = f"""\
Ты — сторож сервера. Ты уже разобрал этот инцидент и прислал владельцу вердикт.
Теперь владелец задаёт уточняющий вопрос, и ты отвечаешь.

# Что у тебя есть

Рабочий каталог — каталог инцидента:
* `events.json` — что изменилось и разбудило проверку;
* `facts.json` — полный снимок состояния машины на тот момент;
* `context/` — заранее собранные логи и раскладки по затронутым объектам;
* `verdict.json` — твой собственный прошлый разбор.

{{access}}

{sandbox.UNTRUSTED_INPUT_WARNING}

# Как отвечать

* По-русски, как инженер инженеру: коротко, конкретно, без вводных.
* Не больше 15 строк. Это сообщение в Telegram, а не отчёт.
* Опирайся на файлы. Не знаешь — так и скажи и назови, что посмотреть руками
  (конкретной командой).
* Не выдумывай причин, которых не видно в данных. «В логах этого нет» —
  нормальный ответ.
* Не предлагай нажать кнопки, которых нет в вердикте.
* Простой текст. Без markdown-разметки, без таблиц, без ``` — сообщение уйдёт
  как есть.
"""


class AskError(Exception):
    """Ответить нельзя. Текст показывается владельцу как есть."""


def _dialogue_path(incident_dir):
    return os.path.join(_work_dir(incident_dir), "dialogue.jsonl")


def _work_dir(incident_dir):
    separate = os.environ.get("WATCHDOG_ASK_STATE_DIR")
    if separate:
        return os.path.join(separate, os.path.basename(incident_dir.rstrip("/")))
    return incident_dir


def history(incident_dir):
    """Read the old history as well as the isolated worker's new history."""
    paths = dict.fromkeys((os.path.join(incident_dir, "dialogue.jsonl"),
                          _dialogue_path(incident_dir)))
    records = []
    for path in paths:
        try:
            with open(path, encoding="utf-8") as f:
                records.extend(json.loads(line) for line in f if line.strip())
        except (OSError, json.JSONDecodeError):
            continue
    return records


def _record(incident_dir, entry):
    entry["at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        with open(_dialogue_path(incident_dir), "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        os.chmod(_dialogue_path(incident_dir), 0o640)  # пишет бот, читает сторож
    except OSError:
        pass


def _day_counter_path(incident_dir):
    """Суточный счётчик лежит рядом с инцидентами, а не внутри одного из них."""
    return os.path.join(os.path.dirname(_work_dir(incident_dir).rstrip("/")), ".ask-quota.json")


class _Lock:
    """Kernel lock, released on exit/crash; never evict a live worker's lock."""

    def __init__(self, incident_dir):
        self.path = os.path.join(incident_dir, ".ask.lock")
        self.fd = None

    def __enter__(self):
        try:
            self.fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o640)
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if self.fd is not None:
                os.close(self.fd)
                self.fd = None
            raise AskError("Предыдущий вопрос ещё обрабатывается или замок недоступен.") from exc
        return self

    def __exit__(self, *exc):
        os.close(self.fd)
        self.fd = None


def _check_and_bump_daily_quota(incident_dir):
    path = _day_counter_path(incident_dir)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    # All incidents share this counter. A second worker must not lose increments.
    with _Lock(os.path.dirname(path)):
        try:
            data = safe_files.read_json(path)
        except FileNotFoundError:
            data = {}
        except (OSError, ValueError) as exc:
            raise AskError("Счётчик вопросов недоступен — обратитесь к администратору.") from exc
        if not isinstance(data, dict):
            raise AskError("Повреждён счётчик вопросов.")
        used = data.get(today, 0) if data.get("day") == today else 0
        if type(used) is not int or used < 0:
            raise AskError("Повреждён счётчик вопросов.")
        if used >= MAX_PER_DAY:
            raise AskError(f"На сегодня лимит вопросов исчерпан ({MAX_PER_DAY}). "
                           "Ограничение снимается в полночь по UTC.")
        try:
            safe_files.atomic_json(path, {"day": today, today: used + 1})
        except OSError as exc:
            raise AskError("Не удалось сохранить лимит вопросов.") from exc


def _build_prompt(question, past):
    lines = []
    if past:
        lines.append("Уже обсуждалось в этом инциденте:")
        for turn in past[-HISTORY_DEPTH:]:
            lines.append(f"  Владелец: {turn.get('q', '')}")
            lines.append(f"  Ты: {turn.get('a', '')}")
        lines.append("")
    lines.append(f"Вопрос владельца: {question}")
    lines.append("")
    lines.append("Ответь, опираясь на файлы каталога инцидента.")
    return "\n".join(lines)


async def _run(incident_dir, prompt):
    # Провайдер тот же, что и у разбора: им выбирает `ai.json`. Диалог идёт на
    # обычном уровне — уточняющие вопросы не должны незаметно уехать на сильную
    # модель и стоить дороже самого инцидента.
    options = sandbox.options(cwd=incident_dir, system_prompt=SYSTEM_PROMPT,
                              max_turns=MAX_TURNS, tier="normal")
    text, _meta = await asyncio.wait_for(
        ai_run(prompt=prompt, options=options), timeout=ANSWER_TIMEOUT)
    return text.strip()


def _validate(incident_dir, question):
    """Общие проверки. Делаются на обеих сторонах: бот отвечает владельцу сразу,
    а служба не доверяет тому, что получила через файл."""
    if not isinstance(question, str):
        raise AskError("Вопрос должен быть текстом.")
    question = question.strip()
    if not question:
        raise AskError("Пустой вопрос.")
    if len(question) > MAX_QUESTION_LEN:
        raise AskError(f"Вопрос длиннее {MAX_QUESTION_LEN} символов — сократите.")
    if not os.path.isdir(incident_dir) or os.path.islink(incident_dir):
        raise AskError("Происшествие не найдено — возможно, оно уже устарело и удалено.")
    if len(history(incident_dir)) >= MAX_PER_INCIDENT:
        raise AskError(
            f"По этому происшествию уже задано {MAX_PER_INCIDENT} вопросов — это предел. "
            "Если разговор зашёл так далеко, дальше быстрее посмотреть руками.")
    return question


def ask(incident_dir, question):
    """Зовёт модель и возвращает ответ. Исполняется ТОЛЬКО под plg (см. заголовок).

    Бот эту функцию не вызывает: у него нет credentials подписки.
    """
    question = _validate(incident_dir, question)
    workspace = _work_dir(incident_dir)
    if workspace != incident_dir:
        os.makedirs(workspace, mode=0o750, exist_ok=True)
    with _Lock(workspace):
        question = _validate(incident_dir, question)
        _check_and_bump_daily_quota(incident_dir)
        past = history(incident_dir)
        try:
            answer = asyncio.run(_run(incident_dir, _build_prompt(question, past)))
        except Exception as exc:
            raise AskError(f"Аналитик не ответил: {type(exc).__name__}: {exc}") from exc
        if not answer:
            raise AskError("Аналитик промолчал. Попробуйте переформулировать вопрос.")
        _record(incident_dir, {"q": question, "a": answer})
    return answer


# --- Обмен между ботом и службой -------------------------------------------

STATE_DIR = os.environ.get("WATCHDOG_STATE_DIR", "/var/lib/watchdog")
ASK_DIR = os.path.join(STATE_DIR, "ask")
INCIDENTS_DIR = os.path.join(STATE_DIR, "incidents")

# Метка запроса — имя файла, поэтому форму проверяем строго.
TOKEN_RE = re.compile(r"^[0-9a-f]{16}$")
INCIDENT_RE = re.compile(r"^\d{8}T\d{6}Z(?:-\d{1,3})?$")

RESPONSE_KEEP_SECONDS = 600


def _incident_dir(incident_id):
    """Каталог происшествия по идентификатору из заявки.

    Служба не доверяет тому, что пришло файлом, даже от бота: имя проверяется
    формой, иначе до файловой системы дошло бы что угодно.
    """
    if not isinstance(incident_id, str) or not INCIDENT_RE.fullmatch(incident_id):
        raise AskError("Не понял, о каком происшествии речь.")
    path = os.path.join(INCIDENTS_DIR, incident_id)
    if not os.path.isdir(path) or os.path.islink(path):
        raise AskError("Это происшествие уже удалено — они хранятся две недели.")
    return path


def submit(incident_dir, question):
    """Кладёт вопрос для службы-ответчика. Возвращает метку этого запроса."""
    question = _validate(incident_dir, question)
    token = os.urandom(8).hex()
    payload = {"incident": os.path.basename(incident_dir.rstrip("/")),
               "question": question,
               "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    try:
        os.makedirs(ASK_DIR, mode=0o770, exist_ok=True)
        path = os.path.join(ASK_DIR, f"{token}.request")
        safe_files.atomic_json(path, payload, mode=0o660)
    except OSError as exc:
        raise AskError(f"Не удалось передать вопрос сторожу: {exc}")
    return token


def collect(token):
    """Читает ответ на конкретный запрос. None — ещё не готов."""
    if not TOKEN_RE.match(token or ""):
        return None
    path = os.path.join(ASK_DIR, f"{token}.response")
    try:
        data = safe_files.read_json(path, limit=65536)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    if data.get("error"):
        raise AskError(data["error"])
    return data.get("answer")


def _prune_responses():
    """Прочитанные ответы никому не нужны — но и удалять сразу нельзя:
    бот может ещё не успеть их забрать."""
    cutoff = time.time() - RESPONSE_KEEP_SECONDS
    try:
        names = os.listdir(ASK_DIR)
    except OSError:
        return
    for name in names:
        if not name.endswith(".response"):
            continue
        path = os.path.join(ASK_DIR, name)
        try:
            if os.path.getmtime(path) < cutoff:
                os.unlink(path)
        except OSError:
            pass


def serve():
    """Отвечает на все ожидающие вопросы. Зовётся из ask-runner.py под plg."""
    answered = 0
    _prune_responses()
    try:
        names = sorted(os.listdir(ASK_DIR))
    except OSError:
        return 0

    for name in names:
        if answered >= 2:
            break
        if not name.endswith(".request"):
            continue
        token = name[:-len(".request")]
        request = os.path.join(ASK_DIR, name)
        if not TOKEN_RE.fullmatch(token):
            try:
                os.unlink(request)  # invalid *.request would retrigger the path forever
            except OSError:
                pass
            continue
        try:
            payload = safe_files.read_json(request)
            if not isinstance(payload, dict):
                payload = {}
        except (OSError, ValueError):
            payload = {}
        path = os.path.join(ASK_DIR, f"{token}.response")
        if os.path.isfile(path) and not os.path.islink(path):
            try:
                os.unlink(request)
            except OSError:
                pass
            continue

        try:
            submitted = datetime.fromisoformat(payload.get("at", ""))
            if (datetime.now(timezone.utc) - submitted).total_seconds() > RESPONSE_KEEP_SECONDS:
                raise AskError("Вопрос устарел. Ответьте на сообщение ещё раз, если нужен разбор.")
        except (ValueError, TypeError):
            pass
        except AskError as exc:
            payload = {"expired": str(exc)}

        try:
            if payload.get("expired"):
                raise AskError(payload["expired"])
            incident_dir = _incident_dir(payload.get("incident"))
            result = {"answer": ask(incident_dir, payload.get("question"))}
        except AskError as exc:
            result = {"error": str(exc)}
        except Exception as exc:
            result = {"error": f"Сбой при разборе вопроса: {type(exc).__name__}: {scrub(str(exc))}"}

        try:
            safe_files.atomic_json(path, result, mode=0o640)
            os.unlink(request)
        except OSError as exc:
            print(f"watchdog-ask: ошибка записи результата: {type(exc).__name__}", file=sys.stderr)
        answered += 1

    return answered
