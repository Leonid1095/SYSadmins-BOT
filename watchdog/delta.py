#!/usr/bin/env python3
"""Сравнение снимков: что именно изменилось со времени прошлого запуска.

Это единственное место, где решается, что считать событием. Модель просыпается
только если здесь что-то нашлось, поэтому цена ошибки несимметрична: лишнее
событие стоит токенов и доверия к уведомлениям, пропущенное — стоит поломки.

Два правила против шума, оба выстраданы практикой monitor.sh:

* Полосы вместо чисел. Событие рождает переход ok→warn→crit, а не каждый
  изменившийся процент. Диск, третьи сутки стоящий на 81%, молчит.
* Гистерезис. Чтобы выйти из полосы вниз, значение должно отойти от порога на
  запас. Иначе диск, дышащий вокруг 80%, будил бы модель каждые пять минут.

Первый запуск ничего не сообщает: он лишь запоминает базу. Иначе установка
сторожа обернулась бы залпом из всего, что накопилось за годы.
"""

import fnmatch
import json
import os
import re
import sys
import time
from datetime import datetime, timezone

import alert_policy
import operational
import safe_files

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOCAL_CONF = os.path.join(BASE_DIR, "monitor.local.conf")
STATE_DIR = os.environ.get("WATCHDOG_STATE_DIR", "/var/lib/watchdog")
STATE_FILE = os.path.join(STATE_DIR, "state.json")

sys.path.insert(0, BASE_DIR)
import alert_settings  # noqa: E402

# Пороги. «Растущие» — чем больше, тем хуже; для сертификатов наоборот.
RISING = {
    ("disk", "pct"): (80, 90),
    ("memory", "used_pct"): (90, 95),
    ("cpu", "load_per_core_pct"): (150, 250),
    ("cpu", "util_pct"): (85, 95),
    ("temperature", "cpu_c"): (80, 90),
}

# Своп намеренно вынесен из общего списка. Сам по себе он ничего не значит:
# ядро складывает туда страницы, которых давно не касались, и не забирает их
# обратно, пока они не понадобятся. Своп на 80% при 25 свободных гигабайтах
# ОЗУ — это история прошлого всплеска, а не проблема сейчас.
#
# Ровно на таком колебании сторож будил модель дважды за полдня (08:22 «своп
# 80%», 12:41 «тревога снята, 65%»), и оба раза модель приходила к выводу, что
# всё в порядке. Подавление дребезга это не ловит: оно рассчитано на четыре
# смены за полчаса, а не на медленный дрейф через порог за сутки.
#
# Своп становится новостью только вместе с давлением на саму память.
SWAP_RISING = (90, 98)
SWAP_NEEDS_RAM_PCT = 75
# Пороги для удалённых серверов. Отдельно от локальных: там мы видим только
# то, что отдал агент, и лезть глубже некуда.
REMOTE_RISING = {
    "disk_pct": (80, 90),
    "mem_pct": (90, 95),
    "cpu_pct": (85, 95),
    "gpu_temp": (75, 85),
}

CERT_DAYS = (30, 10)   # warn / crit — предупредить, пока продление ещё возможно
DEADBAND = 3           # запас на выход из полосы вниз

# Рассинхрон в комнате Civilization — состояние, а не событие. Короткий
# эпизод (до минуты) — это «warn»: движок сам пересобирает мир, игрок может
# даже не заметить. Длинный (три минуты и больше) — «crit»: рассинхрон
# разошёлся, и по плану OOS.md игроку нужен перезаход.
OOS_WARN_SEC = 60
OOS_CRIT_SEC = 180

# Дребезг: объект, который циклит crit→resolved→crit, будил бы модель каждые
# пять минут и выедал подписку, ничего не сообщая сверх первого раза. После
# FLAP_LIMIT смен полосы за FLAP_WINDOW он замолкает на FLAP_MUTE, а владелец
# получает одно сообщение — про сам дребезг, который и есть настоящая новость.
FLAP_WINDOW = 30 * 60
FLAP_LIMIT = 4
FLAP_MUTE = 60 * 60

SEVERITY_ORDER = {"ok": 0, "resolved": 0, "info": 1, "warn": 2, "crit": 3}


def describe(field, name, value):
    """Подпись к числу словами.

    Раньше в сообщение уходило «swap_pct=80» — имя внутреннего поля и число.
    Владельцу это ничего не говорит, а выглядит как отладочный вывод.
    """
    # Какой именно диск/объект — подставляет notify.py в заголовке строки,
    # здесь повторять незачем: получалось «Диск корневого раздела: занято 91%
    # (корневой раздел)».
    texts = {
        "pct": f"занято {value}%",
        "used_pct": f"оперативной памяти занято {value}%",
        "load_per_core_pct": f"очередь к процессору {value}% от числа ядер",
        "cpu_c": f"температура процессора {value}°C",
        "util_pct": f"процессор занят на {value}%",
        "gpu_temp": f"температура видеокарты {value}°C",
        # То же для удалённых серверов. Раньше их метрики уходили как
        # «disk_pct=93» — тот же отладочный вывод, от которого избавлялись
        # у локальных, просто в ветке, до которой не дошли руки.
        "disk_pct": f"диск занят на {value}%",
        "mem_pct": f"оперативной памяти занято {value}%",
        "cpu_pct": f"процессор загружен на {value}%",
    }
    return texts.get(field, f"{field}={value}")


# Как называется по-русски то, что мы нашли в списке. Сами имена полей —
# внутренние: «Контейнер svod-bot-1 — стало плохо: stopped» выглядит выводом
# отладчика, а не сообщением человеку.
LIST_STATE = {
    "failed": ("упала", "снова работает"),
    # PLGamesBot. Для зрителя все три — одно и то же: бот в чате не отвечает.
    # `banned` и `nomod` новых событий не рождают с 18.09.2026 (см. `lists`);
    # формулировки оставлены, чтобы дожим разобрал события, сохранённые в
    # состоянии до этого дня, а не показал владельцу имя внутреннего поля.
    "banned": ("нашего бота забанили — снять: /unban plgames_bot",
               "бан снят, бот снова отвечает"),
    "nomod": ("боту не дали прав модератора, поэтому он молчит — нужна /mod plgames_bot",
              "права модератора вернулись, бот заговорил"),
    "no_signal": ("бот числится включённым, но не подаёт признаков жизни",
                  "бот снова выходит на связь"),
    "advertised_silent": ("канал в эфире с молчащим ботом, а мы показываем его "
                          "в публичном списке — приводим зрителя туда, где нашего "
                          "продукта нет", "убран из публичного списка"),
    "unreachable": ("публичный список не проверить — правило про молчащие каналы "
                    "сейчас никто не сторожит", "публичный список снова проверяется"),
    "stopped": ("не запущен", "снова запущен"),
    "unhealthy": ("работает, но проверка здоровья не проходит", "проверка здоровья снова проходит"),
    "restarting": ("перезапускается по кругу", "перестал перезапускаться"),
}


def describe_list(field, recovered):
    """Строка для события из списка — в нужную сторону."""
    bad, good = LIST_STATE.get(field, (field, f"больше не {field}"))
    return good if recovered else bad


# --- Полосы -----------------------------------------------------------------

def rising_band(value, warn, crit, previous):
    """Полоса для «чем больше, тем хуже», с запасом на возврат вниз."""
    if value >= crit:
        return "crit"
    if value >= warn:
        band = "warn"
    else:
        band = "ok"
    # Спуск требует уйти ниже порога на DEADBAND, подъём — нет.
    if previous == "crit" and value > crit - DEADBAND:
        return "crit"
    if previous in ("crit", "warn") and band == "ok" and value > warn - DEADBAND:
        return "warn"
    return band


def falling_band(days, warn, crit):
    """Полоса для сертификатов: меньше дней — хуже. Гистерезис не нужен,
    остаток убывает на день в сутки и дрожать у порога не может."""
    if days <= crit:
        return "crit"
    if days <= warn:
        return "warn"
    return "ok"


# --- Конфигурация исключений ------------------------------------------------

# Значения по умолчанию совпадают с monitor.sh. Раньше их здесь не было, и
# сторож брал списки только из monitor.local.conf: если владелец их там не
# переопределил, исключений не было вовсе — и сторож будил модель на комнатах
# civ4col, которые гасятся сами.
DEFAULT_IGNORE = {
    "docker": "civ4col-pitboss*",
    "systemd": "fwupd.service fwupd-refresh.service",
}


def _conf_list(name, default=""):
    """Читает NAME="a b c" из monitor.local.conf, не исполняя файл."""
    try:
        with open(LOCAL_CONF, encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return default.split()
    match = re.search(rf'^\s*{name}="([^"]*)"', text, re.MULTILINE)
    return match.group(1).split() if match else default.split()


def ignored():
    """Контейнеры и юниты, чья остановка — норма, а не авария.

    Переиспользуем те же списки, что и monitor.sh: если комнаты civ4col гасятся
    сами через 30 минут, сторож не должен считать это происшествием.

    Элементы списка — шаблоны, а не точные имена: комнат заводят новые, и
    перечислять каждую значит однажды забыть. Ровно так и вышло — pitboss4,
    5 и 6 появились после того, как список писали, и каждое их автогашение
    давало тревогу."""
    return {
        "docker": _conf_list("DOCKER_IGNORE", DEFAULT_IGNORE["docker"]),
        "systemd": _conf_list("SERVICES_IGNORE", DEFAULT_IGNORE["systemd"]),
    }


def _drop_ignored(names, patterns):
    """Отсеивает имена, подходящие под любой шаблон исключений."""
    return {n for n in names if not any(fnmatch.fnmatch(n, p) for p in patterns)}


# --- Сравнение --------------------------------------------------------------

class DeltaBuilder:
    def __init__(self, previous_bands, flap_state=None, now_ts=None):
        self.previous_bands = previous_bands or {}
        self.flap = {k: dict(v) for k, v in (flap_state or {}).items()}
        self.now_ts = now_ts if now_ts is not None else time.time()
        self.bands = {}
        self.events = []
        self.settings = alert_settings.load()

    def _flapping(self, slot):
        """Регистрирует смену полосы и отвечает, замолчал ли объект.

        Возвращает "muted", если объект уже признан дребезжащим и молчит;
        "started", если признан прямо сейчас; None, если всё в порядке.
        """
        record = self.flap.setdefault(slot, {"changes": [], "muted_until": 0})

        if self.now_ts < record["muted_until"]:
            return "muted"

        window_start = self.now_ts - FLAP_WINDOW
        record["changes"] = [t for t in record["changes"] if t >= window_start]
        record["changes"].append(self.now_ts)

        if len(record["changes"]) >= FLAP_LIMIT:
            record["muted_until"] = self.now_ts + FLAP_MUTE
            record["changes"] = []
            return "started"
        return None

    def _emit(self, kind, key, was, now, detail, slot=None, list_field=None):
        """Событие рождается только при смене полосы.

        `slot` и `list_field` — адрес объекта в снимке. Они не нужны ни модели,
        ни уведомлению, а нужны дожиму (`followup.py`): чтобы через полчаса
        сказать «диск ушёл с 94% на 96%», надо знать, где именно смотреть
        значение, а по паре «вид + имя» это восстанавливается неоднозначно —
        у памяти, например, два разных числа с одинаковым видом и ключом.
        """
        if was == now:
            return

        # Диск, RAM, CPU и GPU одного узла меняются независимо. Иначе
        # четыре разных предупреждения сразу ошибочно объявлялись дребезгом.
        state = self._flapping(slot or f"{kind}.{key}")
        if state == "muted" and now != "crit":
            return
        if state == "started":
            self.events.append({
                "kind": kind, "key": key, "from": was, "to": "flapping",
                "severity": "warn", "flapping": True,
                "detail": f"состояние скачет ({detail}); дальнейшие смены "
                          f"на {FLAP_MUTE // 60} мин не сообщаются",
            })
            if now != "crit":
                return

        severity = "resolved" if SEVERITY_ORDER[now] < SEVERITY_ORDER.get(was, 0) else now
        event = {
            "kind": kind, "key": key,
            "from": was, "to": now,
            "severity": severity, "detail": detail,
        }
        if slot:
            event["slot"] = slot
        if list_field:
            event["list_field"] = list_field
        self.events.append(event)

    def numeric(self, facts):
        for (section, field), (warn, crit) in RISING.items():
            preference = {("disk", "pct"): "disk_warn",
                          ("memory", "used_pct"): "ram_warn",
                          ("cpu", "util_pct"): "cpu_warn"}.get((section, field))
            if preference:
                warn, crit = alert_settings.bands(preference, (warn, crit), self.settings)
            data = facts.get(section)
            if not isinstance(data, dict):
                continue
            # disk вложен на уровень глубже: {"root": {...}, "hdd": {...}}
            entries = data.items() if field not in data else [(section, data)]
            for name, values in entries:
                if not isinstance(values, dict) or field not in values:
                    continue
                value = values[field]
                slot = f"{section}.{name}.{field}"
                was = self.previous_bands.get(slot, "ok")
                now = rising_band(value, warn, crit, was)
                self.bands[slot] = now
                self._emit(section, name, was, now, describe(field, name, value),
                           slot=slot)

    def swap(self, facts):
        """Своп — только при одновременном давлении на оперативную память."""
        memory = facts.get("memory")
        if not isinstance(memory, dict) or "swap_pct" not in memory:
            return
        slot = "memory.memory.swap_pct"
        was = self.previous_bands.get(slot, "ok")
        swap_pct = memory["swap_pct"]
        ram_pct = memory.get("used_pct", 0)

        if ram_pct < SWAP_NEEDS_RAM_PCT:
            # Память свободна — что бы ни лежало в свопе, это не новость.
            now = "ok"
        else:
            now = rising_band(swap_pct, *SWAP_RISING, was)

        self.bands[slot] = now
        self._emit("memory", "memory", was, now,
                   f"подкачка занята на {swap_pct}%, "
                   f"при этом оперативной памяти занято {ram_pct}%", slot=slot)

    def certificates(self, facts):
        for url, entry in (facts.get("endpoints") or {}).items():
            days = entry.get("cert_days")
            if days is None:
                continue
            slot = f"cert.{url}"
            was = self.previous_bands.get(slot, "ok")
            now = falling_band(days, *CERT_DAYS)
            self.bands[slot] = now
            self._emit("cert", url, was, now, f"остаётся {days} дн.", slot=slot)

    def http(self, facts):
        for url, entry in (facts.get("endpoints") or {}).items():
            code = entry.get("http")
            slot = f"http.{url}"
            was = self.previous_bands.get(slot, "ok")
            if entry.get("planned_restart"):
                self.bands[slot] = was          # выкладка PLGamesBot: не знаем
                continue
            now = "ok" if alert_policy.http_ok(code) else "crit"
            self.bands[slot] = now
            self._emit("http", url, was, now,
                       f"HTTP {code}" if code else "нет ответа", slot=slot)

    def operational_status(self, facts):
        for kind, label in (("offsite", "Внешняя резервная копия"), ("restart_loop", None),
                            ("external_sites", None), ("pilot", None)):
            for target, row in (facts.get(kind) or {}).items():
                if row["band"] is None:
                    continue
                slot = f"{kind}.{target}"
                was = self.previous_bands.get(slot, "ok")
                self.bands[slot] = row["band"]
                subject = "Проверка восстановления бэкапа" if kind == "offsite" and target == "restore" else label
                self._emit(kind, subject or target, was, row["band"], row["detail"], slot=slot)

    def remote(self, facts):
        """Доступность удалённых серверов и их метрики.

        Недоступность — самое важное здесь: если агент молчит, всё остальное
        про этот сервер мы всё равно не знаем.
        """
        for name, entry in (facts.get("remote") or {}).items():
            slot = f"remote.{name}.reachable"
            # Сервер, которого в прошлом снимке не было, — это не поломка, а
            # первое наблюдение. Владелец добавляет его в бот ДО установки
            # агента (бот на этом шаге и выдаёт команду установки), так что
            # «недоступен» — ожидаемое состояние первых минут. Без этой
            # оговорки добавление трёх серверов означало бы три критичных
            # разбора подряд про то, что владелец и так делает руками.
            # Это та же мысль, что и базовый снимок при первом запуске.
            first_time = slot not in self.previous_bands
            was = self.previous_bands.get(slot, "ok")
            reachable = bool(entry.get("reachable"))
            now = "ok" if reachable else "crit"
            self.bands[slot] = now
            detail = "агент отвечает" if reachable else (entry.get("error") or "агент молчит")
            if not first_time:
                self._emit("remote", name, was, now, detail, slot=slot)

            if not reachable:
                continue
            for field, (warn, crit) in REMOTE_RISING.items():
                preference = {"disk_pct": "disk_warn", "mem_pct": "ram_warn",
                              "cpu_pct": "cpu_warn", "gpu_temp": "gpu_temp_warn"}[field]
                warn, crit = alert_settings.bands(preference, (warn, crit), self.settings)
                if field not in entry:
                    continue
                value = entry[field]
                metric_slot = f"remote.{name}.{field}"
                was = self.previous_bands.get(metric_slot, "ok")
                band = rising_band(value, warn, crit, was)
                self.bands[metric_slot] = band
                self._emit("remote", name, was, band,
                           describe(field, name, value), slot=metric_slot)

    def smart(self, facts):
        for dev, verdict in (facts.get("smart") or {}).items():
            slot = f"smart.{dev}"
            was = self.previous_bands.get(slot, "ok")
            now = "ok" if verdict.upper() in ("PASSED", "OK") else "crit"
            self.bands[slot] = now
            self._emit("smart", dev, was, now, f"самопроверка — {verdict}", slot=slot)

    def civ4(self, facts):
        """Рассинхрон в комнатах Civilization.

        Агент комнат уже разобрал журнал движка и написал, у кого идёт
        рассинхрон; здесь это просто полоса. Важны две вещи.

        Первая: рассинхрон — не мгновенное событие, а состояние, которое
        длится. Поэтому пороги по времени, а не по факту появления: короткий
        эпизод — это «warn», длинный — «crit». Так владелец получает одно
        сообщение вместо пяти «началось/началось/началось».

        Вторая: комната, которой больше нет, рассинхрон закончила сама.
        Молчать о ней нельзя — иначе полоса навсегда останется красной.
        """
        data = facts.get("civ4")
        if not isinstance(data, dict):
            return

        for room, value in data.items():
            if (value or {}).get("unknown"):
                continue
            episodes = (value or {}).get("episodes") or []
            if episodes:
                longest = max(int(e.get("sec") or 0) for e in episodes)
                who = ", ".join(
                    f"{e.get('name')} ({int(e.get('sec') or 0)} с)"
                    for e in sorted(episodes, key=lambda e: -int(e.get("sec") or 0))[:3])
                if longest >= OOS_CRIT_SEC:
                    now = "crit"
                elif longest >= OOS_WARN_SEC:
                    now = "warn"
                else:
                    now = "warn"
                detail = f"рассинхрон у {who}"
            else:
                now = "ok"
                detail = "рассинхрона нет"

            slot = f"civ4.{room}"
            was = self.previous_bands.get(slot, "ok")
            self.bands[slot] = now
            self._emit("civ4", room, was, now, detail, slot=slot)

        # Комнаты, которых больше нет: рассинхрон закончился вместе с комнатой.
        for slot in list(self.previous_bands):
            if not slot.startswith("civ4."):
                continue
            room = slot.split(".", 1)[1]
            if room in data:
                continue
            was = self.previous_bands[slot]
            self.bands[slot] = "ok"
            self._emit("civ4", room, was, "ok", "комната больше не работает",
                       slot=slot)

    def lists(self, previous_facts, facts, skip):
        """Списки сравниваем поимённо: замена одной поломки другой не должна
        пройти молча только потому, что счётчик не изменился."""
        sources = [
            ("systemd", "failed", "crit", skip["systemd"]),
            ("docker", "stopped", "warn", skip["docker"]),
            ("docker", "unhealthy", "crit", skip["docker"]),
            ("docker", "restarting", "crit", skip["docker"]),
            # PLGamesBot. Крит по решению владельца 09.09.2026: канал, где бот
            # молчит, — это остановленный продукт у живого стримера, и узнавать
            # об этом через пять дней мы уже пробовали.
            #
            # `banned` и `nomod` сюда больше не входят (решение владельца
            # 18.09.2026). Их чинит не владелец, а чужой человек в своём чате
            # командой `/unban` или `/mod`, и продукт таким каналам уже ничего
            # не должен: писем им не шлют (`PLGamesBot/channel_health.py`,
            # 15.09) и в публичных списках не показывают
            # (`PLGamesBot/routers/stats.py`, 09.09). Сторожу оставалось
            # просить о том, чего никто не сделает, — а красный пункт, по
            # которому не действуют, приучает пролистывать и остальные.
            # Сами факты собираются по-прежнему: на них стоит
            # `advertised_silent` — наша часть той же беды, и она ниже.
            ("plgamesbot", "no_signal", "crit", ()),
            ("plgamesbot_public", "advertised_silent", "crit", ()),
            # А это не поломка продукта, а слепота сторожа: сама ручка не
            # ответила. Крит на неё повесил бы вторую тревогу поверх той,
            # которую и так поднимет проверка сайтов.
            ("plgamesbot_public", "unreachable", "warn", ()),
        ]
        for section, field, severity, ignore in sources:
            before, after = previous_facts.get(section), facts.get(section)
            if (section, field) in CONFIRM_TWICE and before is not None and after is not None:
                _confirm_twice(before, after, field)
            # Раздела не было в прошлом снимке — это первое наблюдение, а не
            # залп аварий: ровно так же ведёт себя только что добавленный
            # сервер. Иначе включение нового детектора означало бы пачку
            # критов о том, что владелец и так знает, и съеденный лимит
            # сильной модели.
            #
            # Раздела нет сейчас — детектор в этот проход не отработал.
            # Молчание не равно «всё починилось»: раньше пропавший раздел
            # объявлял выздоровевшими все упавшие юниты разом.
            if before is None or after is None:
                continue
            was = set(before.get(field) or [])
            now = set(after.get(field) or [])
            if section == "docker" and after.get("planned"):
                # Keep the last state of planned stops so a failed restart is
                # detected when the maintenance unit finishes.
                planned = set(after["planned"])
                now = (now - planned) | (was & planned)
                after[field] = sorted(now)
            was, now = _drop_ignored(was, ignore), _drop_ignored(now, ignore)
            for item in sorted(now - was):
                self._emit(section, item, "ok", severity,
                           describe_list(field, recovered=False), list_field=field)
            for item in sorted(was - now):
                self._emit(section, item, severity, "ok",
                           describe_list(field, recovered=True), list_field=field)


#: Списки, где тревога — только со второго наблюдения подряд. Снимок раз в пять
#: минут видит и секундные щели: 26.10.2026 бот PLGamesBot просыпался, писал
#: «connected», а первую отметку — через полминуты, и четыре раза за вечер
#: сторож попадал в эту щель («cors0vod замолчал больше суток»). Настоящая
#: поломка видна и через пять минут, а щель — нет.
CONFIRM_TWICE = {
    ("plgamesbot", "no_signal"),
    ("plgamesbot_public", "advertised_silent"),
    ("plgamesbot_public", "unreachable"),
}


def _confirm_twice(before, after, field):
    """`after[field]` — подтверждённые: видны сейчас и были видны прошлым проходом
    (или уже подтверждены). Сырое наблюдение — в `<field>_raw`, ради следующего
    прохода. Выздоровление — сразу, с первого чистого наблюдения."""
    raw_now = set(after.get(field) or [])
    raw_prev = set(before.get(field + "_raw", before.get(field)) or [])
    confirmed_prev = set(before.get(field) or [])
    after[field + "_raw"] = sorted(raw_now)
    after[field] = sorted(raw_now & (raw_prev | confirmed_prev))


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def save_state(state):
    os.makedirs(STATE_DIR, mode=0o2750, exist_ok=True)
    safe_files.atomic_json(STATE_FILE, state)


def compare(snapshot, state):
    facts = snapshot.get("facts", {})
    skip = ignored()
    for unit, row in (facts.get("pilot") or {}).items():
        if row.get("status") != "unknown":
            skip["systemd"] = [*skip["systemd"], unit]

    if state is None:
        # Первый запуск: запоминаем базу и молчим.
        builder = DeltaBuilder({}, None)
        builder.numeric(facts)
        builder.swap(facts)
        builder.certificates(facts)
        builder.http(facts)
        builder.operational_status(facts)
        builder.smart(facts)
        builder.remote(facts)
        # One configured external backup is actionable even on first install.
        backup_events = [event for event in builder.events if event["kind"] == "offsite"]
        return backup_events, builder.bands, True, builder.flap

    builder = DeltaBuilder(state.get("bands"), state.get("flap"))
    builder.numeric(facts)
    builder.swap(facts)
    builder.certificates(facts)
    builder.http(facts)
    builder.operational_status(facts)
    builder.smart(facts)
    builder.remote(facts)
    builder.civ4(facts)
    builder.lists(state.get("known_facts", state.get("facts", {})), facts, skip)
    return builder.events, builder.bands, False, builder.flap


def update(snapshot, previous, now, alerts_enabled):
    original = previous
    previous = previous or {}
    facts = snapshot.setdefault("facts", {})
    observations = (facts.get("systemd") or {}).get("restart_counts", {})
    restart_rows, restart_tracking = operational.restart_status(
        observations, previous.get("restart_tracking", {}), now)
    if restart_rows:
        facts["restart_loop"] = restart_rows
    events, bands, baseline, flap = compare(snapshot, original)
    known = dict(previous.get("known_facts", previous.get("facts", {})))
    facts["coverage"] = alert_policy.coverage(facts, known)
    for name, row in facts["coverage"].items():
        slot = f"coverage.{name}"
        was = previous.get("bands", {}).get(slot, "ok")
        bands[slot] = row["band"]
        if SEVERITY_ORDER[row["band"]] > SEVERITY_ORDER[was]:
            events.append({"kind": "coverage", "key": row["label"],
                           "slot": slot, "from": was, "to": row["band"],
                           "severity": row["band"], "detail": row["detail"]})

    # Keep the last good result for comparison. The screen and alert delivery
    # continue to use the observations of this pass.
    known.update(facts)
    remembered_bands = dict(previous.get("bands", {}))
    remembered_bands.update(bands)
    outbox = list(previous.get("outbox", []))
    stamp = datetime.fromtimestamp(now, timezone.utc)
    last_id = previous.get("last_alert_id", "")
    buffer = {}
    if alerts_enabled:
        pushed, confirming, recent = alert_policy.select(events, bands, facts, previous, now)
        pushed, buffer = alert_policy.group_notifications(
            pushed, bands, facts, previous.get("alert_buffer", {}), now)
        if pushed:
            prefix = stamp.strftime("%Y%m%dT%H%M%SZ")
            old_prefix, _, suffix = last_id.partition("-")
            last_id = f"{prefix}-{int(suffix or 0) + 1}" if prefix == old_prefix else prefix
            outbox.append({"created_at": stamp.isoformat(timespec="seconds"),
                           "id": last_id,
                           "events": sorted(pushed, key=lambda e: -SEVERITY_ORDER[e["severity"]]),
                           "snapshot": snapshot,
                           "review_group": len(pushed) >= alert_policy.REVIEW_COUNT})
    else:
        confirming, recent = {}, {}
    transitions = list(previous.get("recent_transitions", []))
    if events:
        transitions.extend(dict(event, at=stamp.isoformat(timespec="seconds")) for event in events)
    return {
        "updated_at": stamp.isoformat(timespec="seconds"),
        "bands": remembered_bands, "flap": flap, "facts": facts,
        "known_facts": known, "alert_confirmation": confirming,
        "restart_tracking": restart_tracking,
        "alert_recent": recent, "outbox": outbox, "last_alert_id": last_id,
        "alert_buffer": buffer,
        "recent_transitions": transitions[-150:],
    }, events, baseline


def main():
    snapshot = json.load(sys.stdin)
    state, events, baseline = update(snapshot, load_state(), time.time(),
                                     alert_settings.load()["enabled"])
    save_state(state)
    events.sort(key=lambda e: -SEVERITY_ORDER.get(e["severity"], 0))
    json.dump({"baseline": baseline, "events": events, "snapshot": snapshot},
              sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
