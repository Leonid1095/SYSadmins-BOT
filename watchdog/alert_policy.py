"""Rules for pushing incidents and checking whether they are still current."""

from collections import Counter

DOCKER_FIELDS = {"stopped": "warn", "unhealthy": "crit", "restarting": "crit"}
REQUIRED = {"disk": "Диски", "systemd": "Службы", "docker": "Контейнеры", "endpoints": "Сайты"}
STATUS_ROWS = {"coverage", "offsite", "restart_loop", "external_sites", "pilot"}
CONFIRMATION_WINDOW = 20 * 60
REPEAT_WINDOW = 45 * 60
GROUP_WINDOW = 10 * 60
REVIEW_COUNT = 3


def http_ok(code):
    return type(code) is int and 200 <= code < 400


def target_id(event):
    if event["kind"] == "docker":
        return f"docker:{event['key']}"
    return event.get("slot") or f"{event['kind']}:{event.get('list_field')}:{event['key']}"


def band_at(event, bands, facts):
    """Return the current band, or None when a check has no usable result."""
    kind = event["kind"]
    key = event["key"]
    field = event.get("list_field")
    if field:
        section = facts.get(kind)
        if not isinstance(section, dict) or field not in section:
            return None
        if kind == "docker":
            if key in (section.get("planned") or []):
                return None
            for name in ("unhealthy", "restarting", "stopped"):
                if key in (section.get(name) or []):
                    return DOCKER_FIELDS[name]
            return "ok"
        return event.get("to", event.get("severity")) if key in section[field] else "ok"

    slot = event.get("slot")
    if not slot:
        return None
    head, _, rest = slot.partition(".")
    if head in ("http", "cert"):
        entry = (facts.get("endpoints") or {}).get(rest)
        if not isinstance(entry, dict) or entry.get("planned_restart"):
            return None
        if head == "cert" and entry.get("cert_days") is None:
            return None
    elif head == "civ4":
        rooms = facts.get(head)
        if not isinstance(rooms, dict) or (rooms.get(rest) or {}).get("unknown"):
            return None
    elif head in STATUS_ROWS:
        return ((facts.get(head) or {}).get(rest) or {}).get("band")
    elif head == "smart":
        if rest not in (facts.get(head) or {}):
            return None
    else:
        name, _, metric = rest.rpartition(".")
        section = facts.get(head)
        if not isinstance(section, dict):
            return None
        row = section if name == head else section.get(name)
        if not isinstance(row, dict) or metric not in row:
            return None
    return bands.get(slot)


def coverage(facts, known):
    rows = {}
    for section, label in REQUIRED.items():
        if section not in facts and section not in known:
            continue
        rows[section] = {
            "band": "ok" if section in facts else "crit",
            "label": label,
            "detail": f"Проверка «{label.lower()}» перестала получать данные.",
        }
    endpoints = facts.get("endpoints")
    if isinstance(endpoints, dict):
        expected = [entry for url, entry in endpoints.items()
                    if url.startswith("https://") and not entry.get("planned_restart")
                    and (http_ok(entry.get("http")) or entry.get("cert_days") is not None)]
        certs_missing = sum(entry.get("cert_days") is None for entry in expected)
        rows["certificates"] = {
            "band": "warn" if certs_missing else "ok",
            "label": "Проверка сертификатов",
            "detail": f"Для {certs_missing} из {len(expected)} HTTPS-адресов не удалось узнать срок сертификата.",
        }
    if "external_sites" in facts:
        seen = bool(facts.get("external_sites"))
        rows["external_sites"] = {
            "band": "ok" if seen else "warn",
            "label": "Проверка сайтов снаружи",
            "detail": "Не удалось получить результаты проверок через внешний маршрут.",
        }
    remote = facts.get("remote")
    if isinstance(remote, dict):
        down = [row for row in remote.values() if not row.get("reachable")]
        total = len(remote)
        routes = Counter()
        for row in down:
            error = str(row.get("error", "")).casefold()
            if "timed out" in error or "timeout" in error:
                routes["прямой запрос истёк по таймауту"] += 1
            if "посредник ответил 503" in error:
                routes["прокси вернул HTTP 503"] += 1
        common = " и ".join(reason for reason, count in routes.items() if count == len(down))
        detail = f"Ответили {total - len(down)} из {total} агентов."
        if common:
            detail += f" Для недоступных узлов {common}."
        rows["remote"] = {
            "band": "crit" if down and len(down) == total else "warn" if down else "ok",
            "label": "Удалённый мониторинг",
            "detail": detail,
        }
    return rows


def needs_confirmation(event):
    kind = event["kind"]
    if kind in ("cpu", "temperature", "memory", "docker", "coverage", "remote", "external_sites"):
        return True
    if kind == "systemd":
        return not str(event["key"]).endswith(("backup.service", "backup-check.service"))
    return False


def select(events, bands, facts, previous, now):
    """Choose push-worthy transitions and remember the first noisy observation."""
    recent = {key: entry for key, entry in previous.get("alert_recent", {}).items()
              if now - entry["at"] < REPEAT_WINDOW}
    candidates = dict(previous.get("alert_confirmation", {}))
    for event in events:
        if event["to"] not in ("warn", "crit"):
            continue
        if event["kind"] == "civ4" and event["to"] == "warn":
            continue
        # Coverage sends one alert for the failing remote transport. The
        # individual nodes remain visible in the status screen.
        if event.get("slot", "").endswith(".reachable"):
            continue
        key = target_id(event)
        earlier = candidates.get(key)
        if earlier and earlier["event"]["to"] == event["to"]:
            event = dict(event)
            candidates[key] = {"event": event, "since": earlier["since"]}
        else:
            candidates[key] = {"event": event, "since": now}

    deliver, confirming = [], {}
    for key, entry in candidates.items():
        event = entry["event"]
        current = band_at(event, bands, facts)
        elapsed = now - entry["since"]
        if elapsed > CONFIRMATION_WINDOW or current == "ok":
            continue
        if current is None:
            confirming[key] = entry
            continue
        if current != event["to"]:
            continue
        if needs_confirmation(event) and elapsed == 0:
            confirming[key] = entry
            continue
        last = recent.get(key)
        if last and (last["band"] == "crit" or last["band"] == event["to"]):
            if event["kind"] in ("cpu", "docker", "civ4") or event["to"] == "warn":
                continue
        deliver.append(event)
        recent[key] = {"at": now, "band": event["to"]}
    return deliver, confirming, recent


def group_notifications(incoming, bands, facts, previous, now):
    """Hold warnings briefly to combine signals from consecutive checks."""
    buffer = dict(previous)
    for event in incoming:
        key = target_id(event)
        since = buffer.get(key, {}).get("since", now)
        buffer[key] = {"since": since, "event": event}

    active, unknown = {}, {}
    for key, entry in buffer.items():
        if now - entry["since"] >= 3600:
            continue
        event = entry["event"]
        band = band_at(event, bands, facts)
        if band is None:
            unknown[key] = entry
        elif band in ("warn", "crit"):
            active[key] = dict(entry, event=dict(event, to=band, severity=band))

    due = any(entry["event"]["to"] == "crit" or now - entry["since"] >= GROUP_WINDOW
              for entry in active.values())
    if due or len(active) >= REVIEW_COUNT:
        return [entry["event"] for entry in active.values()], unknown
    return [], {**unknown, **active}
