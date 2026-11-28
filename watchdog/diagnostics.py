"""Deterministic evidence for the asynchronous incident worker."""

from datetime import datetime, timezone
import os
import re
import subprocess
import time

from ai import scrub
import alert_policy
import safe_files


UNIT_NAME = re.compile(r"[a-zA-Z0-9@._-]{1,128}\.service")
OFFSITE_UNIT = "plgames-offsite-backup.service"
UNIT_STATES = {
    "active", "activating", "deactivating", "failed", "inactive", "reloading", "maintenance",
}
MAX_CHECKS = 24


def compact(value, size=360):
    return " ".join(scrub(str(value or "")).split())[:size]


def offsite_job():
    """Read only the fixed backup unit properties from the primary collector."""
    try:
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", "--no-pager",
             "--property=LoadState,ActiveState,SubState,Result,ExecMainStartTimestamp", "--", OFFSITE_UNIT],
            capture_output=True, text=True, check=True, timeout=3,
            env=dict(os.environ, LC_ALL="C", TZ="UTC", SYSTEMD_COLORS="0"),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    state = fields.get("ActiveState")
    if fields.get("LoadState") != "loaded" or state not in UNIT_STATES:
        return None
    try:
        execution_at = datetime.strptime(
            fields["ExecMainStartTimestamp"], "%a %Y-%m-%d %H:%M:%S UTC",
        ).replace(tzinfo=timezone.utc).timestamp()
    except (KeyError, ValueError):
        execution_at = None
    outcome = fields.get("Result", "")
    return {"state": state, "substate": compact(fields.get("SubState"), 64),
            "result": compact(outcome, 64), "execution_at": execution_at,
            "detail": f"Задание внешнего бэкапа · {state}"
                      + (f" · результат {compact(outcome, 64)}" if outcome else "")}


def _check(kind, target, status, detail):
    return {"kind": kind, "target": compact(target, 180), "status": status, "detail": compact(detail)}


def _journal_signals(unit, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0 or not UNIT_NAME.fullmatch(unit):
        return ()
    try:
        completed = subprocess.run(
            ["/usr/bin/journalctl", "--quiet", "--no-pager", "--output=cat",
             "--lines=12", "--since=-30min", f"--unit={unit}"],
            capture_output=True, check=True, timeout=min(remaining, 3), text=True, errors="replace",
            env=dict(os.environ, LC_ALL="C", SYSTEMD_COLORS="0"),
        )
    except (OSError, subprocess.SubprocessError):
        return ()
    # Avoid sending raw journal messages, which may contain credentials or user data.
    tail = completed.stdout[-24_000:].lower()
    patterns = (
        (("start request repeated too quickly", "start-limit-hit"),
         "systemd зафиксировал исчерпание лимита запусков."),
        (("main process exited", "failed with result"),
         "В свежем журнале systemd есть завершение процесса с ошибкой."),
        (("out of memory", "oom-kill"),
         "В журнале этой службы есть признак завершения из-за памяти."),
    )
    return tuple(message for words, message in patterns if any(word in tail for word in words))


def _pressure(kind):
    key = {"cpu": "cpu", "memory": "memory", "disk": "io"}.get(kind)
    if key is None:
        return ()
    try:
        pressure = safe_files.read_text(f"/proc/pressure/{key}", 2048)
    except (OSError, ValueError):
        return ()
    rows = dict(re.findall(r"(?m)^(some|full)\s+avg10=[\d.]+\s+avg60=([\d.]+)", pressure))
    if not rows:
        return ()
    values = [f"{scope} {rows[scope]}%" for scope in ("some", "full") if scope in rows]
    return (_check("pressure", key, "confirmed", f"Ожидание ресурсов за 60 с · {', '.join(values)}"),)


def _endpoint_checks(url, facts):
    direct = (facts.get("endpoints") or {}).get(url)
    external = (facts.get("external_sites") or {}).get(url)
    checks, causes = [], []
    if isinstance(direct, dict):
        http = direct.get("http")
        if direct.get("planned_restart"):
            checks.append(_check("http", url, "unknown", "Идёт плановый перезапуск сайта."))
        else:
            checks.append(_check("http", url, "confirmed",
                                 f"Локальный HTTP {http}" if http else "Локальный HTTP не отвечает."))
    if isinstance(external, dict):
        band = external.get("band")
        checks.append(_check("external_sites", url, "confirmed" if band else "unknown",
                             external.get("detail") or "Внешняя проверка недоступна."))
        if (band == "crit" and isinstance(direct, dict) and not direct.get("planned_restart")
                and alert_policy.http_ok(direct.get("http"))):
            causes.append("Локальный маршрут отвечает. Сбой подтверждён на внешнем пути к адресу.")
    if isinstance(direct, dict) and type(direct.get("cert_days")) is int:
        checks.append(_check("cert", url, "confirmed", f"Измеренный запас сертификата · {direct['cert_days']} дн."))
    return checks, causes


def _dependency_scope(events, facts):
    if any(event["kind"] in ("http", "external_sites") for event in events):
        return "Затронут адрес проекта. Локальная и внешняя доступность проверяются отдельно."
    if any(event.get("slot") == "coverage.remote" for event in events):
        remote = facts.get("remote")
        if isinstance(remote, dict):
            counted = sum(isinstance(row, dict) and row.get("reachable") is True for row in remote.values())
            return f"Телеметрия · отвечают {counted} из {len(remote)} агентов."
    if all(event["kind"] == "offsite" for event in events):
        return "Затронута свежесть внешней копии и возможность восстановления."
    return "Влияние на клиентов уточняется по проверкам рабочей функции сервиса."


def _transition_check(event, state, now):
    transitions = state.get("recent_transitions") or ()
    target = alert_policy.target_id(event)
    for change in reversed(transitions[-50:]):
        if not isinstance(change, dict) or not {"kind", "key"} <= change.keys():
            continue
        if alert_policy.target_id(change) != target:
            continue
        try:
            stamp = datetime.fromisoformat(change["at"].replace("Z", "+00:00"))
        except (AttributeError, KeyError, TypeError, ValueError):
            continue
        if stamp.tzinfo is not None and 0 <= now - stamp.timestamp() <= 3600:
            return _check("history", event["key"], "confirmed",
                          f"Состояние менялось в {stamp.astimezone(timezone.utc):%H:%M} UTC.")
    return None


def diagnose(events, live, state, now, deadline):
    facts, bands = state["facts"], state["bands"]
    checks, causes, active, unknown = [], [], [], 0
    offsite = any(event["kind"] == "offsite" for event in events)
    if offsite:
        row = facts.get("offsite_job")
        job = row if isinstance(row, dict) else None
    else:
        job = None
    current = {alert_policy.target_id(event): event for event in (live or {}).get("events", [])}
    seen = set()
    for original in events:
        target = alert_policy.target_id(original)
        if target in seen:
            continue
        seen.add(target)
        kind, key = original["kind"], original["key"]
        band = alert_policy.band_at(original, bands, facts)
        if band == "ok":
            checks.append(_check(kind, key, "recovered", "Контрольный замер в норме."))
            continue
        if band is None:
            unknown += 1
            checks.append(_check(kind, key, "unknown", "Нет свежего подтверждения состояния."))
            continue
        active.append(target)
        event = current.get(target, original)
        checks.append(_check(kind, key, "confirmed", event.get("detail") or "Сбой подтверждён."))
        transition = _transition_check(original, state, now)
        if transition:
            checks.append(transition)
        if kind in ("http", "cert", "external_sites"):
            evidence, reasons = _endpoint_checks(key, facts)
            checks.extend(evidence)
            causes.extend(reasons)
        elif kind in ("systemd", "restart_loop"):
            units = (facts.get("systemd") or {}).get("restart_counts") or {}
            unit = units.get(key)
            if isinstance(unit, dict) and type(unit.get("count")) is int:
                checks.append(_check("systemd", key, "confirmed",
                                     f"Счётчик перезапусков systemd · {unit['count']}"))
            if len(checks) < MAX_CHECKS:
                for signal in _journal_signals(key, deadline):
                    checks.append(_check("journal", key, "confirmed", signal))
        elif kind in ("cpu", "memory", "disk"):
            checks.extend(_pressure(kind))

    if active:
        status = "observed"
        summary = f"Свежие проверки подтверждают отклонения по {len(active)} целям."
        scope = _dependency_scope([event for event in events if alert_policy.target_id(event) in active], facts)
        if unknown:
            summary += f" Ещё у {unknown} целей состояние не подтверждено."
    elif unknown:
        status, summary = "unknown", "Не удалось перепроверить все затронутые цели."
        scope = "Влияние на сервисы пока не установлено."
    else:
        status, summary = "recovered", "Контрольный замер подтвердил восстановление всех целей."
        scope = "Актуального ухудшения по этим проверкам нет."
    report = {"version": 1, "checked_at": now, "snapshot_at": state["updated_at"],
              "status": status, "summary": summary, "scope": scope,
              "causes": list(dict.fromkeys(causes))[:4], "checks": checks[:MAX_CHECKS],
              "active_targets": active}
    if job is not None:
        report["offsite_job"] = job
    return report
