"""Incident policy; this process has no permission to perform a repair."""

import json
import os
import re
import stat
from datetime import datetime
from pathlib import Path

import alert_policy
import safe_files

STATE = Path(os.environ.get("WATCHDOG_STATE_DIR", "/var/lib/watchdog"))
REPORTS = Path(os.environ.get("WATCHDOG_DUTY_REPORTS", "/var/lib/watchdog-duty"))
PILOT = Path("/var/lib/watchdog-pilot/bot-agent.json")
INCIDENT_ID = re.compile(r"\d{8}T\d{6}Z(?:-\d{1,3})?")
PILOT_UNIT = "bot-agent.service"
EVIDENCE_AGE = 15 * 60
DIAGNOSIS_WAIT = 5 * 60
ROUTINE_WAIT = 30 * 60
BACKUP_WAIT = 20 * 60
PILOT_WAIT = 10 * 60
RANK = {"warn": 1, "crit": 2}
ROUTINE = {"cpu", "memory", "temperature", "disk"}


def enabled():
    return os.environ.get("WATCHDOG_DUTY_ENABLED") == "1"


def read(path, limit=64_000):
    try:
        row = safe_files.read_json(path, limit=limit)
    except (OSError, ValueError):
        return {}
    return row if isinstance(row, dict) else {}


def _fresh(timestamp, now, window):
    return type(timestamp) in (float, int) and 0 <= now - timestamp < window


def pilot_receipt(now, path=None):
    """Check trust on the open file descriptor, including the privileged parent."""
    path = PILOT if path is None else path
    try:
        parent = path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid or parent.st_mode & 0o022:
            return {}
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags), encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if (info.st_uid or info.st_mode & 0o022 or info.st_size > 16_384
                    or not stat.S_ISREG(info.st_mode)):
                return {}
            receipt = json.load(stream)
    except (OSError, ValueError):
        return {}
    if (not isinstance(receipt, dict) or receipt.get("unit") != PILOT_UNIT
            or not _fresh(receipt.get("updated_at"), now, 5 * 60)):
        return {}
    return receipt


PILOT_DETAILS = {
    "healthy": "Локальный агент отвечает на проверочный запрос.",
    "observing": "Проверяю локальный агент и жду попытку восстановления systemd.",
    "verifying": "Проверяю, восстановилась ли передача метрик.",
    "recovered": "После восстановления агент снова отвечает на проверочные запросы.",
    "owner": "Штатное восстановление локального агента исчерпано или недоступно.",
}
PILOT_REASONS = {
    "maintenance": "Служба находится на обслуживании.",
    "supervisor_wait": "Штатный supervisor ещё пытается поднять службу.",
    "command_rejected": "Systemd отклонил попытку перезапуска.",
    "function_check_failed": "Метрики после запуска получить не удалось.",
    "cooldown": "Лимит попыток для службы уже использован.",
}


def pilot_facts(now):
    receipt = pilot_receipt(now)
    status = receipt.get("status")
    if status == "observing" and receipt.get("reason") == "maintenance":
        return {PILOT_UNIT: {"band": None, "status": "maintenance",
                             "detail": "Локальный агент находится на плановом обслуживании."}}
    if status not in PILOT_DETAILS:
        if PILOT.parent.is_dir():
            return {PILOT_UNIT: {"band": "warn", "status": "unknown",
                                 "detail": "У проверяющего локальный агент нет свежего результата."}}
        return {}
    band = "crit" if status == "owner" else "warn" if status in ("observing", "verifying") else "ok"
    detail = PILOT_DETAILS[status]
    reason = PILOT_REASONS.get(receipt.get("reason"))
    if reason:
        detail += " " + reason
    return {PILOT_UNIT: {"band": band, "detail": detail, "status": status}}


def reports(incident, events, now):
    if not INCIDENT_ID.fullmatch(incident):
        return {}, {}
    root = REPORTS / incident
    if root.is_symlink():
        return {}, {}
    targets = {alert_policy.target_id(event) for event in events}
    diagnosis = read(root / "diagnosis.json")
    observed = diagnosis.get("active_targets")
    if (not _fresh(diagnosis.get("checked_at"), now, EVIDENCE_AGE)
            or not isinstance(observed, list) or not targets.issubset(observed)):
        diagnosis = {}
    review = read(root / "triage.json", limit=16_000)
    evidence = review.get("targets")
    if (review.get("status") == "reviewed"
            and (not isinstance(evidence, list) or not targets.issubset(evidence))):
        review = {}
    return diagnosis, review


def on_hold(notice, facts, diagnosis, review, now):
    """Return the reason for continued observation or an empty string for escalation."""
    events = notice["events"]
    age = now - datetime.fromisoformat(notice["created_at"].replace("Z", "+00:00")).timestamp()
    if any(event["severity"] == "crit" for event in events):
        return ""
    if all(event["kind"] == "offsite" and event.get("slot") == "offsite.external" for event in events):
        job = diagnosis.get("offsite_job") or facts.get("offsite_job") or {}
        if age < BACKUP_WAIT and job.get("state") in ("activating", "active"):
            return "Штатное задание ещё публикует копию. Жду подтверждённую внешнюю квитанцию."
    if all(event["kind"] == "pilot" and event["key"] == PILOT_UNIT for event in events):
        pilot = (facts.get("pilot") or {}).get(PILOT_UNIT) or {}
        if age < PILOT_WAIT and pilot.get("status") in ("observing", "verifying"):
            return "Ведётся штатное восстановление локального агента."
    if age < DIAGNOSIS_WAIT and (not diagnosis or (notice.get("meta", {}).get("review_group") and not review)):
        return "Собираю свежие данные и проверяю влияние."
    if notice.get("meta", {}).get("review_group"):
        import triage

        if review and triage.can_wait(notice, review) and _fresh(review.get("at"), now, triage.RECHECK_SECONDS):
            return "Вывод по группе подтверждён. Жду дополнительный замер."
    elif age < ROUTINE_WAIT and all(event["kind"] in ROUTINE for event in events):
        return "Предупреждение о ресурсах перепроверяется по свежим замерам."
    return ""


QUESTIONS = {
    "offsite": "Нужно решить, где восстановить внешнюю выгрузку или как подтвердить пригодность копии.",
    "pilot": "Нужно решить, когда вручную восстановить локальный агент метрик.",
    "external_sites": "Нужно решить, восстанавливать внешний маршрут или переводить клиентов на проверенный адрес.",
    "cert": "Нужно решить, как восстановить продление сертификата для этого адреса.",
    "systemd": "Нужно решить, восстанавливать службу вручную или возвращаться к предыдущей конфигурации.",
    "restart_loop": "Нужно решить, останавливать цикл перезапусков или откатывать неудачный запуск.",
    "disk": "Нужно выбрать, какие данные переносить или какой раздел расширить.",
    "coverage": "Нужно решить, как вернуть надёжное наблюдение за указанной частью системы.",
}


def decision(notice, diagnosis, review):
    first = notice["events"][0]
    question = QUESTIONS.get(first["kind"],
                             "Нужно решить, разбирать проблему сейчас или согласовать окно обслуживания.")
    if first.get("slot") == "offsite.restore":
        question = "Нужно решить, какую копию испытать дальше и когда проверить причину отказа восстановления."
    if review.get("confidence") == "high" and review.get("question"):
        question = review["question"]
    return {"question": question[:320], "diagnosis": diagnosis, "review": review}


def record(notice, state, reason, now):
    path = Path(notice["incident_dir"]) / "duty.json"
    existing = read(path)
    history = existing.get("history") or []
    if not history or (history[-1]["state"], history[-1]["reason"]) != (state, reason):
        history.append({"state": state, "reason": reason, "at": now})
        safe_files.atomic_json(path, {"state": state, "history": history[-32:]})


def summary(now):
    counts = {"observing": 0, "owner": 0, "recovered": 0}
    try:
        names = (STATE / "incidents").iterdir()
        for path in names:
            if not INCIDENT_ID.fullmatch(path.name) or path.is_symlink():
                continue
            journal = read(path / "duty.json")
            state = journal.get("state")
            if state in ("requires_owner", "notified") and read(path / "followup.json").get("state") != "closed":
                counts["owner"] += 1
            elif state in ("observing", "recovered"):
                history = journal.get("history") or []
                if state == "observing" and not (STATE / "pending-notifications" / f"{path.name}.json").is_file():
                    continue
                if history and _fresh(history[-1].get("at"), now, 86400):
                    counts[state] += 1
    except OSError:
        return None
    return counts


def delivered(facts, bands, transitions=()):
    """Index live targets by the single card already shown to the owner."""
    recovered = {}
    for event in transitions:
        if not isinstance(event, dict) or event.get("to") != "ok" or not {"kind", "key"} <= event.keys():
            continue
        try:
            stamp = datetime.fromisoformat(event["at"].replace("Z", "+00:00")).timestamp()
        except (AttributeError, KeyError, ValueError, TypeError):
            continue
        key = alert_policy.target_id(event)
        recovered[key] = max(recovered.get(key, 0), stamp)
    indexed = {}
    try:
        names = sorted((STATE / "incidents").iterdir(), reverse=True)
    except OSError:
        return indexed
    for path in names:
        if not INCIDENT_ID.fullmatch(path.name) or path.is_symlink():
            continue
        receipt = read(path / "message.json")
        message_id = receipt.get("message_id")
        track = read(path / "followup.json")
        if type(message_id) is not int or track.get("state") == "closed":
            continue
        result = read(path / "verdict.json", limit=2_000_000)
        for event in result.get("events") or []:
            if not isinstance(event, dict) or "key" not in event or "kind" not in event:
                continue
            severity = event.get("severity")
            if severity in RANK and alert_policy.band_at(event, bands, facts) in RANK:
                key = alert_policy.target_id(event)
                sent_at = receipt.get("sent_at")
                if key in (track.get("verified_recovered") or ()):
                    continue
                if type(sent_at) in (int, float) and recovered.get(key, 0) > sent_at:
                    continue
                indexed.setdefault(key, {"incident": path.name, "message": message_id, "severity": severity})
    return indexed


def unique_events(notice, index):
    unique, linked = [], []
    for event in notice["events"]:
        prior = index.get(alert_policy.target_id(event))
        if prior:
            linked.append(prior)
        if not prior or RANK[event["severity"]] > RANK[prior["severity"]]:
            unique.append(event)
    return unique, linked
