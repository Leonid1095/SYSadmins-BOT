"""Backup receipts and rolling systemd restart observations."""

import json
import re
from datetime import datetime, timezone
from pathlib import Path

OFFSITE_RECEIPT = Path("/mnt/hdd/plgames-ops/offsite-spool/last-success.json")
OFFSITE_TIMER = Path("/etc/systemd/system/plgames-offsite-backup.timer")
RESTORE_TIMER = Path("/etc/systemd/system/plgames-offsite-restore-test.timer")
RESTORE_RECEIPT = OFFSITE_RECEIPT.with_name("last-restore.json")
OFFSITE_WARN_HOURS = 26
OFFSITE_CRIT_HOURS = 30
RESTART_WINDOW_SECONDS = 15 * 60
RESTART_LIMIT = 3


def offsite_status(path, now):
    """Measure data age from the verified snapshot, independent of job exit code."""
    try:
        with path.open(encoding="utf-8") as stream:
            receipt = json.load(stream)
        tag = receipt["snapshot"]
        if not re.fullmatch(r"offsite-[0-9]{8}T[0-9]{6}Z", tag):
            raise ValueError("invalid snapshot tag")
        moment = datetime.strptime(tag, "offsite-%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        verified = datetime.fromisoformat(str(receipt["verified_at"]).replace("Z", "+00:00"))
        if verified.tzinfo is None or not moment <= verified <= now:
            raise ValueError("inconsistent receipt timestamps")
        if int(receipt["parts"]) <= 0 or int(receipt["release_id"]) <= 0:
            raise ValueError("empty release")
    except (OSError, ValueError, TypeError, KeyError, OverflowError):
        return {"band": "crit", "detail": "Нет читаемой квитанции о подтверждённой внешней копии."}
    hours = (now - moment).total_seconds() / 3600
    band = "crit" if hours >= OFFSITE_CRIT_HOURS else "warn" if hours >= OFFSITE_WARN_HOURS else "ok"
    return {"band": band, "age_hours": int(hours),
            "detail": f"Последняя подтверждённая внешняя копия содержит данные за {moment:%d.%m %H:%M} UTC. "
                      f"Возраст данных — {hours:.1f} ч."}


def restore_status(path, now):
    checks = ("remote_download", "all_sha256", "gpg_decryption",
              "restored_plgamesbot_sqlite", "host_pg_restored")
    try:
        with path.open(encoding="utf-8") as stream:
            receipt = json.load(stream)
        snapshot = datetime.strptime(receipt["snapshot"], "offsite-%Y%m%dT%H%M%SZ").replace(
            tzinfo=timezone.utc)
        checked = datetime.fromisoformat(str(receipt["checked_at"]).replace("Z", "+00:00"))
        if not snapshot <= checked <= now or not all(receipt.get(check) is True for check in checks):
            raise ValueError("restore did not complete")
    except (OSError, ValueError, TypeError, KeyError):
        return {"band": "crit", "detail": "Нет квитанции об успешном пробном восстановлении."}
    days = (now - checked).total_seconds() / 86400
    band = "crit" if days >= 9 else "warn" if days >= 8 else "ok"
    return {"band": band, "detail": f"Копия за {snapshot:%d.%m %H:%M} UTC восстановлена "
                                   f"в изолированной среде {checked:%d.%m %H:%M} UTC."}


def restart_status(observations, previous, now):
    """Count fresh increments only. Existing counters serve as the initial baseline."""
    rows = {}
    tracking = dict(previous)
    for unit, observation in observations.items():
        earlier = previous.get(unit, {})
        count = observation["count"]
        gap = now - earlier.get("observed_at", now)
        old_count = earlier.get("count", count) if 0 <= gap < RESTART_WINDOW_SECONDS else count
        samples = [
            [at, amount] for at, amount in earlier.get("samples", [])
            if 0 <= now - at < RESTART_WINDOW_SECONDS
        ]
        if count > old_count:
            samples.append([now, count - old_count])
        recent = sum(amount for _, amount in samples)
        # Keep an open incident when systemd is still trying to activate the service.
        active = observation["active"]
        looping = recent >= RESTART_LIMIT or (
            earlier.get("looping") and (active != "active" or recent > 0))
        if recent >= RESTART_LIMIT:
            detail = f"Автоматических перезапусков за последние 15 минут: {recent}."
        elif looping:
            detail = "После серии перезапусков устойчивое состояние ещё не подтверждено."
        else:
            detail = "За последние 15 минут серии перезапусков не было."
        rows[unit] = {"band": "crit" if looping else "ok", "detail": detail}
        tracking[unit] = {"count": count, "observed_at": now,
                          "samples": samples, "looping": bool(looping)}
    return rows, tracking
