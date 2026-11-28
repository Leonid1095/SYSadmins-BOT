#!/usr/bin/env python3
"""Resolve an incident offer against trusted files and current service state."""

import json
import os
import pwd
import re
import stat
import sys
from pathlib import Path
from datetime import datetime, timezone

LIB_DIR = "/usr/local/lib/watchdog"
AUDIT_LOG = "/var/log/watchdog-remedy.log"
STATE = Path("/var/lib/watchdog")
RECEIPTS = Path("/var/lib/watchdog-remedy")
ID = re.compile(r"[0-9]{8}T[0-9]{6}Z(?:-[0-9]{1,3})?")
MAX_AGE = 45 * 60
OFFER_RULES = {
    "restart_unit": ("systemd", "failed"),
    "reset_failed": ("systemd", "failed"),
    "start_container": ("docker", "stopped"),
    "restart_container": ("docker", "unhealthy"),
}

sys.path.insert(0, LIB_DIR)
try:
    import catalog
except ImportError:
    print(json.dumps({"ok": False, "output": f"Каталог действий не установлен в {LIB_DIR}"},
                     ensure_ascii=False))
    sys.exit(2)


def audit(entry):
    """Пишет строку аудита. Сбой записи не должен прятать результат действия,
    но и молчать о нём нельзя — уходит в stderr."""
    entry["at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        caller = os.environ.get("SUDO_UID")
        entry["caller"] = pwd.getpwuid(int(caller)).pw_name if caller else f"uid={os.getuid()}"
    except (KeyError, ValueError, TypeError):
        entry["caller"] = "неизвестен"
    try:
        with open(AUDIT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        os.chmod(AUDIT_LOG, 0o600)
    except OSError as exc:
        print(f"аудит не записан: {exc}", file=sys.stderr)


def _trusted(path, uid, directory=False):
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
        raise catalog.RemedyError("Источник инцидента имеет недопустимые права.")


def _read(path, uid):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                or info.st_mode & 0o022 or info.st_size > 2_000_000):
            raise catalog.RemedyError("Файл инцидента недоступен для доверенной проверки.")
        return json.load(stream)


def load_offer(incident, index, now):
    if not ID.fullmatch(incident) or not re.fullmatch(r"[0-3]", index):
        raise catalog.RemedyError("Некорректный номер инцидента или действия.")
    uid = STATE.lstat().st_uid
    for directory in (STATE, STATE / "incidents", STATE / "incidents" / incident):
        _trusted(directory, uid, directory=True)

    result = _read(STATE / "incidents" / incident / "verdict.json", uid)
    created = datetime.fromisoformat(result["created_at"])
    if not 0 <= (now - created).total_seconds() <= MAX_AGE:
        raise catalog.RemedyError("Инцидент устарел. Проверьте текущее состояние.")
    options = result.get("verdict", {}).get("options") or []
    if int(index) >= len(options):
        raise catalog.RemedyError("Такого варианта в инциденте нет.")
    action, target = options[int(index)].get("action"), options[int(index)].get("target")
    if action not in OFFER_RULES or not isinstance(target, str):
        raise catalog.RemedyError("Эта операция доступна только администратору сервера.")
    kind, field = OFFER_RULES[action]
    if not any(e.get("kind") == kind and e.get("list_field") == field and e.get("key") == target
               and e.get("severity") in ("warn", "crit") for e in result.get("events", [])):
        raise catalog.RemedyError("Действие не соответствует фактам инцидента.")
    snapshot = _read(STATE / "state.json", uid)
    collected = datetime.fromisoformat(snapshot["updated_at"])
    if not 0 <= (now - collected).total_seconds() < 15 * 60:
        raise catalog.RemedyError("Снимок устарел. Дождитесь нового прохода Сторожа.")
    section = snapshot.get("facts", {}).get(kind, {})
    if target not in section.get(field, []) or target in section.get("planned", []):
        raise catalog.RemedyError("В последнем снимке цель вне этого состояния или на обслуживании.")
    return action, target


def claim_offer(incident, index):
    RECEIPTS.mkdir(mode=0o700, exist_ok=True)
    _trusted(RECEIPTS, os.geteuid(), directory=True)
    for path in RECEIPTS.iterdir():
        if path.stat(follow_symlinks=False).st_mtime < datetime.now(timezone.utc).timestamp() - 86400:
            path.unlink()
    try:
        with (RECEIPTS / f"{incident}-{index}").open("x"):
            pass
    except FileExistsError as exc:
        raise catalog.RemedyError("Это подтверждение уже было использовано.") from exc


def main(argv):
    action, target, incident = None, None, None
    try:
        if len(argv) == 3 and argv[0] == "--incident":
            incident, index = argv[1:]
            action, target = load_offer(incident, index, datetime.now(timezone.utc))
            claim_offer(incident, index)
        elif os.geteuid() == 0 and not os.environ.get("SUDO_UID") and 1 <= len(argv) <= 2:
            action, *rest = argv
            target = rest[0] if rest else None
        else:
            raise catalog.RemedyError("Ожидается подтверждённый вариант наблюдаемого инцидента.")
        result = catalog.execute(action, target)
    except catalog.RemedyError as exc:
        result = {"ok": False, "action": action, "target": target,
                  "output": f"Отклонено: {exc}", "rejected": True}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        result = {"ok": False, "action": action, "target": target,
                  "output": "Сбой проверки или выполнения заявки. Проверьте журнал.", "rejected": True}

    audit(dict(result, incident=incident))
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
