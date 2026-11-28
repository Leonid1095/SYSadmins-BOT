#!/usr/bin/env python3
"""Collect incident evidence off the monitoring and notification critical path."""

from datetime import datetime, timezone
import fcntl
import os
from pathlib import Path
import re
import stat
import sys
import time

import diagnostics
from notify import current_notice
import safe_files
import triage


STATE_DIR = Path(os.environ.get("WATCHDOG_STATE_DIR", "/var/lib/watchdog"))
OUTPUT_DIR = Path(os.environ.get("WATCHDOG_DUTY_REPORTS", "/var/lib/watchdog-duty"))
INCIDENT_NAME = re.compile(r"([0-9]{8}T[0-9]{6}Z)(?:-[0-9]{1,3})?")
SNAPSHOT_MAX_AGE = 15 * 60
INCIDENT_MAX_AGE = 24 * 3600
REVIEW_MAX_AGE = 15 * 60
MAX_DIAGNOSES = 12
PROBE_BUDGET = 16
REPORT_TTL = 14 * 24 * 3600


def _read(path, size=16_384):
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            return None
        value = safe_files.read_json(path, limit=size)
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _time(value):
    try:
        timestamp = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return timestamp.timestamp() if timestamp.tzinfo is not None else None


def _trusted_dir(path):
    try:
        info = path.lstat()
    except OSError:
        return False
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022


def _incident_at(name):
    match = INCIDENT_NAME.fullmatch(name)
    if not match:
        return None
    try:
        return datetime.strptime(match[1], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def _candidates(source, output, now):
    incidents = source / "incidents"
    if not _trusted_dir(incidents):
        return []
    candidates = []
    for path in incidents.iterdir():
        created = _incident_at(path.name)
        if created is None or not 0 <= now - created < INCIDENT_MAX_AGE or not _trusted_dir(path):
            continue
        receipt = _read(path / "message.json")
        queued = _read(source / "pending-notifications" / f"{path.name}.json", 2_000_000)
        report_path = output / path.name / "diagnosis.json"
        previous = _read(report_path) if _trusted_dir(report_path.parent) else None
        track = _read(path / "followup.json") or {}
        if track.get("state") in ("closed", "stale") and not previous:
            continue
        if not (receipt or queued or previous):
            continue
        verdict = queued or _read(path / "verdict.json", 2_000_000)
        if not verdict or verdict.get("incident") != path.name:
            continue
        observed = (verdict.get("events"), verdict.get("awaiting_data"))
        events = [event for rows in observed if isinstance(rows, list) for event in rows
                  if isinstance(event, dict) and event.get("severity") in ("warn", "crit")
                  and isinstance(event.get("kind"), str) and isinstance(event.get("key"), str)]
        if not events:
            continue
        critical = any(event["severity"] == "crit" for event in events)
        key = (bool(previous), not critical, -created)
        candidates.append((key, path.name, created, dict(verdict, events=events), previous))
    return sorted(candidates)


def _output_target(base, name):
    dest = base / name
    dest.mkdir(mode=0o750, exist_ok=True)
    if not _trusted_dir(dest):
        raise PermissionError("Недопустимый каталог диагностики")
    return dest


def _prune(output, now):
    for dest in output.iterdir():
        created = _incident_at(dest.name)
        if created is None or now - created < REPORT_TTL or not _trusted_dir(dest):
            continue
        for name in ("triage.json", "diagnosis.json"):
            (dest / name).unlink(missing_ok=True)
        try:
            dest.rmdir()
        except OSError:
            pass


def _review_context(live, report):
    if not report:
        return live
    checks = report.get("checks") or ()
    events = []
    for event in live["events"]:
        original = diagnostics.compact(event.get("detail"), 180)
        target = diagnostics.compact(event["key"], 180)
        extra = list(dict.fromkeys(row["detail"] for row in checks
                                   if row["target"] == target and row["detail"] != original))
        details = " ".join(filter(None, [original, *extra]))[:400]
        events.append(dict(event, detail=details))
    return dict(live, events=events)


def run_once(source, output, now=None):
    now = time.time() if now is None else now
    state = _read(source / "state.json", 8_000_000)
    if state is None:
        return 0
    collected = _time(state.get("updated_at"))
    if collected is None or not 0 <= now - collected < SNAPSHOT_MAX_AGE:
        return 0
    if not isinstance(state.get("facts"), dict) or not isinstance(state.get("bands"), dict):
        return 0

    analysed, to_review = 0, None
    probe_deadline = time.monotonic() + PROBE_BUDGET
    for _, name, created, verdict, previous in _candidates(source, output, now):
        try:
            live = current_notice(verdict, state)
            existing = output / name
            report = previous
            if previous is None or previous.get("snapshot_at") != state["updated_at"]:
                if analysed < MAX_DIAGNOSES:
                    report = diagnostics.diagnose(verdict["events"], live, state, now, probe_deadline)
                    if previous is None or previous.get("status") != "recovered" or report["status"] != "recovered":
                        dest = _output_target(output, name)
                        safe_files.atomic_json(dest / "diagnosis.json", report)
                        analysed += 1
            if (to_review is None and live and 0 <= now - created < REVIEW_MAX_AGE
                    and (live.get("meta") or {}).get("review_group")
                    and not (existing / "triage.json").exists()):
                to_review = (name, _review_context(live, report))
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            print(f"watchdog-duty: невозможно собрать диагностику {name}", file=sys.stderr)

    if to_review:
        name, live = to_review
        dest = _output_target(output, name)
        # The shared reviewer normally stores its attempt budget in the collector tree.
        original = triage.STATE_DIR
        try:
            triage.STATE_DIR = output
            triage.review(dict(live, incident_dir=str(dest)), now=now)
        finally:
            triage.STATE_DIR = original
    _prune(output, now)
    return analysed


def main():
    if not _trusted_dir(STATE_DIR):
        return 0
    if not _trusted_dir(OUTPUT_DIR):
        raise PermissionError("Недопустимый каталог состояния дежурного Сторожа")
    fd = os.open(OUTPUT_DIR / ".run.lock",
                 os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o640)
    with os.fdopen(fd, "r") as lock:
        if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
            raise PermissionError("Недопустимая блокировка дежурного Сторожа")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        count = run_once(STATE_DIR, OUTPUT_DIR)
    if count:
        print(f"Обновлено диагностик инцидентов · {count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
