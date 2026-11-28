#!/usr/bin/env python3
"""Deliver validated, recent outage observations to one configured chat."""

import argparse
import fcntl
import json
import os
import time
from pathlib import Path

import external_watch as observer

MAX_OBSERVATION_AGE = 150
MIN_ATTEMPT_GAP = 45
MAX_NEW_PER_HOUR = 3
RECEIPT_RETENTION = 7 * 86400
STATE_DIR = Path("/var/lib/plgames-external-watch-dispatch")


def load_state(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"version": 1, "last_attempt": 0, "opened": [], "receipts": {}}
    if (not isinstance(data, dict) or data.get("version") != 1
            or not isinstance(data.get("receipts"), dict) or not isinstance(data.get("opened"), list)
            or type(data.get("last_attempt")) is not int):
        raise observer.ConfigError("Повреждено состояние отправителя")
    return data


def matches(sample, config, expected):
    if not isinstance(sample, dict) or sample.get("result") != expected:
        return False
    for key, names in (("targets", config.targets), ("controls", config.controls)):
        values = sample.get(key)
        if (not isinstance(values, dict) or set(values) != set(names)
                or any(not isinstance(row, dict) or type(row.get("ok")) is not bool
                       for row in values.values())):
            return False
    if not any(row["ok"] for row in sample["controls"].values()):
        return False
    down = sum(not row["ok"] for row in sample["targets"].values())
    return (down >= config.quorum) == (expected == "down")


def identifier(incident, latest):
    if not isinstance(incident, dict):
        return None
    opened = incident.get("opened_at")
    if type(opened) is not int or not 0 < opened <= latest or incident.get("id") != str(opened):
        return None
    return str(opened)


def candidate(state, report, config, telegram, now):
    latest = report["last"]
    active = report.get("active")
    incident_id = identifier(active, latest["at"])
    if (incident_id and report.get("failures") == observer.FAILURES
            and matches(latest, config, "down")):
        entry = state["receipts"].get(incident_id, {})
        can_open = entry.get("attempts") or len(state["opened"]) < MAX_NEW_PER_HOUR
        if can_open and not entry.get("message_id") and now >= entry.get("next_attempt", 0):
            return "open", active, latest
    for closed in report.get("closures", []):
        incident_id = identifier(closed, latest["at"])
        closed_at = closed.get("closed_at") if incident_id else None
        if (type(closed_at) is not int or not int(incident_id) <= closed_at <= latest["at"]
                or now - closed_at > observer.MAX_HISTORY_AGE):
            continue
        entry = state["receipts"].get(incident_id, {})
        if (entry.get("message_id") and entry.get("destination") == telegram.destination
                and not entry.get("edited_at") and now >= entry.get("edit_next_attempt", 0)
                and matches(closed.get("sample"), config, "up")):
            return "edit", closed, closed["sample"]
    return None


def dispatch(state, report, config, telegram, now, persist):
    latest = report.get("last") if isinstance(report, dict) else None
    observed = latest.get("at") if isinstance(latest, dict) else None
    if (type(observed) is not int or not 0 <= now - observed < MAX_OBSERVATION_AGE
            or report.get("config") != config.fingerprint
            or not isinstance(report.get("closures", []), list)):
        return "stale_observation"
    if 0 <= now - state["last_attempt"] < MIN_ATTEMPT_GAP:
        return "rate_limit"
    cutoff = now - RECEIPT_RETENTION
    active_id = identifier(report.get("active"), observed)
    state["receipts"] = {key: row for key, row in state["receipts"].items()
                         if key == active_id or int(key) >= cutoff}
    state["opened"] = [stamp for stamp in state["opened"] if 0 <= now - stamp < 3600]
    choice = candidate(state, report, config, telegram, now)
    if choice is None:
        return "ready"
    action, incident, sample = choice
    editing = action == "edit"
    entry = state["receipts"].setdefault(incident["id"], {})
    attempt_key, next_key = ("edit_attempts", "edit_next_attempt") if editing else ("attempts", "next_attempt")
    entry[attempt_key] = entry.get(attempt_key, 0) + 1
    entry[next_key] = now + min(60 * 2 ** min(entry[attempt_key] - 1, 4), 900)
    if not editing and entry[attempt_key] == 1:
        state["opened"].append(now)
    state["last_attempt"] = now
    persist()
    try:
        message_id = telegram.deliver(observer.human_notice(incident, sample, config, editing),
                                      entry["message_id"] if editing else None)
    except observer.DeliveryError as err:
        entry[next_key] = max(entry[next_key], now + err.retry_after)
        persist()
        return f"retry_{err}"
    if editing:
        entry["edited_at"] = now
    else:
        entry.update(message_id=message_id, destination=telegram.destination, sent_at=now)
    persist()
    return "recovery_edited" if editing else "alert_confirmed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-transport", action="store_true")
    args = parser.parse_args()
    try:
        telegram = observer.Telegram.load()
        if telegram is None:
            print('{"transport":"not_configured"}')
            return 3
        if args.check_transport:
            telegram.confirm_chat()
            print('{"transport":"ready","test_message_sent":false}')
            return 0
        config = observer.Config.load(observer.CONFIG_FILE)
        folder = Path(os.environ.get("CREDENTIALS_DIRECTORY", "/nonexistent"))
        report = json.loads((folder / "outage-observation").read_text(encoding="utf-8"))
        directory = Path(os.environ.get("STATE_DIRECTORY", STATE_DIR))
        with (directory / "sender.lock").open("a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            path = directory / "receipts.json"
            state = load_state(path)
            if not path.exists():
                observer.save(path, state)
            delivery = dispatch(state, report, config, telegram, int(time.time()),
                                lambda: observer.save(path, state))
        print(json.dumps({"delivery": delivery}))
    except (OSError, ValueError, observer.DeliveryError, TypeError, KeyError) as exc:
        print(json.dumps({"error": str(exc) if isinstance(exc, (observer.ConfigError, observer.DeliveryError))
                          else type(exc).__name__}, ensure_ascii=False))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
