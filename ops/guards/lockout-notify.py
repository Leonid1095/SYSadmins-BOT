#!/usr/bin/env python3
"""Deliver access guard reports separately from network checks and corrections."""

import fcntl
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


STATE = Path("/var/lib/plgames-ops/lockout-notify.json")
COOLDOWN = 6 * 3600
FIX_TTL = 24 * 3600
MAX_PENDING = 12
KINDS = ("fix", "self", "problem")


def input_groups(data):
    groups = [[], [], []]
    index = 0
    for item in data.removesuffix(b"\0").split(b"\0"):
        if item:
            groups[index].append(item.decode("utf-8"))
        else:
            index += 1
    if index != 2:
        raise ValueError("invalid report input")
    return groups


def fresh(entries, earliest, limit):
    return dict(sorted((item for item in entries.items() if item[1] > earliest),
                       key=lambda item: item[1])[-limit:])


def save(path, state):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, prefix=".lockout-notify-", delete=False) as stream:
        pending = Path(stream.name)
        try:
            json.dump(state, stream, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
            pending.replace(path)
        finally:
            pending.unlink(missing_ok=True)


def preview(text):
    return " ".join(text.split()).encode("utf-16-le")[:200].decode("utf-16-le", errors="ignore")


def make_message(fixes, self_fixes, problems, now):
    lines = ["🔓 Сторож доступа к серверу"]
    for text, seen in fixes.items():
        delayed = datetime.fromtimestamp(seen, timezone.utc).strftime(" (%d.%m %H:%M UTC)") if now - seen >= 600 else ""
        lines.append(f"✅ Исправлено{delayed} — {preview(text)}")
    for text in self_fixes[:4]:
        lines.append(f"🔓 Снят бан — {preview(text)}")
    for text in problems[:4]:
        lines.append(f"⚠️ Требует проверки — {preview(text)}")
    if len(self_fixes) > 4 or len(problems) > 4:
        lines.append("Полный список в журнале сторожа доступа.")
    return "\n".join(lines)


def deliver(path, groups, send, now):
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            original = json.loads(path.read_text())
        except FileNotFoundError:
            original = {"pending": {}, "sent": {kind: {} for kind in KINDS}}
        sent = {kind: fresh(original["sent"][kind], now - COOLDOWN, 64) for kind in KINDS}
        fixes, self_fixes, problems = (
            [item for item in dict.fromkeys(values) if item not in sent[kind]]
            for kind, values in zip(KINDS, groups, strict=True)
        )
        pending = fresh(original["pending"], now - FIX_TTL, MAX_PENDING)
        for item in fixes:
            pending.setdefault(item, now)
        if len(pending) > MAX_PENDING:
            print("  Очередь сторожа доступа ограничена, полный список исправлений есть в журнале")
            pending = fresh(pending, now - FIX_TTL, MAX_PENDING)
        state = {"pending": pending, "sent": sent}
        if "last_message_id" in original:
            state["last_message_id"] = original["last_message_id"]
        if state != original:
            save(path, state)
        if not (pending or self_fixes or problems):
            return

        message_id = send(make_message(pending, self_fixes, problems, now))
        if type(message_id) is not int or message_id < 1:
            return
        for kind, values in zip(KINDS, (pending, self_fixes, problems), strict=True):
            sent[kind].update(dict.fromkeys(values, now))
            sent[kind] = fresh(sent[kind], now - COOLDOWN, 64)
        state["last_message_id"] = message_id
        state["pending"] = {}
        save(path, state)
        print(f"  Уведомление доставлено (message_id={message_id})")


def telegram(token, owner, proxy, message):
    if not re.fullmatch(r"[0-9]+:[a-zA-Z0-9_-]+", token) or not re.fullmatch(r"-?[0-9]+", owner):
        print("  Уведомление не отправлено: нет действующих настроек Telegram")
        return None
    payload = json.dumps({"chat_id": int(owner), "text": message}, ensure_ascii=False)
    config = (f'url = "https://api.telegram.org/bot{token}/sendMessage"\n'
              f"data-binary = {json.dumps(payload, ensure_ascii=False)}\n")
    try:
        response = subprocess.run(
            ["/usr/bin/curl", "--disable", "--silent", "--max-time", "15", "--proxy", proxy,
             "--write-out", "\n%{http_code}", "--header", "Content-Type: application/json", "--config", "-"],
            input=config, capture_output=True, text=True, timeout=20,
        )
        body, _, code = response.stdout.rpartition("\n")
        if response.returncode == 0 and code == "200":
            result = json.loads(body)
            if result["ok"] is True:
                message_id = result["result"]["message_id"]
                if type(message_id) is int and message_id > 0:
                    return message_id
        status = f" (HTTP {code})" if re.fullmatch(r"[1-5][0-9]{2}", code) else ""
    except (KeyError, TypeError, ValueError, subprocess.TimeoutExpired):
        status = " (некорректная квитанция Telegram)"
    print(f"  Уведомление не подтверждено{status}. Разовые исправления сохранены для повтора.")
    return None


def main():
    os.umask(0o077)
    try:
        raw_token, raw_owner, raw_proxy, groups = sys.stdin.buffer.read().split(b"\0", 3)
        token, owner, proxy = (value.decode() for value in (raw_token, raw_owner, raw_proxy))
        deliver(STATE, input_groups(groups),
                lambda message: telegram(token, owner, proxy, message), int(time.time()))
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        print("  Сторож доступа не смог обработать состояние уведомлений")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
