#!/usr/bin/env python3
"""Observe public HTTPS from an independent host and retain incident evidence."""

import argparse
import concurrent.futures
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


CONFIG_FILE = Path("/etc/plgames-external-watch/settings.json")
STATE_DIR = Path("/var/lib/plgames-external-watch")
TELEGRAM_API = "https://api.telegram.org"
PROBE_TIMEOUT = 6
DELIVERY_TIMEOUT = 12
FAILURES = 3
RECOVERIES = 2
MIN_SAMPLE_GAP = 25
MAX_SAMPLE_GAP = 180
MAX_HISTORY_AGE = 48 * 3600
MAX_CLOSURES = 10


class ConfigError(ValueError):
    pass


def origin(url):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.port not in (None, 443)
            or parsed.query or parsed.fragment):
        raise ConfigError("Ожидается HTTPS-адрес без реквизитов доступа")
    return parsed.hostname, 443


def targets(options, key, minimum):
    endpoints = options.get(key)
    if not isinstance(endpoints, dict) or not minimum <= len(endpoints) <= 6:
        raise ConfigError(f"В {key} требуется от {minimum} до 6 целей")
    hosts = set()
    for label, url in endpoints.items():
        if (not isinstance(label, str) or not 1 <= len(label) <= 50
                or any(not char.isprintable() for char in label)
                or not isinstance(url, str) or len(url) > 300):
            raise ConfigError("Некорректная метка или адрес проверки")
        host, _ = origin(url)
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if "." not in host or host.endswith((".local", ".localhost")):
                raise ConfigError("Цель должна иметь публичное имя")
        else:
            if not address.is_global:
                raise ConfigError("Цель должна иметь публичный IP")
        if host in hosts:
            raise ConfigError(f"Повторяющийся origin в {key}")
        hosts.add(host)
    return endpoints, hosts


@dataclass(frozen=True)
class Config:
    observer: str
    targets: dict
    controls: dict
    quorum: int

    @classmethod
    def load(cls, path):
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ConfigError("Ожидается объект настройки")
        observed, observed_hosts = targets(data, "targets", 2)
        controls, control_hosts = targets(data, "controls", 1)
        observer, quorum = data.get("observer"), data.get("quorum")
        if (not isinstance(observer, str) or not 1 <= len(observer) <= 50
                or any(not char.isprintable() for char in observer)):
            raise ConfigError("Укажите короткую метку внешнего наблюдателя")
        if type(quorum) is not int or not 2 <= quorum <= len(observed):
            raise ConfigError("Порог недоступности должен учитывать от двух целей")
        if observed_hosts & control_hosts:
            raise ConfigError("Контрольный origin должен быть отдельным от наблюдаемых")
        return cls(observer, observed, controls, quorum)

    @property
    def fingerprint(self):
        data = json.dumps([self.targets, self.controls, self.quorum], sort_keys=True)
        return hashlib.sha256(data.encode()).hexdigest()


class SameOriginRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            same = origin(req.full_url) == origin(newurl)
        except ValueError:
            same = False
        if not same:
            raise HTTPError(req.full_url, code, "redirect blocked", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def probe(url):
    """Read response headers, honoring certificate verification and public DNS."""
    req = Request(url, method="GET", headers={"User-Agent": "PLGames-External-Watch/1",
                                            "Cache-Control": "no-cache"})
    try:
        opener = build_opener(ProxyHandler({}), SameOriginRedirect())
        with opener.open(req, timeout=PROBE_TIMEOUT) as response:
            status = response.status
        return {"ok": 200 <= status < 300, "status": status}
    except HTTPError as exc:
        status = exc.code
        exc.close()
        return {"ok": False, "status": status}
    except (URLError, TimeoutError, OSError, ValueError):
        return {"ok": False, "status": None}


def measure(config):
    urls = list(config.targets.values()) + list(config.controls.values())
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(urls), 8)) as workers:
        readings = dict(zip(urls, workers.map(probe, urls), strict=True))
    observed = {label: readings[url] for label, url in config.targets.items()}
    controls = {label: readings[url] for label, url in config.controls.items()}
    targets_down = sum(not row["ok"] for row in observed.values())
    if not any(row["ok"] for row in controls.values()):
        result = "inconclusive"
    elif targets_down >= config.quorum:
        result = "down"
    else:
        result = "up"
    return {"result": result, "targets": observed, "controls": controls}


def now_utc(timestamp):
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%d.%m.%Y %H:%M UTC")


def advance(state, sample, config, now):
    """Retain an open incident through outages or sparse observer samples."""
    prior = state.get("last", {})
    gap = now - prior.get("at", 0)
    same_policy = state.get("config") == config.fingerprint
    if same_policy and 0 <= gap < MIN_SAMPLE_GAP:
        return False
    consecutive = same_policy and 0 <= gap <= MAX_SAMPLE_GAP
    if not consecutive:
        state.update(failures=0, recoveries=0)
    state.update(last=dict(sample, at=now), config=config.fingerprint)
    active = state.get("active")
    result = sample["result"]
    if result == "down":
        state.update(failures=min(state["failures"] + 1, FAILURES), recoveries=0)
        if not active and state["failures"] == FAILURES:
            state["active"] = {"id": str(now), "opened_at": now}
    elif result == "up":
        state.update(failures=0, recoveries=min(state["recoveries"] + 1, RECOVERIES))
        if active and state["recoveries"] == RECOVERIES:
            closed = dict(active, closed_at=now, sample=sample)
            state["last_resolved"] = {key: closed[key] for key in ("id", "opened_at", "closed_at")}
            state["closures"] = [*state.get("closures", []), closed][-MAX_CLOSURES:]
            state["active"] = None
    else:
        state.update(failures=0, recoveries=0)
    state["closures"] = [item for item in state.get("closures", [])
                         if now - item["closed_at"] <= MAX_HISTORY_AGE]
    return True


def load_state(path):
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"version": 1, "failures": 0, "recoveries": 0, "active": None, "closures": []}
    if not isinstance(state, dict) or state.get("version") != 1:
        raise ConfigError("Несовместимый формат состояния")
    if any(type(state.get(key)) is not int or state[key] < 0 for key in ("failures", "recoveries")):
        raise ConfigError("Повреждены счётчики состояния")
    if (not isinstance(state.get("closures", []), list) or not isinstance(state.get("last", {}), dict)
            or not isinstance(state.get("active"), (dict, type(None)))):
        raise ConfigError("Повреждено состояние инцидентов")
    return state


def save(path, state):
    descriptor, temporary = tempfile.mkstemp(prefix=".state-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(state, stream, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


class DeliveryError(RuntimeError):
    def __init__(self, reason, retry_after=0):
        super().__init__(reason)
        self.retry_after = retry_after


@dataclass(frozen=True)
class Telegram:
    token: str
    chat: int

    @property
    def destination(self):
        identity = f"{self.token.split(':', 1)[0]}:{self.chat}"
        return hashlib.sha256(identity.encode()).hexdigest()

    @classmethod
    def load(cls):
        directory = os.environ.get("CREDENTIALS_DIRECTORY")
        if not directory:
            return None
        folder = Path(directory)
        try:
            data = json.loads((folder / "telegram").read_text(encoding="utf-8"))
        except FileNotFoundError:
            try:
                data = cls._parse_env((folder / "telegram-env").read_text(encoding="utf-8"))
            except FileNotFoundError:
                return None
        if not isinstance(data, dict):
            raise ConfigError("Некорректный формат настроек доставки")
        token, chat = data.get("token"), data.get("chat_id")
        if (not isinstance(token, str) or not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]{20,}", token)
                or type(chat) is not int or not chat):
            raise ConfigError("Некорректные реквизиты доставки")
        return cls(token, chat)

    @staticmethod
    def _parse_env(text):
        values = {}
        for line in text.splitlines():
            key, separator, value = line.strip().partition("=")
            if key not in ("TG_TOKEN", "TG_CHAT") or not separator:
                continue
            if key in values:
                raise ConfigError("Реквизиты доставки повторяются")
            value = value.strip()
            if len(value) >= 2 and value[0] in ("'", '"') and value[-1] == value[0]:
                value = value[1:-1]
            values[key] = value
        chat = values.get("TG_CHAT", "")
        if not re.fullmatch(r"-?[0-9]{1,16}", chat):
            raise ConfigError("Некорректные реквизиты доставки")
        return {"token": values.get("TG_TOKEN"), "chat_id": int(chat)}

    def request(self, method, payload):
        url = f"{TELEGRAM_API}/bot{self.token}/{method}"
        req = Request(url, data=json.dumps(payload, ensure_ascii=False).encode(),
                      headers={"Content-Type": "application/json"})
        try:
            opener = build_opener(ProxyHandler({}), SameOriginRedirect())
            with opener.open(req, timeout=DELIVERY_TIMEOUT) as response:
                status = response.status
                result = json.loads(response.read(65536))
        except HTTPError as exc:
            try:
                result = json.loads(exc.read(65536))
            except (OSError, ValueError):
                result = {}
            finally:
                exc.close()
            description = result.get("description", "") if isinstance(result, dict) else ""
            if (exc.code == 400 and method == "editMessageText" and isinstance(description, str)
                    and description.lower().startswith("bad request: message is not modified")):
                return {"message_id": payload["message_id"], "chat": {"id": self.chat}}
            params = result.get("parameters") if isinstance(result, dict) else {}
            retry = params.get("retry_after", 0) if isinstance(params, dict) else 0
            retry = min(retry, 86400) if type(retry) is int and retry > 0 else 0
            raise DeliveryError(f"http_{exc.code}", retry_after=retry) from None
        except (URLError, TimeoutError, OSError, ValueError):
            raise DeliveryError("unavailable") from None
        if status != 200 or not isinstance(result, dict) or result.get("ok") is not True:
            raise DeliveryError("unconfirmed")
        return result.get("result")

    def confirm_chat(self):
        account = self.request("getMe", {})
        chat = self.request("getChat", {"chat_id": self.chat})
        if (not isinstance(account, dict) or account.get("is_bot") is not True
                or not isinstance(chat, dict) or chat.get("id") != self.chat):
            raise DeliveryError("unexpected_destination")

    def deliver(self, text, message_id=None):
        method = "sendMessage" if message_id is None else "editMessageText"
        payload = {"chat_id": self.chat, "text": text,
                   "link_preview_options": {"is_disabled": True}}
        if message_id is not None:
            payload["message_id"] = message_id
        result = self.request(method, payload)
        actual = result.get("message_id") if isinstance(result, dict) else None
        chat = result.get("chat") if isinstance(result, dict) else None
        if (type(actual) is not int or actual <= 0 or not isinstance(chat, dict)
                or chat.get("id") != self.chat or (message_id is not None and actual != message_id)):
            raise DeliveryError("unconfirmed_message")
        return actual


def human_notice(incident, sample, config, recovery):
    current = sample["targets"]
    if recovery:
        healthy = sum(bool(row["ok"]) for row in current.values())
        heading = f"🟢 Внешняя доступность восстановилась. Отвечают {healthy} из {len(current)} целей."
    else:
        failed = ", ".join(label for label, row in current.items() if not row["ok"])
        heading = (f"🔴 Не отвечают сервисы PLGames из точки «{config.observer}»\n"
                   f"Затронуты {failed}. Контрольный внешний адрес отвечает.\n"
                   "Проверь входящие соединения или консоль хостинга.")
    return (f"{heading}\n"
            f"Открыто {now_utc(incident['opened_at'])}\n"
            f"Внешний инцидент {incident['id']}")


def poll(config, state_dir):
    state_dir.mkdir(mode=0o700, exist_ok=True)
    state_file = state_dir / "state.json"
    with (state_dir / "monitor.lock").open("a", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"sample": "busy"}
        state = load_state(state_file)
        now = int(time.time())
        sample = measure(config)
        if not advance(state, sample, config, now):
            return {"sample": "too_soon"}

        save(state_file, state)
        return {"sample": state["last"], "failures": state["failures"],
                "recoveries": state["recoveries"], "open_incident": bool(state["active"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=CONFIG_FILE)
    parser.add_argument("--state-dir", type=Path,
                        default=Path(os.environ.get("STATE_DIRECTORY", STATE_DIR)))
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--probe-only", action="store_true")
    modes.add_argument("--status", action="store_true")
    args = parser.parse_args()
    try:
        if args.status:
            output = load_state(args.state_dir / "state.json")
        else:
            config = Config.load(args.config)
            output = measure(config) if args.probe_only else poll(config, args.state_dir)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(json.dumps({"error": str(exc) if isinstance(exc, ConfigError)
                          else type(exc).__name__}, ensure_ascii=False))
        return 1
    print(json.dumps(output, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
