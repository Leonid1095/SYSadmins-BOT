"""Подпись запросов к агенту. Общий модуль для обеих сторон.

Раньше клиент присылал сам секрет в заголовке `X-Secret-Key`. Агент отдаёт
метрики по обычному HTTP, поэтому любой, кто видел трафик — провайдер, транзит,
владелец Wi-Fi, — получал готовый ключ и мог опрашивать сервер сколько угодно.
TLS на разбросанных серверах поднять не всегда возможно, поэтому убрана сама
причина: секрет больше не передаётся.

Вместо него уходит подпись HMAC-SHA256 от метода, пути, времени и разового
числа. Перехватчик получает подпись, годную ровно для этого запроса и ровно на
две минуты, а повторить её мешает запомненный nonce. Ключ при этом не покидает
машину.

Что это НЕ чинит: сами метрики по-прежнему идут открытым текстом, и наблюдатель
видит загрузку CPU и диска. Это заметно менее ценно, чем ключ, дающий доступ
навсегда, но если сервер стоит за доменом — TLS всё равно лучше.
"""

import hashlib
import json
import hmac
import os
import time
import stat
import threading
import ipaddress
import math

SIGNATURE_HEADER = "X-Signature"
TIMESTAMP_HEADER = "X-Timestamp"
NONCE_HEADER = "X-Nonce"
RESPONSE_SIGNATURE_HEADER = "X-Agent-Response-Signature"

# Окно, в котором подпись считается свежей. Две минуты — запас на расхождение
# часов между машинами; больше давать незачем, это окно для повтора.
MAX_SKEW_SECONDS = 120
NONCE_BYTES = 16
AGENT_TUNNELS_FILE = "/etc/watchdog-agent-tunnels.json"
AGENT_TUNNELS_MAX_SIZE = 16 * 1024


def canonical(method, path, timestamp, nonce):
    """Строка, которую подписывают обе стороны.

    Метод и путь входят в подпись, чтобы перехваченную подпись нельзя было
    приложить к другому запросу; перевод строки как разделитель не встречается
    ни в одном из полей.
    """
    return "\n".join((method.upper(), path, str(timestamp), nonce))


def sign(secret, method, path, timestamp, nonce):
    return hmac.new(
        secret.encode("utf-8"),
        canonical(method, path, timestamp, nonce).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def build_headers(secret, method, path):
    """Заголовки для исходящего запроса."""
    timestamp = int(time.time())
    nonce = os.urandom(NONCE_BYTES).hex()
    return {
        TIMESTAMP_HEADER: str(timestamp),
        NONCE_HEADER: nonce,
        SIGNATURE_HEADER: sign(secret, method, path, timestamp, nonce),
    }


class NonceCache:
    """Помнит недавние nonce, чтобы подпись нельзя было повторить.

    Хранит только те, что ещё внутри окна свежести: за его пределами запрос
    отбраковывается по времени, и помнить его больше незачем.

    Размер ограничен жёстко. Чистки по возрасту недостаточно: поток запросов
    успевает набить кэш быстрее, чем записи стареют, и агент выел бы память —
    то есть отказ в обслуживании ценой одного цикла curl. При переполнении
    отклоняем новые до истечения старых: вытеснение открыло бы окно повтора.
    """

    MAX_ENTRIES = 4096

    def __init__(self, window=MAX_SKEW_SECONDS):
        self.window = window
        self._seen = {}
        self._lock = threading.Lock()

    def _make_room(self, cutoff):
        self._seen = {k: v for k, v in self._seen.items() if v >= cutoff}

    def check_and_store(self, nonce, now=None):
        now = now if now is not None else time.time()
        cutoff = now - self.window * 2
        with self._lock:
            if len(self._seen) >= self.MAX_ENTRIES:
                self._make_room(cutoff)
            if nonce in self._seen and self._seen[nonce] >= cutoff:
                return False
            if len(self._seen) >= self.MAX_ENTRIES:
                return False  # fail closed; never reopen a replay window
            self._seen[nonce] = now
            return True


def verify(secret, method, path, headers, nonce_cache, now=None):
    """Проверяет подпись. Возвращает (ок, причина отказа).

    Порядок проверок — от дешёвых к дорогим, но сравнение подписи всегда
    константное по времени: иначе по задержке ответа её можно подобрать.
    """
    now = now if now is not None else time.time()

    timestamp = headers.get(TIMESTAMP_HEADER, "")
    nonce = headers.get(NONCE_HEADER, "")
    provided = headers.get(SIGNATURE_HEADER, "")
    if not (timestamp and nonce and provided):
        return False, "запрос не подписан"

    if not isinstance(timestamp, str) or len(timestamp) > 12:
        return False, "некорректная метка времени"
    try:
        ts = int(timestamp)
    except ValueError:
        return False, "некорректная метка времени"
    if abs(now - ts) > MAX_SKEW_SECONDS:
        return False, "подпись просрочена или из будущего"

    if len(nonce) != NONCE_BYTES * 2 or not all(c in "0123456789abcdef" for c in nonce):
        return False, "некорректный nonce"

    if (not isinstance(provided, str) or len(provided) != 64
            or any(c not in "0123456789abcdef" for c in provided)):
        return False, "некорректная подпись"
    expected = sign(secret, method, path, ts, nonce)
    if not hmac.compare_digest(expected, provided):
        return False, "подпись не совпала"

    # Nonce запоминаем последним: до проверки подписи любой прохожий мог бы
    # засорять кэш и вытеснять из него настоящие значения.
    if not nonce_cache.check_and_store(nonce, now):
        return False, "повтор запроса"

    return True, ""


def sign_response(secret, nonce, body):
    payload = b"PLGames-agent.response.v1\n" + nonce.encode("ascii") + b"\n" + body
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def verify_response(secret, nonce, body, signature):
    if not isinstance(signature, str) or len(signature) != 64 or not signature.isascii():
        raise ValueError("Агент не подтвердил подлинность ответа")
    if not hmac.compare_digest(sign_response(secret, nonce, body), signature):
        raise ValueError("Подпись ответа агента не совпала")


def agent_proxy():
    return (os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
            or os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy"))


def public_ipv4(ip):
    """Only literal public IPv4 is accepted, even when reading a saved entry."""
    try:
        address = ipaddress.IPv4Address(ip)
    except (ipaddress.AddressValueError, TypeError) as exc:
        raise ValueError("Некорректный адрес агента") from exc
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError("Агент должен иметь публичный IPv4")
    return str(address)


def _tunnel_port(address):
    """Read a root-owned mapping from inventory addresses to local SSH forwards."""
    try:
        fd = os.open(AGENT_TUNNELS_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError("Настройка SSH-туннелей агентов недоступна") from exc
    try:
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("Требуется защищённый файл настройки SSH-туннелей")
            raw = stream.read(AGENT_TUNNELS_MAX_SIZE + 1)
        if len(raw) > AGENT_TUNNELS_MAX_SIZE:
            raise ValueError("Слишком большой файл настройки SSH-туннелей")
        tunnels = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Ошибка в настройке SSH-туннелей агентов") from exc
    if not isinstance(tunnels, dict):
        raise ValueError("Ожидается соответствие адресов агентов локальным портам")
    if address not in tunnels:
        return None
    port = tunnels[address]
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("Некорректный локальный порт SSH-туннеля агента")
    return port


def status_url(ip):
    address = public_ipv4(ip)
    port = _tunnel_port(address)
    if port is not None:
        return f"http://127.0.0.1:{port}/status"
    return f"http://{address}:5000/status"


def via_tunnel(url):
    return url.startswith("http://127.0.0.1:")


def validate_status(data):
    """Reject malformed/non-finite metrics before renderers or detectors see them."""
    if not isinstance(data, dict):
        raise ValueError("Ответ агента должен быть JSON-объектом")

    def number(value, low=0, high=100):
        if type(value) not in (int, float) or not math.isfinite(value) or not low <= value <= high:
            raise ValueError("Некорректное значение метрики агента")

    number(data.get("cpu"))
    for key in ("memory", "disk"):
        row = data.get(key)
        if not isinstance(row, dict):
            raise ValueError("Нет метрик памяти/диска")
        number(row.get("percent"))
        for field in ("total", "used"):
            if field in row and (not isinstance(row[field], (int, float, str))
                                 or len(str(row[field])) > 32):
                raise ValueError("Некорректный размер памяти/диска")
    if data.get("cpu_temp") is not None:
        number(data["cpu_temp"], -50, 200)
    if data.get("gpu") is not None:
        gpu = data["gpu"]
        if not isinstance(gpu, dict) or not isinstance(gpu.get("name"), str) or len(gpu["name"]) > 256:
            raise ValueError("Некорректные данные GPU")
        number(gpu.get("load"))
        number(gpu.get("temp"), -50, 200)
    return data


def is_agent_error(status, payload):
    if not isinstance(payload, dict) or not isinstance(payload.get("error"), str):
        return False
    if status == 503:
        return payload["error"] == "SECRET_KEY is not configured on the agent"
    if status == 403:
        return payload["error"] in {
            "запрос не подписан", "некорректная метка времени",
            "подпись просрочена или из будущего", "некорректный nonce",
            "некорректная подпись", "подпись не совпала", "повтор запроса",
        }
    return False
