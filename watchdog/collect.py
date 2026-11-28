#!/usr/bin/env python3
"""Детекторы сторожа: снимок состояния машины в виде фактов.

Здесь нет ни модели, ни эвристик «важно/неважно» — только измерения. Решение о
том, что считать событием, принимает delta.py; разделение намеренное, чтобы
сравнивать снимки можно было без риска, что вчерашний порог поменялся сегодня.

Работает на stdlib под plg из systemd-таймера; привилегированные чтения
выполняет через узкие команды sudo. Каждый детектор изолирован — сломавшийся smartctl не
должен унести с собой весь снимок, поэтому его ошибка становится обычным фактом
в разделе "errors".
"""

import concurrent.futures
import json
import os
import re
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import operational
import duty

# Таймауты жёсткие сознательно: сторож ходит по таймеру каждые 5 минут, и
# зависший smartctl не должен наложиться на следующий запуск.
CMD_TIMEOUT = 15
NET_TIMEOUT = 8
# Одиночная проба сайта врала. 18.09.2026 unattended-upgrades обновил
# libsqlite3 и perl, needrestart перезапустил их потребителей — vkadmin (:8000)
# и main_app (:8001), — и пять секунд nginx отдавал 502. Проба попала ровно в
# это окно, и владелец получил красное «бэкенды не слушают» про плановое
# обслуживание. По дням автообновлений так выходило примерно раз в неделю.
#
# Трёх проб с паузой хватает на восемь секунд — вдвое дольше наблюдавшегося
# окна. Настоящее падение живёт дольше и пройдёт все три.
ENDPOINT_TRIES = 3
ENDPOINT_RETRY_PAUSE = 4
# Обходной маршрут до удалённых агентов идёт через VPN и заметно медленнее:
# измеренный ответ приходил за ~17 секунд. Прямой путь оставляем быстрым, чтобы
# не ждать впустую там, где связи просто нет.
REMOTE_DIRECT_TIMEOUT = 8
REMOTE_PROXY_TIMEOUT = 40

# PLGamesBot живёт на этой же машине. Пути — константы, а не конфиг: детектор
# сам молчит там, где базы нет, и на чужом сервере ничего не стоит.
PLGAMESBOT_DB = "/home/plg/PLGamesBot/plgamesbot.db"
PLGAMESBOT_API = "http://127.0.0.1:8001"

# Civilization: комнаты поднимаются по требованию, и агент комнат ведёт рядом с
# каждой `gameN/log/net.json` — кто в комнате и у кого идёт рассинхрон.
# Сторожу достаточно этого файла: разбирать журнал движка заново не нужно.
CIV4_ROOMS_DIR = "/home/plg/Civilization/server-deploy/docker"
CIV4_MAX_SAMPLE_AGE = 10 * 60
#: Сторож ходит раз в пять минут, поэтому его порог «нет сигнала» грубее
#: продуктового (90 с): иначе снимок, попавший на перезапуск служб, объявил бы
#: молчащими сразу всех.
PLGAMESBOT_STALE_SEC = 300
#: Плановый перезапуск PLGamesBot: отметку ставит его `scripts/restart_prod.sh`
#: перед pkill. Сайт в эти секунды отвечает 502 — это выкладка, а не авария
PLGAMESBOT_PLANNED_MARK = "/home/plg/.cache/plg_watch_planned_restart"
PLGAMESBOT_PLANNED_SEC = 180
PLGAMESBOT_HOSTS = ("plgamesbot.ru",)
#: Канал сам выставил бота — продукт держит его спящим даже в эфире
#: (`PLGamesBot/bot_status.CHANNEL_SHUT_OUT`: бан, таймаут, закрытый для бота
#: чат, канал заблокирован Twitch). Слова — из причин, которые пишет продукт.
PLGAMESBOT_SHUT_OUT = ("бан", "таймаут", "закрыт для сообщений бота", "заблокирован twitch")
VAULT_BACKUP_UNIT = "ai-context-vault-backup.service"
VAULT_BACKUP_WRITERS = ("ai-context-vault-source-import-1", "ai-context-vault-web-1")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOCAL_CONF = os.path.join(BASE_DIR, "monitor.local.conf")
DATA_DIR = os.environ.get("BOT_DATA_DIR", BASE_DIR)
USERS_FILE = os.path.join(DATA_DIR, "users.json")
OWNER_ID = os.environ.get("OWNER_ID", "")

sys.path.insert(0, BASE_DIR)
import agent_auth  # noqa: E402 — подпись запросов к агентам


def _run_priv(cmd, timeout=CMD_TIMEOUT, smart=False):
    """Как _run, но для трёх команд, которым нужен root.

    Сборщик работает под plg — тем же пользователем, что и аналитик, потому что
    подписка Max привязана к его credentials. Ради smartctl поднимать весь
    сборщик до root не станем: узкие правила sudoers дешевле, чем root-процесс,
    ходящий в сеть за сертификатами.
    """
    if os.geteuid() != 0:
        cmd = ["sudo", "-n", *cmd]
    if smart:
        return _smart_result(cmd, timeout)
    return _run(cmd, timeout)


def _smart_result(cmd, timeout):
    try:
        process = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if process.returncode < 0:
        return None
    if process.returncode & 0b1000:
        return "SMART Health Status: FAILED!"
    if process.returncode & 0b111:
        return None
    return process.stdout


def _run(cmd, timeout=CMD_TIMEOUT):
    """Запускает команду и возвращает stdout. Любой сбой — это None, не исключение."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return r.stdout


class _NoAgentRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Collector:
    """Собирает факты, складывая ошибки детекторов рядом с результатами."""

    def __init__(self):
        self.facts = {}
        self.errors = {}

    def detect(self, name, fn):
        """Выполняет детектор, превращая его падение в запись в errors."""
        try:
            value = fn()
        except Exception as exc:  # детектор не имеет права уронить снимок
            self.errors[name] = f"{type(exc).__name__}: {exc}"
            return
        if value is not None:
            self.facts[name] = value

    # --- Железо и ёмкости -------------------------------------------------

    def disk(self):
        """Та же занятость и доступное место, что у df для обычных процессов."""
        out = {}
        for label, path in (("root", "/"), ("hdd", "/mnt/hdd")):
            if not os.path.ismount(path) and label != "root":
                continue
            usage = os.statvfs(path)
            used = usage.f_blocks - usage.f_bfree
            available = max(0, usage.f_bavail)
            usable = used + available
            out[label] = {
                "pct": (used * 100 + usable - 1) // usable if usable else 0,
                "free_gb": round(available * usage.f_frsize / 1024**3, 1),
            }
        return out

    def memory(self):
        """RAM и swap из /proc/meminfo — без psutil, его на root-питоне нет."""
        info = {}
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                key, _, rest = line.partition(":")
                info[key] = int(rest.strip().split()[0])  # значения в кБ
        total = info["MemTotal"]
        available = info.get("MemAvailable", info["MemFree"])
        swap_total = info.get("SwapTotal", 0)
        swap_used = swap_total - info.get("SwapFree", 0)
        return {
            "used_pct": round((total - available) / total * 100),
            "total_gb": round(total / 1024**2, 1),
            "swap_pct": round(swap_used / swap_total * 100) if swap_total else 0,
        }

    def cpu(self):
        """Средняя нагрузка, нормированная на число ядер.

        Очередь усредняется за пять минут. Утилизация за секунду измеряется
        отдельно: именно её порог настраивается кнопкой в боте.
        """
        cores = os.cpu_count() or 1
        load1, load5, load15 = os.getloadavg()
        result = {
            "cores": cores,
            "load_per_core_pct": round(load5 / cores * 100),
            "load1": round(load1, 2),
            "load15": round(load15, 2),
        }
        def counters():
            with open("/proc/stat", encoding="utf-8") as f:
                values = [int(v) for v in f.readline().split()[1:9]]
            return sum(values), values[3] + values[4]
        try:
            total_before, idle_before = counters()
            time.sleep(1)
            total_after, idle_after = counters()
            elapsed = total_after - total_before
            if elapsed > 0:
                result["util_pct"] = max(0, min(100, round(
                    100 * (1 - (idle_after - idle_before) / elapsed))))
        except (OSError, ValueError, IndexError):
            pass  # очередь доступна даже при отказе дополнительного измерения
        return result

    def temperature(self):
        """Температура CPU из hwmon, если ядро её отдаёт."""
        best = None
        for base in sorted(os.listdir("/sys/class/hwmon")):
            path = os.path.join("/sys/class/hwmon", base)
            for entry in sorted(os.listdir(path)):
                if not re.fullmatch(r"temp\d+_input", entry):
                    continue
                try:
                    with open(os.path.join(path, entry), encoding="utf-8") as f:
                        value = int(f.read().strip()) / 1000
                except (OSError, ValueError):
                    continue
                if 0 < value < 150 and (best is None or value > best):
                    best = value
        return {"cpu_c": round(best)} if best is not None else None

    # --- Сервисы ----------------------------------------------------------

    def systemd(self):
        """Юниты в состоянии failed. Именно список, а не счётчик: дельте важно,
        какой именно юнит упал, иначе замена одной поломки другой пройдёт молча."""
        out = _run(["systemctl", "list-units", "--state=failed",
                    "--no-legend", "--plain", "--no-pager"])
        if out is None:
            return None
        failed = [line.split()[0] for line in out.splitlines() if line.strip()]
        return {"failed": sorted(failed), "restart_counts": self.restart_counts()}

    def restart_counts(self):
        units = os.environ.get("WATCHDOG_RESTART_UNITS",
                               "omniroute.service nginx.service docker.service ssh.service").split()
        if not units:
            return {}
        output = _run(["systemctl", "show", "--property=Id,LoadState,ActiveState,NRestarts",
                       "--", *units])
        if output is None:
            return {}
        readings = {}
        for block in re.split(r"\n\s*\n", output.strip()):
            fields = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
            count = fields.get("NRestarts", "")
            if fields.get("LoadState") == "loaded" and count.isdecimal():
                readings[fields["Id"]] = {"count": int(count), "active": fields["ActiveState"]}
        return readings

    def offsite(self):
        path = os.environ.get("WATCHDOG_OFFSITE_RECEIPT")
        if path is None and not operational.OFFSITE_TIMER.is_file():
            return None
        now = datetime.now(timezone.utc)
        rows = {"external": operational.offsite_status(
            Path(path) if path else operational.OFFSITE_RECEIPT, now)}
        if operational.RESTORE_TIMER.is_file():
            rows["restore"] = operational.restore_status(operational.RESTORE_RECEIPT, now)
        return rows

    def docker(self):
        """Контейнеры не в порядке, разложенные по типу беды."""
        out = _run(["docker", "ps", "-a", "--format",
                    '{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Label "com.docker.compose.service"}}'
                    '\t{{.Label "com.docker.compose.project"}}\t{{.Label "com.docker.compose.oneoff"}}'])
        if out is None:
            return None
        stopped, unhealthy, restarting, completed_jobs = [], [], [], []
        jobs = []
        vault_present = False
        running_rooms = []
        total = 0
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) not in (3, 4, 6):
                continue
            name, state, status = parts[:3]
            service = parts[3] if len(parts) >= 4 else ""
            if (len(parts) == 6 and parts[4] == "ai-context-vault" and service == "web"
                    and parts[5].lower() == "true"):
                continue  # docker compose run для tar. Отказ отслеживает unit бэкапа.
            total += 1
            vault_present |= name in VAULT_BACKUP_WRITERS
            if state == "running" and re.fullmatch(r"civ4col-pitboss\d*", name):
                running_rooms.append(name.replace("civ4col-pitboss", "game", 1))
            if state == "running" and "unhealthy" in status.lower():
                unhealthy.append(name)
            elif state == "restarting":
                restarting.append(name)
            elif state != "running":
                stopped.append(name)
                is_job = service in ("migrate", "minio-init") or (
                    len(parts) == 6 and parts[5].lower() == "true"
                )
                if state == "exited" and is_job:
                    jobs.append(name)
        # 06.11.2026: успешный одноразовый job не является упавшим сервисом.
        # Ошибку inspect, ненулевой exit и OOM по-прежнему считаем тревогой.
        if jobs:
            finished = _run(["docker", "inspect", "--format",
                             "{{.Name}}\t{{.State.ExitCode}}\t{{.State.OOMKilled}}",
                             "--", *jobs])
            for line in (finished or "").splitlines():
                parts = line.split("\t")
                if len(parts) == 3:
                    name, code, oom = parts
                    name = name.lstrip("/")
                    if name in jobs and code == "0" and oom == "false":
                        stopped.remove(name)
                        completed_jobs.append(name)
        result = {
            # Общее число нужно, чтобы бот мог сказать «работают 47 из 54».
            # Само по себе оно события не рождает: delta.py сравнивает только
            # списки имён, а не счётчик, иначе один поднятый контейнер выглядел
            # бы изменением инфраструктуры.
            "total": total,
            "stopped": sorted(stopped),
            "unhealthy": sorted(unhealthy),
            "restarting": sorted(restarting),
            "completed_jobs": sorted(completed_jobs),
            "running_rooms": sorted(running_rooms),
        }
        if vault_present:
            active = _run(["systemctl", "show", "--property=ActiveState", "--value", VAULT_BACKUP_UNIT])
            if active and active.strip() == "activating":
                result["planned"] = list(VAULT_BACKUP_WRITERS)
        return result

    # --- Диски и сеть -----------------------------------------------------

    def smart(self):
        """Вердикт SMART по физическим дискам."""
        listing = _run(["lsblk", "-dno", "NAME,TYPE"])
        if listing is None:
            return None
        verdicts = {}
        for line in listing.splitlines():
            parts = line.split()
            if len(parts) != 2 or parts[1] != "disk":
                continue
            dev = f"/dev/{parts[0]}"
            if not re.fullmatch(r"/dev/[a-z0-9]{1,16}", dev):
                continue  # имя уходит в привилегированный вызов — форму проверяем заранее
            out = _run_priv(["/usr/sbin/smartctl", "-H", dev], timeout=CMD_TIMEOUT, smart=True)
            if out is None:
                continue
            match = re.search(r"(?:overall-health self-assessment test result|SMART Health Status):\s*(\S+)", out)
            if match:
                verdicts[dev] = match.group(1)
        return verdicts or None

    def endpoints(self):
        """HTTP-код и остаток дней у TLS-сертификата для доменов из конфига."""
        targets = self._configured_endpoints()
        if not targets:
            return None
        # Домены обходим разом. Поодиночке восемь адресов с повторами стоили
        # бы минут, а снимок, который собирают половину интервала сторожа, уже
        # не снимок — ровно та причина, по которой разом ходят и агенты ниже.
        out = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futures = {pool.submit(self._probe_endpoint, url): url
                       for url in targets}
            for future in concurrent.futures.as_completed(futures):
                url = futures[future]
                entry = future.result()
                days = self._cert_days_left(url)
                if days is not None:
                    entry["cert_days"] = days
                out[url] = entry
        # Выкладка PLGamesBot: перезапуск дольше трёх проб по четыре секунды.
        # Упавший в эти минуты адрес — «не знаем», а не «лежит»: дельта держит
        # прежнее состояние, не поднимая и не снимая тревогу
        if _planned_plgamesbot_restart():
            for url, e in out.items():
                if any(h in url for h in PLGAMESBOT_HOSTS) and (
                        e.get("http") is None or e["http"] >= 500):
                    e["planned_restart"] = True
        return out

    def _probe_endpoint(self, url):
        """Проба одного адреса, с повтором того, что похоже на перезапуск.

        Прокси обходим намеренно. Юниту он задан ради Telegram и модели, но
        свои же домены надо проверять так, как их видит обычный посетитель, —
        иначе сторож будет докладывать о доступности чужого выходного узла.

        Opener заводим свой на каждую пробу: `OpenerDirector` потокобезопасным
        себя не объявляет, а пробы идут одновременно.
        """
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        entry = {}
        for attempt in range(ENDPOINT_TRIES):
            entry = {}
            try:
                req = urllib.request.Request(url, method="GET",
                                             headers={"User-Agent": "watchdog/1.0"})
                with opener.open(req, timeout=NET_TIMEOUT) as resp:
                    entry["http"] = resp.status
            except urllib.error.HTTPError as exc:
                entry["http"] = exc.code
            except Exception as exc:
                entry["http"] = None
                entry["error"] = type(exc).__name__
            code = entry.get("http")
            # 4xx сервер дал осознанно, и повтор его не изменит. Ждём только
            # 5xx и сетевую ошибку: так выглядит служба, которую перезапускают.
            if code is not None and code < 500:
                return entry
            if attempt + 1 < ENDPOINT_TRIES:
                time.sleep(ENDPOINT_RETRY_PAUSE)
        return entry

    def external_sites(self):
        """Check selected public addresses through the external connection."""
        targets = os.environ.get("WATCHDOG_EXTERNAL_ENDPOINTS", "").split()
        if not targets:
            return None
        proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
        if not proxy:
            return {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            readings = dict(zip(targets, pool.map(
                lambda url: self._probe_external(url, proxy), targets)))
        # If all CONNECT requests failed, detection cannot distinguish a
        # broken egress from outages of the observed public endpoints.
        if not any(connect == 200 for connect, _ in readings.values()):
            return {}
        rows = {}
        direct = self.facts.get("endpoints") or {}
        for url, (_, code) in readings.items():
            if code is not None and 200 <= code < 400:
                rows[url] = {"band": "ok", "detail": f"Снаружи получен HTTP {code}."}
                continue
            local = direct.get(url)
            if local and (local.get("planned_restart") or not 200 <= (local.get("http") or 0) < 400):
                # The local check already covers an application outage.
                rows[url] = {"band": None, "detail": "Локальная проверка тоже не прошла."}
                continue
            detail = (f"Снаружи получен HTTP {code}." if code
                      else "Снаружи не получен ответ HTTPS.")
            if local:
                detail += f" С центрального сервера получен HTTP {local['http']}."
            rows[url] = {"band": "crit", "detail": detail}
        return rows

    @staticmethod
    def _probe_external(url, proxy):
        try:
            parsed = urllib.parse.urlsplit(url)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username:
                return None, None
            response = subprocess.run(
                ["curl", "--silent", "--location", "--noproxy", "", "--output", "/dev/null",
                 "--proto", "=https", "--proto-redir", "=https", "--max-time", "12",
                 "--write-out", "%{http_connect} %{http_code}", "--", url],
                capture_output=True, text=True, timeout=15,
                env={"https_proxy": proxy, "PATH": os.defpath},
            )
            connect, code = map(int, response.stdout.split())
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return None, None
        return connect or None, code or None

    def _configured_endpoints(self):
        """Достаёт ENDPOINTS=(...) из monitor.local.conf.

        Конфиг — bash-файл, но исполнять его ради одного массива не станем:
        сторож не должен запускать чужой код, чтобы узнать список доменов.
        """
        try:
            with open(LOCAL_CONF, encoding="utf-8") as f:
                text = f.read()
        except OSError:
            return []
        match = re.search(r"^\s*ENDPOINTS=\(([^)]*)\)", text, re.MULTILINE)
        if not match:
            return []
        return re.findall(r'https?://[^\s"\']+', match.group(1))

    def _cert_days_left(self, url):
        host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0]
        if not url.startswith("https://"):
            return None
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=NET_TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    not_after = tls.getpeercert()["notAfter"]
        except Exception:
            return None
        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        return (expires - datetime.now(timezone.utc)).days

    def remote(self):
        """Серверы владельца, опрашиваемые через их агентов.

        До этого удалённые серверы не мониторил никто: monitor.sh следит только
        за локальной машиной, а monitor_remote.py по устройству пропускал
        владельца. Получалось, что чем сервер важнее, тем меньше о нём известно.
        """
        servers = self._owner_servers()
        if not servers:
            return None

        targets = {name: info for name, info in servers.items()
                   if info.get("server_ip") and info.get("secret_key")}
        if not targets:
            return None

        # Опрашиваем параллельно. Последовательно два молчащих сервера съедали
        # минуту на одних таймаутах, и снимок переставал быть снимком: к концу
        # обхода начало уже устаревало.
        out = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futures = {
                pool.submit(self._probe_agent, info["server_ip"], info["secret_key"]): name
                for name, info in targets.items()
            }
            for future in concurrent.futures.as_completed(futures):
                name = futures[future]
                try:
                    out[name] = future.result()
                except Exception as exc:
                    out[name] = {"ip": targets[name]["server_ip"], "reachable": False,
                                 "error": f"опрос сорвался: {type(exc).__name__}"}
        return out or None

    def _probe_agent(self, ip, key):
        """Опрашивает агента, пробуя оба пути до него.

        Часть серверов у провайдера владельца напрямую недостижима, но
        открывается через тот же мост, которым ходит бот. Пробуем сначала
        напрямую — так быстрее и честнее, — и лишь потом через прокси,
        запоминая, что сработало: это половина ответа на вопрос «почему молчит».
        """
        entry = {"ip": ip}
        try:
            url = agent_auth.status_url(ip)
        except ValueError as exc:
            return dict(entry, reachable=False, error=str(exc))
        tunnel = agent_auth.via_tunnel(url)
        proxy = None if tunnel else agent_auth.agent_proxy()
        routes = [("через SSH-туннель" if tunnel else "напрямую",
                   urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoAgentRedirect()),
                   REMOTE_DIRECT_TIMEOUT)]
        if proxy:
            routes.append(("через прокси",
                           urllib.request.build_opener(urllib.request.ProxyHandler(
                               {"http": proxy, "https": proxy}), _NoAgentRedirect()),
                           REMOTE_PROXY_TIMEOUT))

        problems = []
        for label, opener, timeout in routes:
            headers = agent_auth.build_headers(key, "GET", "/status")
            req = urllib.request.Request(url, headers=headers)
            try:
                with opener.open(req, timeout=timeout) as resp:
                    raw = resp.read(65537)
                    if len(raw) > 65536:
                        raise ValueError("Ответ агента слишком большой")
                    if tunnel:
                        agent_auth.verify_response(
                            key, headers[agent_auth.NONCE_HEADER], raw,
                            resp.headers.get(agent_auth.RESPONSE_SIGNATURE_HEADER),
                        )
                    data = agent_auth.validate_status(json.loads(raw.decode()))
            except urllib.error.HTTPError as exc:
                # Ответить кодом ошибки может не только агент, но и посредник:
                # мост отдаёт 503, когда сам не смог дотянуться до цели. Раньше
                # это принималось за ответ агента, и владелец получал уверенное
                # «у агента не настроен ключ» про сервер, где ключ задан. Хуже
                # того, обход маршрутов на этом прекращался: считалось, что путь
                # рабочий и второй пробовать незачем.
                #
                # Отличаем по телу: наш агент отвечает JSON с полем error, мост —
                # чем угодно другим.
                payload = None
                try:
                    payload = json.loads(exc.read(4096).decode("utf-8", "replace"))
                except Exception:
                    pass

                if not agent_auth.is_agent_error(exc.code, payload):
                    problems.append(f"{label}: посредник ответил {exc.code}, "
                                    "до агента запрос не дошёл")
                    continue

                hint = {403: "агент не принял подпись (старая версия агента?)",
                        503: "агент запущен, но не видит свой ключ"}.get(exc.code, "")
                entry.update({"reachable": False, "via": label, "http": exc.code,
                              "error": f"агент отвечает {exc.code}"
                                       + (f" — {hint}" if hint else "")
                                       + f" ({payload['error']})"})
                return entry
            except Exception as exc:
                reason = getattr(exc, "reason", None) or type(exc).__name__
                problems.append(f"{label}: {reason}")
                continue

            entry.update({
                "reachable": True,
                "via": label,
                "disk_pct": float(data.get("disk", {}).get("percent", 0)),
                "mem_pct": float(data.get("memory", {}).get("percent", 0)),
                "cpu_pct": float(data.get("cpu", 0)),
            })
            if data.get("gpu"):
                entry["gpu_temp"] = data["gpu"].get("temp")
            return entry

        entry.update({"reachable": False, "error": "; ".join(problems) or "нет связи"})
        return entry

    def _owner_servers(self):
        """Серверы владельца из users.json. Чужие сторожа не касаются."""
        if not OWNER_ID:
            return {}
        try:
            with open(USERS_FILE, encoding="utf-8") as f:
                users = json.load(f)
        except (OSError, json.JSONDecodeError):
            return {}
        return (users.get(str(OWNER_ID)) or {}).get("servers") or {}

    def security(self):
        """Активные баны — косвенный признак, что машину щупают активнее обычного."""
        out = {}
        crowdsec = _run_priv(["/usr/bin/cscli", "decisions", "list", "-o", "json"])
        if crowdsec is not None:
            try:
                decisions = json.loads(crowdsec) or []
                out["crowdsec_bans"] = len(decisions)
            except json.JSONDecodeError:
                pass
        f2b = _run_priv(["/usr/bin/fail2ban-client", "status"])
        if f2b is not None:
            match = re.search(r"Jail list:\s*(.*)", f2b)
            if match:
                out["fail2ban_jails"] = len([j for j in match.group(1).split(",") if j.strip()])
        return out or None


    # --- PLGamesBot -------------------------------------------------------

    def _plgamesbot_rows(self):
        """Каналы с включённым ботом и то, что о них знает продукт.

        Базу открываем только на чтение и через отдельное соединение: у неё
        четыре живых писателя, и сторож не имеет права мешать ни одному.
        """
        uri = "file:%s?mode=ro" % PLGAMESBOT_DB
        con = sqlite3.connect(uri, uri=True, timeout=CMD_TIMEOUT)
        try:
            # Начало эфира — ради спящего бота: проснуться он должен с эфиром.
            # Только открытая запись: монитор ставит «в эфире» чуть раньше, чем
            # заводит запись нового эфира, и max() по всем дал бы начало
            # прошлого — «проспал эфир» в первые же секунды
            return con.execute(
                "SELECT s.twitch_username, s.is_stream_live, b.state, b.detail, "
                "       b.send_error, b.is_mod, b.heartbeat_at, b.updated_at, "
                "       (SELECT max(t.stream_started_at) FROM stream_statistics t "
                "         WHERE t.streamer_id = s.twitch_id AND t.platform = 'twitch' "
                "           AND t.stream_ended_at IS NULL) "
                "  FROM streamers s LEFT JOIN bot_status b ON b.streamer_id = s.twitch_id "
                " WHERE s.is_bot_active = 1"
            ).fetchall()
        finally:
            con.close()

    def _plgamesbot_silent(self):
        """Кто молчит и почему. Три причины, зритель их не различает.

        Разбор нарочно свой, а не взятый у продукта: второе мнение имеет смысл
        только полученное своим путём. Сломайся определение «молчит» внутри
        PLGamesBot — его собственная самопроверка об этом не скажет.
        """
        banned, nomod, no_signal, live = [], [], [], set()
        for (name, is_live, state, detail, send_error, is_mod, heartbeat, updated,
             started) in self._plgamesbot_rows():
            if not name:
                continue
            if is_live:
                live.add(name)
            reason = "%s %s" % (detail or "", send_error or "")
            if state in ("error", "sleeping") and any(w in reason.lower() for w in PLGAMESBOT_SHUT_OUT):
                # Не только бан: за таймаут и закрытый чат продукт тоже усыпляет
                # бота в эфире, и без этого он попал бы в «проспал эфир»
                banned.append(name)
            elif state in ("connected", "error", "sleeping") and not is_mod:
                # Без прав модератора бот молчит намеренно (решение 06.09.2026):
                # для зрителя это неотличимо от бана.
                nomod.append(name)
            elif state == "sleeping":
                if self._plgamesbot_overslept(is_live, started):
                    no_signal.append(name)
            elif self._plgamesbot_stale(state, heartbeat, updated):
                no_signal.append(name)
        return sorted(banned), sorted(nomod), sorted(no_signal), live

    @staticmethod
    def _plgamesbot_overslept(is_live, started):
        """Бот спит, а эфир идёт дольше, чем нужно, чтобы его разбудить.

        С 25.10.2026 бот канала вне эфира не сидит в чате: процесса нет,
        отметок нет — и это не поломка. Сторож о сне не знал и 26.10 будил
        владельца критом «не подаёт признаков жизни» после каждого эфира
        (gresniiiik, lazyraccoonn), а в списке «молчащих» висели полсотни
        спящих каналов. Спать в эфире продукт разрешает только забанившему
        каналу и бесплатному без прав модератора — они разобраны выше. Тут
        поломка одна: эфир идёт, а бот так и не вошёл (менеджеру на это
        нужна минута). Начало эфира неизвестно — не тревожим.
        """
        if not is_live or not started:
            return False
        try:
            began = datetime.fromisoformat(str(started))
        except ValueError:
            return False
        if began.tzinfo is None:
            began = began.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - began).total_seconds() > PLGAMESBOT_STALE_SEC

    @staticmethod
    def _plgamesbot_stale(state, heartbeat, updated=None):
        """Бот числится работающим, а отметок не шлёт.

        Смена состояния — тоже признак жизни: её пишет сам процесс. 26.10.2026
        бот cors0vod проснулся (стример открыл кабинет) и записал «connected»,
        а первая отметка приходит через полминуты — в строке до неё стояла
        отметка прошлого сна, и сторож в эти секунды увидел «молчит сутки»."""
        if state in (None, "stopped", "off", "sleeping"):
            return False
        seen = None
        for mark in (heartbeat, updated):
            try:
                at = datetime.fromisoformat(str(mark)) if mark else None
            except ValueError:
                at = None
            if at is not None and at.tzinfo is None:
                at = at.replace(tzinfo=timezone.utc)
            if at is not None and (seen is None or at > seen):
                seen = at
        if seen is None:
            return True
        return (datetime.now(timezone.utc) - seen).total_seconds() > PLGAMESBOT_STALE_SEC

    def plgamesbot(self):
        """Каналы, где наш бот молчит: забанен, без прав модератора, без отметок.

        04.09.2026 `k1sume_qq` забанила бота, и узнали мы об этом пятого числа
        спустя пять дней — из разбора чужой аварии. Смена состояния здесь
        должна доходить до владельца в тот же день.
        """
        if not os.path.exists(PLGAMESBOT_DB):
            return None
        banned, nomod, no_signal, _live = self._plgamesbot_silent()
        return {"banned": banned, "nomod": nomod, "no_signal": no_signal}

    def _http_json(self, url):
        """GET мимо прокси — ручка своя и слушает localhost."""
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(url, headers={"User-Agent": "watchdog/1.0"})
        with opener.open(req, timeout=NET_TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def plgamesbot_public(self):
        """Держится ли правило: молчащий канал не показываем, пока он в эфире.

        Проверка сквозная намеренно. Что продукт прячет такие каналы, знают его
        тесты; здесь мы дёргаем боевую ручку и сверяем её ответ с базой —
        иначе сломанный фильтр найдётся не раньше следующей жалобы.

        Отдельным списком — недоступность самой ручки: молчание проверки не
        должно выглядеть как соблюдённое правило.
        """
        if not os.path.exists(PLGAMESBOT_DB):
            return None
        banned, nomod, no_signal, live = self._plgamesbot_silent()
        silent = set(banned) | set(nomod) | set(no_signal)
        try:
            items = self._http_json(PLGAMESBOT_API + "/api/streams/live")
        except Exception:
            return {"advertised_silent": [], "unreachable": ["/api/streams/live"]}
        shown = {str(i.get("twitch_username")) for i in items or [] if isinstance(i, dict)}
        # `live` из базы здесь не фильтр, а страховка: в списке и так только
        # те, кого продукт считает идущими в эфире.
        return {"advertised_silent": sorted(shown & silent), "unreachable": []}

    def civ4(self, running=None):
        """Рассинхрон в комнатах Civilization.

        Агент комнат (`room-agent.py`) читает сетевой журнал движка и пишет
        `gameN/log/net.json`: кто в комнате и у кого идёт рассинхрон. Мы берём
        уже разобранный факт — разбирать журнал заново незачем и рискованно.

        Комнат может не быть вовсе (они поднимаются по требованию), и это
        норма: пустой раздел означает «никто не играет», а не «всё хорошо».
        """
        out = {}
        try:
            entries = sorted(os.listdir(CIV4_ROOMS_DIR))
        except OSError:
            return None
        for entry in entries:
            if not re.fullmatch(r"game\d*", entry):
                continue
            if running is not None and entry not in running:
                continue
            path = os.path.join(CIV4_ROOMS_DIR, entry, "log", "net.json")
            try:
                with open(path, encoding="utf-8") as f:
                    age = time.time() - os.fstat(f.fileno()).st_mtime
                    if age > CIV4_MAX_SAMPLE_AGE:
                        raise ValueError("Устарела отметка агента комнаты")
                    data = json.load(f)
                if not isinstance(data, dict):
                    raise ValueError("Неверный формат отметки")
            except (OSError, ValueError):
                if running is not None:
                    out[entry] = {"unknown": True}
                continue
            people = {}
            for person in data.get("people") or []:
                if isinstance(person, dict):
                    people[person.get("netid")] = person
            episodes = []
            for episode in data.get("oos") or []:
                if not isinstance(episode, dict):
                    continue
                netid = episode.get("netid")
                name = people.get(netid, {}).get("name") or f"игрок {netid}"
                try:
                    seconds = int(episode.get("sec") or 0)
                except (TypeError, ValueError):
                    seconds = 0
                episodes.append({"netid": netid, "name": name, "sec": seconds})
            out[entry] = {"episodes": episodes}
        return out


def _planned_plgamesbot_restart(now=None):
    try:
        age = (now or time.time()) - os.path.getmtime(PLGAMESBOT_PLANNED_MARK)
    except OSError:
        return False
    return 0 <= age <= PLGAMESBOT_PLANNED_SEC


def collect():
    c = Collector()
    c.detect("disk", c.disk)
    c.detect("memory", c.memory)
    c.detect("cpu", c.cpu)
    c.detect("temperature", c.temperature)
    c.detect("systemd", c.systemd)
    c.detect("offsite", c.offsite)
    if duty.enabled():
        if "offsite" in c.facts:
            from diagnostics import offsite_job

            c.detect("offsite_job", offsite_job)
        c.detect("pilot", lambda: duty.pilot_facts(time.time()) or None)
        c.detect("duty", lambda: duty.summary(time.time()))
    c.detect("docker", c.docker)
    c.detect("smart", c.smart)
    c.detect("endpoints", c.endpoints)
    c.detect("external_sites", c.external_sites)
    c.detect("security", c.security)
    c.detect("remote", c.remote)
    c.detect("plgamesbot", c.plgamesbot)
    c.detect("plgamesbot_public", c.plgamesbot_public)
    docker = c.facts.get("docker")
    if docker is not None:
        c.detect("civ4", lambda: c.civ4(running=docker["running_rooms"]))

    snapshot = {
        "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "host": socket.gethostname(),
        "facts": c.facts,
    }
    if c.errors:
        snapshot["errors"] = c.errors
    return snapshot


if __name__ == "__main__":
    json.dump(collect(), sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
    sys.stdout.write("\n")
