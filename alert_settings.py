"""Общие настройки уведомлений владельца. Только stdlib, в том числе для cron."""

import json
import os
from pathlib import Path

DEFAULTS = {
    "enabled": True,
    "disk_warn": 80,
    "ram_warn": 90,
    "cpu_warn": 85,
    "gpu_temp_warn": 75,
}
LIMITS = {
    "disk_warn": (50, 99),
    "ram_warn": (50, 99),
    "cpu_warn": (50, 100),
    "gpu_temp_warn": (50, 100),
}


def load(owner_id=None, path=None):
    """Нет записи/файл повреждён — сохраняем прежнее включённое наблюдение.

    Посторонние ключи и значения неверного типа не становятся настройками.
    Чтение на каждом проходе позволяет применить кнопки без рестарта служб.
    """
    settings = dict(DEFAULTS)
    owner = str(owner_id if owner_id is not None else os.environ.get("OWNER_ID", ""))
    if path is None:
        directory = os.environ.get("BOT_DATA_DIR") or Path(__file__).resolve().parent
        path = Path(directory) / "monitor_subscribers.json"
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        record = data.get(owner) if isinstance(data, dict) else None
    except (OSError, ValueError):
        record = None
    if not isinstance(record, dict):
        return settings
    if isinstance(record.get("enabled"), bool):
        settings["enabled"] = record["enabled"]
    for name, (minimum, maximum) in LIMITS.items():
        value = record.get(name)
        if type(value) is int and minimum <= value <= maximum:
            settings[name] = value
    return settings


def bands(name, default, settings=None):
    """Критический порог не должен оказаться ниже выбранного предупреждения."""
    warn = (settings if settings is not None else load())[name]
    return warn, min(100, max(default[1], warn + 5))


if __name__ == "__main__":
    settings = load()
    print("ALERTS_ENABLED=" + str(int(settings["enabled"])))
    for key, name in (("DISK_WARN", "disk_warn"), ("RAM_WARN", "ram_warn"),
                      ("CPU_WARN", "cpu_warn"), ("GPU_TEMP_WARN", "gpu_temp_warn")):
        print(f"{key}={settings[name]}")
    for key, name, default in (("DISK_CRIT", "disk_warn", (80, 90)),
                               ("CPU_CRIT", "cpu_warn", (85, 95)),
                               ("GPU_TEMP_CRIT", "gpu_temp_warn", (75, 85))):
        print(f"{key}={bands(name, default, settings)[1]}")
