#!/usr/bin/python3
"""Учебный stateless Active Response для Wazuh 4.x: только запись в журнал.

Доработанный пример проверен локально; запуск этой версии на ВМ не подтверждён.
"""

import fcntl
import json
import os
import stat
import sys
from datetime import datetime, timezone

LOG_FILE = "/var/ossec/logs/soc-lab-response.log"
MAX_MESSAGE_CHARS = 262_144


def require_object(value):
    """Отклонить JSON-массив, null или скаляр вместо ожидаемого объекта."""
    if not isinstance(value, dict):
        raise ValueError("Ожидался JSON-объект")
    return value


def require_text(value, max_length):
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise ValueError("Некорректное текстовое поле")
    return value


def read_record(stream):
    # execd держит stdin открытым: читаем одну строку, не ждём EOF.
    raw = stream.readline(MAX_MESSAGE_CHARS + 1)
    if not raw or len(raw) > MAX_MESSAGE_CHARS:
        raise ValueError("Пустое или слишком большое сообщение")
    message = require_object(json.loads(raw))
    if type(message.get("version")) is not int or message["version"] != 1:
        raise ValueError("Неподдерживаемая версия сообщения")
    command = message.get("command")
    if command == "delete":
        # Реакция не имеет отменяемого действия и ничего не удаляет.
        return None
    if command != "add":
        raise ValueError("Неподдерживаемая команда")

    parameters = require_object(message.get("parameters"))
    alert = require_object(parameters.get("alert"))
    rule = require_object(alert.get("rule"))
    rule_id = rule.get("id")
    if type(rule_id) not in (str, int) or str(rule_id) != "100100":
        raise ValueError("Неожиданное правило")
    agent = require_text(require_object(alert.get("agent")).get("name"), 256)
    path = require_text(require_object(alert.get("syscheck")).get("path"), 4096)
    if not path.startswith("/"):
        raise ValueError("Ожидался абсолютный путь")

    # Полный alert не сохраняется: только необходимые поля без full_log.
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "command": "add",
        "rule_id": str(rule_id),
        "agent": agent,
        "path": path,
    }


def append_record(record):
    """Дописывать только в фиксированный обычный файл в доверенной папке."""
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    descriptor = os.open(LOG_FILE, flags, 0o640)
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or metadata.st_mode & 0o022
            or metadata.st_nlink != 1
        ):
            raise OSError("Недопустимый файл журнала")
        # Одна JSON-строка: переносы и управляющие символы данных экранируются.
        line = json.dumps(record, ensure_ascii=True) + "\n"
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        with os.fdopen(descriptor, "a", encoding="utf-8") as log:
            descriptor = None
            log.write(line)
    finally:
        if descriptor is not None:
            os.close(descriptor)


def main():
    try:
        record = read_record(sys.stdin)
        if record is not None:
            append_record(record)
    except (ValueError, RecursionError, UnicodeError):
        # Не выводим сам вход, его поля и подробности исключения.
        print("soc-lab-response: некорректное входное сообщение", file=sys.stderr)
        return 1
    except OSError:
        print("soc-lab-response: запись журнала не выполнена", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
