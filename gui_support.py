from __future__ import annotations

import re
from pathlib import Path


_WINDOWS_EXT_PATH_RE = re.compile(
    r"(?<!\w)[A-Za-z]:\\[^\r\n:;<>|]*?\.(?:sfc|json|usbkey|dll|py|txt|so|dylib)",
    re.IGNORECASE,
)
_WINDOWS_PATH_RE = re.compile(r"(?<!\w)[A-Za-z]:\\[^\s\r\n:;<>|]*")
_POSIX_PATH_RE = re.compile(r"(?<!\w)/(?:[^\s:;<>|]+/)*[^\s:;<>|]+")
_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_LONG_B64_RE = re.compile(r"\b[A-Za-z0-9+/_=-]{48,}\b")
_WHITESPACE_RE = re.compile(r"\s+")


def format_bytes(value: int | float | None) -> str:
    if value is None:
        return "невідомо"
    size = float(value)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if abs(size) < 1024.0 or unit == "ТБ":
            if unit == "Б":
                return f"{int(size)} {unit}"
            return f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} ТБ"


def compact_path(path: str | Path, max_length: int = 72) -> str:
    value = str(path)
    if len(value) <= max_length:
        return value

    path_obj = Path(value)
    name = path_obj.name or value[-max_length:]
    parent = path_obj.parent.name
    prefix = f"...\\{parent}\\" if parent and parent != "." else "..."
    compact = prefix + name
    if len(compact) <= max_length:
        return compact
    return "..." + value[-(max_length - 3) :]


def sanitize_error_text(message: str) -> str:
    cleaned = message.strip()
    cleaned = _WINDOWS_EXT_PATH_RE.sub("[шлях]", cleaned)
    cleaned = _WINDOWS_PATH_RE.sub("[шлях]", cleaned)
    cleaned = _POSIX_PATH_RE.sub("[шлях]", cleaned)
    cleaned = _LONG_HEX_RE.sub("[id]", cleaned)
    cleaned = _LONG_B64_RE.sub("[дані]", cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned)
    return cleaned[:500]


def safe_error_message(exc: Exception) -> str:
    base_message = _base_error_message(exc)
    detail = sanitize_error_text(str(exc))
    if _should_show_detail(exc, detail, base_message):
        return f"{base_message}\n\nДеталі: {detail}"
    return base_message


def _base_error_message(exc: Exception) -> str:
    if _is_named_error(exc, "MetadataError"):
        return "Не вдалося прочитати MFA-профіль. Оберіть коректний контейнер SAFILE з метаданими."
    if _is_named_error(exc, "ContainerFormatError"):
        return "Формат контейнера не підтримується або контейнер пошкоджено."
    if _is_named_error(exc, "CryptoError"):
        return "Криптографічна перевірка не пройшла. Перевірте пароль і вибраний другий фактор."
    if _is_named_error(exc, "UsbFactorError"):
        return "USB-фактор недоступний або не відповідає цьому контейнеру."
    if _is_named_error(exc, "HardwareTokenError", "Fido2HardwareKeyError"):
        return "Апаратний токен недоступний або не підтвердив операцію."
    if _is_named_error(exc, "BlockStoreError"):
        return "Зашифрована блокова сесія недоступна або вже активна."
    if _is_named_error(exc, "WinFspMountError"):
        return "Не вдалося змонтувати контейнер як диск Windows. Перевірте WinFsp і літеру диска."
    if isinstance(exc, FileNotFoundError):
        return "Вибраний файл не знайдено."
    if isinstance(exc, PermissionError):
        return "Недостатньо прав для виконання цієї операції."
    if isinstance(exc, ValueError):
        return "Введені дані неповні або некоректні."
    return "Не вдалося виконати операцію."


def _should_show_detail(exc: Exception, detail: str, base_message: str) -> bool:
    if not detail or detail == base_message:
        return False
    if _is_named_error(exc, "CryptoError"):
        return False
    return True


def _is_named_error(exc: Exception, *class_names: str) -> bool:
    names = set(class_names)
    return any(cls.__name__ in names for cls in exc.__class__.mro())
