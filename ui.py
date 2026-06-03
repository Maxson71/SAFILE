from __future__ import annotations

from pathlib import Path

from auth_metadata import MetadataError
from block_store_service import BlockStoreError
from container_service import ContainerFormatError
from crypto_wrapper import CryptoError
from hardware_token_service import HardwareTokenError
from usb_factor_service import UsbDevice, UsbFactorError
from vault_service import VaultService
from winfsp_mount_service import WinFspMountError


PROJECT_ROOT = Path(__file__).resolve().parent
CONTAINERS_DIR = PROJECT_ROOT / "storage" / "containers"
TOKENS_DIR = PROJECT_ROOT / "storage" / "tokens"
CONTAINER_EXTENSION = ".sfc"
TOKEN_EXTENSION = ".json"
MIN_VOLUME_MB = 16
MAX_VOLUME_MB = 1024 * 1024

MFA_PROFILE_LABELS = {
    "container_path": "Контейнер",
    "metadata_path": "MFA-метадані",
    "container_id": "ID контейнера",
    "created_at": "Створено",
    "factor_mode": "Режим MFA",
    "active_session": "Активна сесія",
    "usb_volume_label": "Мітка USB",
    "usb_device_model": "Модель USB",
    "usb_keyfile": "USB keyfile",
    "usb_hardware_fingerprint": "Відбиток USB",
    "token_provider": "Провайдер токена",
    "token_label": "Мітка токена",
    "token_device_id": "ID токена",
    "token_public_key_fingerprint": "Відбиток публічного ключа",
    "token_hint_path": "Підказка шляху до токена",
    "token_credential_fingerprint": "Відбиток credential",
    "token_aaguid": "FIDO2 AAGUID",
    "token_rp_id": "FIDO2 RP ID",
    "token_hmac_secret_mode": "Режим секрету FIDO2",
}
MFA_VERIFY_LABELS = {
    "factor_mode": "Режим MFA",
    "status": "Стан",
    "detail": "Результат",
}
DISPLAY_VALUE_TRANSLATIONS = {
    "USB storage device": "USB-накопичувач",
    "hardware token": "апаратний токен",
    "unknown factor": "невідомий фактор",
    "block session": "блокова сесія",
    "none": "немає",
    "ok": "успішно",
    "unnamed": "без назви",
    "unknown": "невідомо",
    "USB factor is present and the keyfile was decrypted.": "USB-фактор доступний, keyfile успішно розшифровано.",
}
TEXT_TRANSLATIONS = {
    **DISPLAY_VALUE_TRANSLATIONS,
    "Ciphertext is too short to contain a GCM authentication tag.": "Шифротекст занадто короткий і не містить GCM authentication tag.",
    "Container credential cannot be empty.": "Секрет контейнера не може бути порожнім.",
    "Logical size must be greater than zero.": "Логічний розмір має бути більшим за нуль.",
    "Data unit size must be a positive multiple of 16 bytes.": "Розмір блоку даних має бути додатним кратним 16 байтам.",
    "New credential cannot be empty.": "Новий секрет контейнера не може бути порожнім.",
    "Failed to unlock the container. The credential is incorrect or the header was modified.": (
        "Не вдалося розблокувати контейнер. Секрет неправильний або заголовок було змінено."
    ),
    "Unsupported container format.": "Непідтримуваний формат контейнера.",
    "Container is not configured for block-level on-the-fly access.": (
        "Контейнер не налаштований для поблочного on-the-fly доступу."
    ),
    "Block-level container metadata does not contain a logical size.": (
        "Метадані поблочного контейнера не містять логічного розміру."
    ),
    "Block-level container metadata does not contain an allocation map.": (
        "Метадані поблочного контейнера не містять карти розміщення блоків."
    ),
    "Encrypted data unit is truncated.": "Зашифрований блок даних обрізано.",
    "Plaintext data unit has an unexpected size.": "Відкритий блок даних має неочікуваний розмір.",
    "Encrypted data unit has an unexpected size.": "Зашифрований блок даних має неочікуваний розмір.",
    "Failed to write a complete encrypted data unit.": "Не вдалося повністю записати зашифрований блок даних.",
    "Offset and length must be non-negative.": "Зміщення і довжина мають бути невід'ємними.",
    "Requested range is outside the logical container size.": "Запитаний діапазон виходить за логічний розмір контейнера.",
    "Block store session is closed.": "Сесію block store вже закрито.",
    "On-the-fly session is closed.": "On-the-fly сесію вже закрито.",
    "No free drive letter is available.": "Немає вільної букви диска.",
    "Drive letter must be a single letter, for example M.": "Буква диска має бути однією літерою, наприклад M.",
    "Session owner process is running.": "Процес-власник сесії запущений.",
}
TEXT_PREFIX_TRANSLATIONS = (
    ("Container file already exists: ", "Файл контейнера вже існує: "),
    ("Container file not found: ", "Файл контейнера не знайдено: "),
    ("This container already has an active on-the-fly session: ", "Цей контейнер уже має активну on-the-fly сесію: "),
    ("Invalid on-the-fly session record removed: ", "Видалено некоректний запис on-the-fly сесії: "),
    ("Session state is ", "Стан сесії: "),
    ("Owner process ", "Процес-власник "),
)


def _prompt_password(prompt: str) -> str:
    return input(prompt).strip()


def _print_labeled_values(values: dict[str, str], labels: dict[str, str]) -> None:
    for key, label in labels.items():
        value = values.get(key)
        if value:
            print(f"{label}: {_localize_display_value(key, value)}")


def _localize_display_value(key: str, value: str) -> str:
    localized = _localize_text(value)
    if localized != value:
        return localized
    if key == "detail" and value.startswith("Token '") and value.endswith(" passed hardware-factor verification."):
        token_label = value.removeprefix("Token '").removesuffix("' passed hardware-factor verification.")
        return f"Токен '{token_label}' пройшов перевірку апаратного фактора."
    return value


def _localize_text(value: str) -> str:
    if value in TEXT_TRANSLATIONS:
        return TEXT_TRANSLATIONS[value]
    if value.startswith("Drive letter ") and value.endswith(": is already in use."):
        letter = value.removeprefix("Drive letter ").removesuffix(": is already in use.")
        return f"Буква диска {letter}: вже використовується."
    if value.startswith("Owner process ") and value.endswith(" is no longer running."):
        pid = value.removeprefix("Owner process ").removesuffix(" is no longer running.")
        return f"Процес-власник {pid} більше не запущений."
    for prefix, translated_prefix in TEXT_PREFIX_TRANSLATIONS:
        if value.startswith(prefix):
            return translated_prefix + value[len(prefix) :]
    return value


def _factor_label(service: VaultService, factor_mode: str) -> str:
    return _localize_display_value("factor_mode", service.factor_mode_label(factor_mode))


def _clean_path_input(raw_value: str) -> str:
    return raw_value.strip().strip('"').strip("'")


def _with_extension(path: Path, extension: str) -> Path:
    if path.suffix.lower() == extension:
        return path
    return path.with_name(path.name + extension)


def _is_bare_name(path: Path) -> bool:
    return not path.is_absolute() and len(path.parts) == 1


def _resolve_managed_path(raw_value: str, directory: Path, extension: str) -> Path:
    cleaned = _clean_path_input(raw_value)
    if not cleaned:
        raise ValueError("Потрібно вказати ім'я файлу або шлях.")

    path = _with_extension(Path(cleaned).expanduser(), extension)
    # Коротке ім'я без директорії трактуємо як файл у керованій папці програми.
    if _is_bare_name(path):
        directory.mkdir(parents=True, exist_ok=True)
        return directory / path.name
    return path


def _list_managed_files(directory: Path, extension: str) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    return sorted(
        (path for path in directory.glob(f"*{extension}") if path.is_file()),
        key=lambda path: path.name.casefold(),
    )


def _format_file_size(path: Path) -> str:
    try:
        size_bytes = path.stat().st_size
        size_mb = size_bytes / (1024 * 1024)
    except OSError:
        return "невідомий розмір"
    if size_mb < 0.1:
        return f"{size_bytes} байт"
    return f"{size_mb:.1f} MB"


def _choose_managed_file(title: str, directory: Path, extension: str, empty_message: str) -> Path:
    # Спочатку показуємо файли з керованої папки, але залишаємо ручне введення шляху.
    files = _list_managed_files(directory, extension)
    if files:
        print(f"\n{title}:")
        for index, file_path in enumerate(files, start=1):
            print(f"{index}. {file_path.stem} | {_format_file_size(file_path)} | {file_path}")
        print("0. Ввести ім'я або шлях вручну")

        selection = input("Ваш вибір: ").strip()
        if selection.isdigit():
            selected_index = int(selection)
            if selected_index == 0:
                manual_value = input("Ім'я або шлях: ").strip()
                selected_path = _resolve_managed_path(manual_value, directory, extension)
            elif 1 <= selected_index <= len(files):
                return files[selected_index - 1]
            else:
                raise ValueError("Неправильний номер файлу.")
        else:
            selected_path = _resolve_managed_path(selection, directory, extension)
    else:
        print(f"\n{empty_message}")
        manual_value = input("Ім'я або шлях: ").strip()
        selected_path = _resolve_managed_path(manual_value, directory, extension)

    if not selected_path.exists():
        raise FileNotFoundError(f"Файл не знайдено: {selected_path}")
    return selected_path


def _prompt_new_managed_file(prompt: str, default_name: str, directory: Path, extension: str) -> Path:
    raw_value = input(prompt).strip() or default_name
    return _resolve_managed_path(raw_value, directory, extension)


def _choose_container_file() -> Path:
    return _choose_managed_file(
        "Доступні контейнери",
        CONTAINERS_DIR,
        CONTAINER_EXTENSION,
        f"У {CONTAINERS_DIR} не знайдено контейнерів.",
    )


def _choose_token_file() -> Path:
    return _choose_managed_file(
        "Доступні емулятори токена",
        TOKENS_DIR,
        TOKEN_EXTENSION,
        f"У {TOKENS_DIR} не знайдено файлів емулятора токена.",
    )


def _choose_usb_device(service: VaultService) -> UsbDevice:
    devices = service.list_usb_devices()
    if not devices:
        raise UsbFactorError("Не знайдено USB-накопичувачів. Підключіть зареєстрований USB-пристрій і спробуйте ще раз.")

    print("\nДоступні USB-накопичувачі:")
    for index, device in enumerate(devices, start=1):
        label = device.volume_label or "Без назви"
        model = device.disk_model or "Невідома модель"
        hardware_hint = device.hardware_id[-12:] if len(device.hardware_id) > 12 else device.hardware_id
        print(f"{index}. {device.drive_letter}:\\ | {label} | {model} | HW-ID: {hardware_hint}")

    selection_raw = input("Оберіть номер USB-пристрою: ").strip()
    try:
        selection = int(selection_raw)
    except ValueError as exc:
        raise ValueError("Введіть номер USB-пристрою зі списку.") from exc

    if not 1 <= selection <= len(devices):
        raise ValueError("Неправильний номер USB-пристрою.")
    return devices[selection - 1]


def _choose_hardware_key(service: VaultService) -> str:
    keys = service.list_hardware_keys()
    if not keys:
        raise HardwareTokenError(
            "Не знайдено апаратних FIDO2/CTAP2-ключів. Підключіть ключ і встановіть python-fido2."
        )

    print("\nДоступні апаратні FIDO2-ключі:")
    for index, key in enumerate(keys, start=1):
        hmac_state = "PRF/hmac-secret" if key.supports_hmac_secret else "лише підтвердження присутності"
        backend = key.backend
        label = key.label or "FIDO2-ключ безпеки"
        print(f"{index}. {label} | {backend} | {hmac_state}")
        if key.aaguid:
            print(f"   AAGUID: {key.aaguid}")

    selection_raw = input("Оберіть номер FIDO2-ключа: ").strip()
    try:
        selection = int(selection_raw)
    except ValueError as exc:
        raise ValueError("Введіть номер FIDO2-ключа зі списку.") from exc

    if not 1 <= selection <= len(keys):
        raise ValueError("Неправильний номер FIDO2-ключа.")
    return keys[selection - 1].selection_id


def _choose_factor_mode() -> tuple[str, str | None]:
    print("\nОберіть другий фактор автентифікації:")
    print("1. USB-накопичувач")
    print("2. Апаратний FIDO2-ключ")
    print("3. Емулятор апаратного токена")
    choice = input("Ваш вибір: ").strip()
    # FIDO2 і емулятор мають спільний контейнерний режим TOKEN, але різні провайдери.
    if choice == "1":
        return VaultService.FACTOR_MODE_USB, None
    if choice == "2":
        return VaultService.FACTOR_MODE_TOKEN, VaultService.TOKEN_PROVIDER_FIDO2
    if choice == "3":
        return VaultService.FACTOR_MODE_TOKEN, VaultService.TOKEN_PROVIDER_EMULATOR
    raise ValueError("Оберіть 1, 2 або 3.")


def _create_token_emulator(service: VaultService) -> None:
    output_path = _prompt_new_managed_file(
        "Файл емулятора токена [demo_token]: ",
        "demo_token",
        TOKENS_DIR,
        TOKEN_EXTENSION,
    )
    token_label = input("Мітка токена [DemoToken]: ").strip() or "DemoToken"
    result = service.create_token_emulator(output_path, token_label)
    print(f"Емулятор токена створено: {result['store_path']}")
    print(f"ID токена: {result['device_id']}")


def _show_usb_devices(service: VaultService) -> None:
    devices = service.list_usb_devices()
    if not devices:
        print("Зараз не підключено жодного USB-накопичувача.")
        return

    print("\nПідключені USB-накопичувачі:")
    for device in devices:
        label = device.volume_label or "Без назви"
        model = device.disk_model or "Невідома модель"
        print(f"- {device.drive_letter}:\\ | {label} | {model}")


def _show_hardware_keys(service: VaultService) -> None:
    keys = service.list_hardware_keys()
    if not keys:
        print("Зараз немає доступних апаратних FIDO2-ключів.")
        return

    print("\nДоступні апаратні FIDO2-ключі:")
    for key in keys:
        hmac_state = "PRF/hmac-secret" if key.supports_hmac_secret else "лише підтвердження присутності"
        print(f"- {key.label} | бекенд: {key.backend} | {hmac_state}")
        if key.aaguid:
            print(f"  AAGUID: {key.aaguid}")
        if key.versions:
            print(f"  версії: {', '.join(key.versions)}")


def _create_volume(service: VaultService) -> None:
    output_path = _prompt_new_managed_file(
        "Файл контейнера [secure_volume]: ",
        "secure_volume",
        CONTAINERS_DIR,
        CONTAINER_EXTENSION,
    )
    if output_path.exists():
        raise ValueError(f"Контейнер із таким шляхом уже існує: {output_path}")

    size_mb_raw = input(f"Логічний розмір у МБ [4096, максимум {MAX_VOLUME_MB}]: ").strip() or "4096"
    try:
        size_mb = int(size_mb_raw)
    except ValueError as exc:
        raise ValueError("Розмір має бути цілим числом мегабайт.") from exc
    if size_mb < MIN_VOLUME_MB or size_mb > MAX_VOLUME_MB:
        raise ValueError(f"Розмір має бути від {MIN_VOLUME_MB} до {MAX_VOLUME_MB} МБ.")

    # Другий фактор реєструється до створення контейнера, бо його секрет входить в unlock_secret.
    factor_mode, token_provider = _choose_factor_mode()
    usb_device = None
    token_store_path = None
    token_device_selection = None
    if factor_mode == VaultService.FACTOR_MODE_USB:
        usb_device = _choose_usb_device(service)
    elif token_provider == VaultService.TOKEN_PROVIDER_EMULATOR:
        token_store_path = _choose_token_file()
    elif token_provider == VaultService.TOKEN_PROVIDER_FIDO2:
        token_device_selection = _choose_hardware_key(service)

    print("\nВведіть пароль для цього зашифрованого тому.")
    print(f"Другий фактор: {_factor_label(service, factor_mode)}.")
    password = _prompt_password("Пароль: ")
    confirmation = _prompt_password("Підтвердіть пароль: ")
    if password != confirmation:
        raise ValueError("Паролі не збігаються.")

    print("\nСтворення sparse-контейнера з блочним шифруванням...")
    service.create_secured_volume(
        output_path,
        password,
        size_mb,
        factor_mode,
        usb_device=usb_device,
        token_store_path=token_store_path,
        token_provider=token_provider,
        token_device_selection=token_device_selection,
    )
    print(f"Зашифрований контейнер створено: {output_path}")
    print("Режим доступу: WinFsp on-the-fly блочне шифрування без тимчасової розшифрованої VHD-копії.")


def _mount_volume(service: VaultService) -> None:
    container_path = _choose_container_file()
    # MFA-профіль підказує, який саме фактор потрібно запросити для цього контейнера.
    profile = service.load_security_profile(container_path)
    token_store_path = None
    token_device_selection = None
    preferred_letter = input("Буква диска [авто]: ").strip() or None

    print(f"\nЦей контейнер використовує пароль + {_factor_label(service, profile.factor_mode)}.")
    if profile.factor_mode == VaultService.FACTOR_MODE_TOKEN:
        if profile.token_factor and profile.token_factor.provider == VaultService.TOKEN_PROVIDER_EMULATOR:
            token_store_path = _choose_token_file()
        elif profile.token_factor and profile.token_factor.provider == VaultService.TOKEN_PROVIDER_FIDO2:
            token_device_selection = _choose_hardware_key(service)

    password = _prompt_password("Пароль: ")
    print("\nПеревірка MFA та монтування через WinFsp...")
    mounted = service.mount_secured_volume(
        container_path,
        password,
        preferred_letter,
        token_store_path,
        token_device_selection=token_device_selection,
    )
    print(f"Змонтовано як {mounted.mount_point}")
    print("Тепер цей диск можна використовувати у Windows Explorer. Дані файлів шифруються і розшифровуються поблочно on-the-fly.")
    print("Якщо другий фактор зникне, активну сесію буде закрито автоматично.")


def _dismount_volume(service: VaultService) -> None:
    container_path = _choose_container_file()
    print("\nСинхронізація змінених блоків і розмонтування WinFsp-тома...")
    service.dismount_secured_volume(container_path)
    print("Том розмонтовано. Повна розшифрована VHD-копія не створювалася.")


def _show_mounts(service: VaultService) -> None:
    # Спочатку показуємо живі WinFsp-монтування поточного процесу, потім службові block sessions.
    mounts = service.list_volume_mounts()
    if mounts:
        print("\nАктивні WinFsp-монтування:")
        for mount in mounts:
            print(f"- {mount.mount_point} <- {mount.container_path}")
            print(f"  ID сесії: {mount.session_id}")
            print(f"  логічний розмір: {mount.logical_size / (1024 * 1024):.1f} МБ")
        return

    statuses = service.inspect_mount_sessions()
    if not statuses:
        print("Активних on-the-fly сесій немає.")
        return

    print("\nБлокові сесії без WinFsp-монтування у поточному процесі:")
    for status in statuses:
        marker = "активна" if status.state == "active" else "застаріла"
        session = status.session
        print(f"- [{marker}] {session.container_path}")
        print(f"  ID сесії: {session.session_id}")
        print(f"  стан: {_localize_text(status.detail)}")


def _show_mfa_profile(service: VaultService) -> None:
    container_path = _choose_container_file()
    summary = service.get_public_mfa_profile(container_path)
    print("\nПублічний MFA-профіль:")
    _print_labeled_values(summary, MFA_PROFILE_LABELS)
    print("Паролі, unlock_secret, MVK і секрети другого фактора не відображаються.")


def _verify_mfa_factor(service: VaultService) -> None:
    container_path = _choose_container_file()
    profile = service.load_security_profile(container_path)
    token_store_path = None
    token_device_selection = None
    password = None

    print(f"\nЦей контейнер використовує пароль + {_factor_label(service, profile.factor_mode)}.")
    if profile.factor_mode == VaultService.FACTOR_MODE_USB:
        password = _prompt_password("Пароль контейнера для перевірки USB-keyfile: ")
    elif profile.factor_mode == VaultService.FACTOR_MODE_TOKEN:
        if profile.token_factor and profile.token_factor.provider == VaultService.TOKEN_PROVIDER_EMULATOR:
            token_store_path = _choose_token_file()
        elif profile.token_factor and profile.token_factor.provider == VaultService.TOKEN_PROVIDER_FIDO2:
            token_device_selection = _choose_hardware_key(service)
    else:
        raise MetadataError(f"Непідтримуваний режим другого фактора: {profile.factor_mode}")

    result = service.verify_mfa_factor(
        container_path,
        password=password,
        token_store_path=token_store_path,
        token_device_selection=token_device_selection,
    )
    print("\nMFA-фактор перевірено:")
    _print_labeled_values(result, MFA_VERIFY_LABELS)


def _cleanup_mount_sessions(service: VaultService) -> None:
    print("\nПеревірка стану on-the-fly сесій...")
    report = service.cleanup_stale_mount_sessions()
    print(f"Перевірено записів: {report.scanned_sessions}")
    print(f"Активних записів залишено: {report.active_sessions}")
    print(f"Застарілих записів видалено: {report.removed_sessions}")
    if report.errors:
        print("\nПопередження:")
        for error in report.errors:
            print(f"- {_localize_text(error)}")


def run_cli() -> None:
    print("Прототип захищеного сховища SAFILE")
    print("Модель доступу: WinFsp-том, подібний до VeraCrypt, із блочним on-the-fly шифруванням")
    print("MFA: пароль + один вибраний апаратний фактор\n")

    try:
        # Один екземпляр сервісу зберігає стан активних монтувань протягом усієї CLI-сесії.
        service = VaultService()
    except (FileNotFoundError, OSError) as exc:
        print(f"Не вдалося завантажити нативну криптографічну бібліотеку: {exc}")
        print("Спочатку зберіть secure_crypto.dll. Кроки збірки наведені у README.md.")
        return

    while True:
        print("\nОберіть дію:")
        print("1. Створити зашифрований том з MFA")
        print("2. Змонтувати зашифрований том")
        print("3. Розмонтувати зашифрований том")
        print("4. Показати активні монтування")
        print("5. Створити емулятор токена")
        print("6. Показати MFA-профіль")
        print("7. Перевірити MFA-фактор без монтування")
        print("8. Показати USB-пристрої")
        print("9. Очистити застарілі on-the-fly сесії")
        print("10. Показати апаратні FIDO2-ключі")
        print("11. Вийти")

        choice = input("Ваш вибір: ").strip()

        try:
            if choice == "1":
                _create_volume(service)
            elif choice == "2":
                _mount_volume(service)
            elif choice == "3":
                _dismount_volume(service)
            elif choice == "4":
                _show_mounts(service)
            elif choice == "5":
                _create_token_emulator(service)
            elif choice == "6":
                _show_mfa_profile(service)
            elif choice == "7":
                _verify_mfa_factor(service)
            elif choice == "8":
                _show_usb_devices(service)
            elif choice == "9":
                _cleanup_mount_sessions(service)
            elif choice == "10":
                _show_hardware_keys(service)
            elif choice == "11":
                if service.list_volume_mounts() or service.list_mount_sessions():
                    print("Перед виходом розмонтуйте всі активні томи.")
                    continue
                print("Завершено.")
                return
            else:
                print("Невідома команда. Оберіть номер від 1 до 11.")
        except (
            ValueError,
            MetadataError,
            ContainerFormatError,
            CryptoError,
            UsbFactorError,
            HardwareTokenError,
            BlockStoreError,
            WinFspMountError,
            OSError,
        ) as exc:
            print(f"Помилка: {_localize_text(str(exc))}")
