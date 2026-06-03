from __future__ import annotations

import os
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtGui import QPalette
from PySide6.QtCore import QObject, Qt, QThread, Signal, Slot
from PySide6.QtWidgets import (
    QApplication,
    QAbstractItemView,
    QButtonGroup,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QProgressBar,
    QSizePolicy,
    QSlider,
    QSpinBox,
    QStackedWidget,
    QStatusBar,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from gui_support import compact_path, format_bytes, safe_error_message
from hardware_token_service import HardwareTokenError
from ui import (
    CONTAINER_EXTENSION,
    CONTAINERS_DIR,
    TOKEN_EXTENSION,
    TOKENS_DIR,
    _format_file_size,
    _list_managed_files,
    _resolve_managed_path,
)
from usb_factor_service import UsbFactorError
from vault_service import VaultService


class OperationWorker(QObject):
    completed = Signal(bool, object)

    def __init__(self, operation: Callable[[], object]) -> None:
        super().__init__()
        self._operation = operation

    @Slot()
    def run(self) -> None:
        try:
            self.completed.emit(True, self._operation())
        except Exception as exc:  # noqa: BLE001 - converted to a user-safe GUI message.
            self.completed.emit(False, safe_error_message(exc))


class _Fido2PinRequest:
    def __init__(self, rp_id: str | None) -> None:
        self.rp_id = rp_id
        self.result: str | None = None
        self.event = threading.Event()


class Fido2PinPrompt(QObject):
    requested = Signal(object)

    def __init__(self, window: QWidget) -> None:
        super().__init__(window)
        self._window = window
        self.requested.connect(self._handle_request, Qt.ConnectionType.QueuedConnection)

    def request_pin(self, permissions: object, rp_id: str | None) -> str | None:
        del permissions
        if QThread.currentThread() == self.thread():
            return self._show_dialog(rp_id)

        request = _Fido2PinRequest(rp_id)
        self.requested.emit(request)
        request.event.wait()
        return request.result

    @Slot(object)
    def _handle_request(self, request: _Fido2PinRequest) -> None:
        request.result = self._show_dialog(request.rp_id)
        request.event.set()

    def _show_dialog(self, rp_id: str | None) -> str | None:
        prompt_rp = f" для {rp_id}" if rp_id else ""
        pin, accepted = QInputDialog.getText(
            self._window,
            "PIN FIDO2-ключа",
            f"Введіть PIN FIDO2-ключа{prompt_rp}:",
            QLineEdit.EchoMode.Password,
        )
        return pin if accepted else None


SIZE_STEPS_MB = [16, 32, 64, 128, 512, 1024, 2048, 4096, 8192, 16384, 32768]
CUSTOM_SIZE_MIN_MB = min(SIZE_STEPS_MB)
CUSTOM_SIZE_MAX_MB = 1048576
PASSWORD_MIN_LENGTH = 12
WEAK_PASSWORD_FRAGMENTS = (
    "password",
    "passw0rd",
    "qwerty",
    "admin",
    "administrator",
    "letmein",
    "welcome",
    "safile",
    "пароль",
    "адмін",
)


class VolumeSizeSelector(QWidget):
    def __init__(self, default_mb: int = 4096) -> None:
        super().__init__()
        self._value_mb = default_mb
        self.slider = QSlider(Qt.Orientation.Horizontal)
        self.slider.setRange(0, len(SIZE_STEPS_MB) - 1)
        self.slider.setTickInterval(1)
        self.slider.setSingleStep(1)
        self.slider.setPageStep(1)
        self.slider.setTickPosition(QSlider.TickPosition.TicksBelow)
        self.slider.valueChanged.connect(self._sync_value)

        self.value_label = QLabel()
        self.value_label.setProperty("valueBadge", True)
        self.value_label.setMinimumWidth(72)
        self.value_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.custom_size_spin = QSpinBox()
        self.custom_size_spin.setRange(CUSTOM_SIZE_MIN_MB, CUSTOM_SIZE_MAX_MB)
        self.custom_size_spin.setSingleStep(16)
        self.custom_size_spin.setSuffix(" МБ")
        self.custom_size_spin.setAccelerated(True)
        self.custom_size_spin.setButtonSymbols(QSpinBox.ButtonSymbols.NoButtons)
        self.custom_size_spin.setMinimumWidth(128)
        self.custom_size_spin.valueChanged.connect(self._sync_manual_value)

        slider_row = QHBoxLayout()
        slider_row.setContentsMargins(0, 0, 0, 0)
        slider_row.setSpacing(10)
        slider_row.addWidget(self.slider, 1)
        slider_row.addWidget(self.value_label)

        labels_row = QHBoxLayout()
        labels_row.setContentsMargins(2, 0, 82, 0)
        labels_row.setSpacing(0)
        for value in SIZE_STEPS_MB:
            label = QLabel(_format_size_step(value))
            label.setProperty("sliderTick", True)
            label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            labels_row.addWidget(label, 1)

        slider_block = QVBoxLayout()
        slider_block.setContentsMargins(0, 0, 0, 0)
        slider_block.setSpacing(2)
        slider_block.addLayout(slider_row)
        slider_block.addLayout(labels_row)

        control_row = QHBoxLayout()
        control_row.setContentsMargins(0, 0, 0, 0)
        control_row.setSpacing(10)
        control_row.addLayout(slider_block, 1)
        control_row.addWidget(_muted_label("Вручну:"))
        control_row.addWidget(self.custom_size_spin)

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(2)
        root.addLayout(control_row)
        self.setMinimumWidth(560)
        self.set_value_mb(default_mb)

    def value_mb(self) -> int:
        return self._value_mb

    def set_value_mb(self, value_mb: int) -> None:
        value_mb = max(CUSTOM_SIZE_MIN_MB, min(CUSTOM_SIZE_MAX_MB, value_mb))
        self.custom_size_spin.blockSignals(True)
        self.custom_size_spin.setValue(value_mb)
        self.custom_size_spin.blockSignals(False)
        self._sync_manual_value(value_mb)

    def _nearest_step_index(self, value_mb: int) -> int:
        return min(range(len(SIZE_STEPS_MB)), key=lambda item: abs(SIZE_STEPS_MB[item] - value_mb))

    def _sync_manual_value(self, value_mb: int) -> None:
        self._value_mb = value_mb
        index = self._nearest_step_index(value_mb)
        self.slider.blockSignals(True)
        self.slider.setValue(index)
        self.slider.blockSignals(False)
        self.value_label.setText(_format_size_step(value_mb))

    def _sync_value(self, index: int) -> None:
        value_mb = SIZE_STEPS_MB[index]
        self._value_mb = value_mb
        self.custom_size_spin.blockSignals(True)
        self.custom_size_spin.setValue(value_mb)
        self.custom_size_spin.blockSignals(False)
        self.value_label.setText(_format_size_step(value_mb))


def _password_strength_issues(password: str) -> list[str]:
    issues: list[str] = []
    if len(password) < PASSWORD_MIN_LENGTH:
        issues.append(f"мінімум {PASSWORD_MIN_LENGTH} символів")
    if any(char.isspace() for char in password):
        issues.append("без пробілів")
    if not any(char.islower() for char in password):
        issues.append("мала літера")
    if not any(char.isupper() for char in password):
        issues.append("велика літера")
    if not any(char.isdigit() for char in password):
        issues.append("цифра")
    if not any(not char.isalnum() and not char.isspace() for char in password):
        issues.append("спецсимвол")

    normalized = password.casefold()
    normalized_pattern = _normalize_password_pattern(normalized)
    if any(fragment in normalized or fragment in normalized_pattern for fragment in WEAK_PASSWORD_FRAGMENTS):
        issues.append("без поширених слів")
    if password and len(set(normalized)) < 6:
        issues.append("без простих повторів")
    if _contains_obvious_sequence(normalized):
        issues.append("без очевидних послідовностей")
    return issues


def _normalize_password_pattern(password: str) -> str:
    substitutions = str.maketrans(
        {
            "0": "o",
            "1": "l",
            "3": "e",
            "4": "a",
            "5": "s",
            "7": "t",
            "@": "a",
            "$": "s",
            "!": "i",
        }
    )
    return password.translate(substitutions)


def _contains_obvious_sequence(password: str) -> bool:
    compact = "".join(char for char in password if char.isalnum())
    if len(compact) < 6:
        return False
    sequences = ("0123456789", "abcdefghijklmnopqrstuvwxyz", "абвгґдеєжзиіїйклмнопрстуфхцчшщьюя")
    for sequence in sequences:
        for index in range(0, len(sequence) - 5):
            fragment = sequence[index : index + 6]
            if fragment in compact or fragment[::-1] in compact:
                return True
    return False


def _password_strength_text(password: str) -> tuple[str, bool]:
    if not password:
        return "Надійність: введіть пароль", False
    issues = _password_strength_issues(password)
    if not issues:
        return "Надійність: сильний пароль", True
    return f"Надійність: слабкий пароль ({'; '.join(issues)})", False


class SafileMainWindow(QMainWindow):
    def __init__(self, service: VaultService) -> None:
        super().__init__()
        self.service = service
        self._fido2_pin_prompt = Fido2PinPrompt(self)
        self.service.token_service.fido2_service.set_pin_callback(self._fido2_pin_prompt.request_pin)
        self._active_thread: QThread | None = None
        self._active_worker: OperationWorker | None = None
        self._active_title = ""
        self._active_success_handler: Callable[[object], None] | None = None
        self._active_result: tuple[bool, object] | None = None
        self._theme_mode = "system"

        self.setWindowTitle("SAFILE Захищене сховище")
        self.resize(1060, 720)

        central = QWidget()
        central_layout = QVBoxLayout(central)
        central_layout.setContentsMargins(0, 0, 0, 0)
        central_layout.setSpacing(0)

        top_bar = QFrame()
        top_bar.setObjectName("topBar")
        top_layout = QHBoxLayout(top_bar)
        top_layout.setContentsMargins(18, 8, 18, 8)
        top_layout.setSpacing(10)
        app_title = QLabel("SAFILE")
        app_title.setObjectName("appTitle")
        top_layout.addWidget(app_title)
        top_layout.addStretch(1)
        top_layout.addWidget(_muted_label("Тема:"))
        self.theme_group = QButtonGroup(self)
        self.theme_group.setExclusive(True)
        for mode, label in (("light", "Світла"), ("dark", "Темна"), ("system", "Системна")):
            button = QPushButton(label)
            button.setCheckable(True)
            button.setProperty("themeChoice", True)
            if mode == self._theme_mode:
                button.setChecked(True)
            self.theme_group.addButton(button)
            self.theme_group.setId(button, {"light": 0, "dark": 1, "system": 2}[mode])
            top_layout.addWidget(button)
        self.theme_group.idClicked.connect(self._set_theme_from_id)

        self.tabs = QTabWidget()
        central_layout.addWidget(top_bar)
        central_layout.addWidget(self.tabs, 1)
        self.setCentralWidget(central)

        self.create_page = CreateContainerPage(self)
        self.open_page = OpenContainerPage(self)
        self.sessions_page = SessionsPage(self)
        self.token_page = TokenPage(self)
        self.usb_page = UsbPage(self)

        self.tabs.addTab(self.create_page, "Створення")
        self.tabs.addTab(self.open_page, "Відкриття")
        self.tabs.addTab(self.sessions_page, "Сесії")
        self.tabs.addTab(self.token_page, "Токен")
        self.tabs.addTab(self.usb_page, "USB")

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        self.progress.setMaximumWidth(180)

        status = QStatusBar()
        status.addPermanentWidget(self.progress)
        self.setStatusBar(status)
        self.statusBar().showMessage("Готово")

        self._apply_theme()
        self.refresh_local_views()

    def run_operation(
        self,
        title: str,
        operation: Callable[[], object],
        on_success: Callable[[object], None] | None = None,
    ) -> None:
        if self._active_thread is not None:
            QMessageBox.information(self, "Операція виконується", "Дочекайтеся завершення поточної операції.")
            return

        self.tabs.setEnabled(False)
        self.progress.setVisible(True)
        self.statusBar().showMessage(title)

        thread = QThread(self)
        worker = OperationWorker(operation)
        worker.moveToThread(thread)

        thread.started.connect(worker.run)
        worker.completed.connect(self._complete_operation, Qt.ConnectionType.QueuedConnection)
        worker.completed.connect(worker.deleteLater)
        thread.finished.connect(self._cleanup_operation, Qt.ConnectionType.QueuedConnection)
        thread.finished.connect(thread.deleteLater)

        self._active_thread = thread
        self._active_worker = worker
        self._active_title = title
        self._active_success_handler = on_success
        self._active_result = None
        thread.start()

    @Slot(bool, object)
    def _complete_operation(self, succeeded: bool, payload: object) -> None:
        self._active_result = (succeeded, payload)
        if self._active_thread is not None:
            self._active_thread.quit()

    @Slot()
    def _cleanup_operation(self) -> None:
        title = self._active_title or "Операція"
        success_handler = self._active_success_handler
        result = self._active_result

        self.tabs.setEnabled(True)
        self.progress.setVisible(False)
        self.statusBar().showMessage("Готово", 4000)
        self._active_thread = None
        self._active_worker = None
        self._active_title = ""
        self._active_success_handler = None
        self._active_result = None

        if result is None:
            return
        succeeded, payload = result
        if succeeded:
            if success_handler is not None:
                success_handler(payload)
        else:
            QMessageBox.warning(self, title, str(payload))

    def refresh_local_views(self) -> None:
        self.create_page.refresh_files()
        self.open_page.refresh_files()
        self.sessions_page.refresh()
        self.token_page.refresh_tokens()

    def show_info(self, title: str, message: str) -> None:
        QMessageBox.information(self, title, message)

    def show_error(self, title: str, message: str) -> None:
        QMessageBox.warning(self, title, message)

    @Slot(int)
    def _set_theme_from_id(self, theme_id: int) -> None:
        self._theme_mode = {0: "light", 1: "dark", 2: "system"}.get(theme_id, "system")
        self._apply_theme()

    def _apply_theme(self) -> None:
        mode = self._theme_mode
        if mode == "system":
            mode = "dark" if self._system_prefers_dark() else "light"
        self.setStyleSheet(_theme_stylesheet(mode))

    def _system_prefers_dark(self) -> bool:
        palette = QApplication.instance().palette()
        return palette.color(QPalette.ColorRole.Window).lightness() < 128


class CreateContainerPage(QWidget):
    def __init__(self, window: SafileMainWindow) -> None:
        super().__init__()
        self.window = window
        self._usb_devices: list[Any] = []
        self._hardware_keys: list[Any] = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(12)

        title = QLabel("Створення зашифрованого контейнера")
        title.setStyleSheet("font-size: 18pt; font-weight: 700;")
        root.addWidget(title)
        root.addWidget(_muted_label("Оберіть файл контейнера, пароль і рівно один другий фактор."))

        container_group = QGroupBox("Контейнер")
        form = QFormLayout(container_group)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)

        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText("secure_volume")
        browse_button = QPushButton("Огляд")
        browse_button.clicked.connect(self._browse_container)
        form.addRow(_form_label("Файл:"), _with_button(self.path_edit, browse_button))

        self.size_selector = VolumeSizeSelector(default_mb=4096)
        form.addRow(_form_label("Розмір диска:"), self.size_selector)

        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_edit = QLineEdit()
        self.confirm_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_strength_label = QLabel()
        self.password_strength_label.setWordWrap(True)
        self.password_strength_label.setProperty("passwordStrength", "weak")
        self.password_edit.textChanged.connect(self._update_password_strength)
        form.addRow(_form_label("Пароль:"), self.password_edit)
        form.addRow(QLabel(), self.password_strength_label)
        form.addRow(_form_label("Підтвердження:"), self.confirm_edit)
        self._update_password_strength()
        root.addWidget(container_group)

        factor_group = QGroupBox("Другий фактор")
        factor_layout = QVBoxLayout(factor_group)
        self.factor_combo = QComboBox()
        self.factor_combo.addItem("USB-накопичувач", VaultService.FACTOR_MODE_USB)
        self.factor_combo.addItem("Апаратний ключ FIDO2", VaultService.TOKEN_PROVIDER_FIDO2)
        self.factor_combo.addItem("Файл емулятора токена", VaultService.TOKEN_PROVIDER_EMULATOR)
        self.factor_combo.currentIndexChanged.connect(self._sync_factor_page)
        factor_layout.addWidget(self.factor_combo)

        self.factor_stack = QStackedWidget()
        self.factor_stack.addWidget(self._build_usb_panel())
        self.factor_stack.addWidget(self._build_fido_panel())
        self.factor_stack.addWidget(self._build_token_panel())
        factor_layout.addWidget(self.factor_stack)
        root.addWidget(factor_group)

        actions = QHBoxLayout()
        actions.addStretch(1)
        self.create_button = QPushButton("Створити контейнер")
        self.create_button.setProperty("primary", True)
        self.create_button.clicked.connect(self._create_container)
        actions.addWidget(self.create_button)
        root.addLayout(actions)
        root.addStretch(1)

    def _build_usb_panel(self) -> QWidget:
        panel = QWidget()
        layout = QHBoxLayout(panel)
        layout.setContentsMargins(0, 8, 0, 0)
        self.usb_combo = QComboBox()
        self.usb_combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        refresh = QPushButton("Оновити USB")
        refresh.clicked.connect(self.refresh_usb_devices)
        layout.addWidget(self.usb_combo, 1)
        layout.addWidget(refresh)
        return panel

    def _build_fido_panel(self) -> QWidget:
        panel = QWidget()
        layout = QHBoxLayout(panel)
        layout.setContentsMargins(0, 8, 0, 0)
        self.fido_combo = QComboBox()
        self.fido_combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        refresh = QPushButton("Оновити ключі")
        refresh.clicked.connect(self.refresh_hardware_keys)
        layout.addWidget(self.fido_combo, 1)
        layout.addWidget(refresh)
        return panel

    def _build_token_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 8, 0, 0)
        self.token_combo = QComboBox()
        self.token_combo.currentIndexChanged.connect(self._use_selected_token)
        self.token_path_edit = QLineEdit()
        browse = QPushButton("Огляд")
        browse.clicked.connect(self._browse_token)
        layout.addWidget(self.token_combo)
        layout.addWidget(_with_button(self.token_path_edit, browse))
        return panel

    def refresh_files(self) -> None:
        self.token_combo.blockSignals(True)
        self.token_combo.clear()
        tokens = _list_managed_files(TOKENS_DIR, TOKEN_EXTENSION)
        if tokens:
            for token_path in tokens:
                self.token_combo.addItem(f"{token_path.stem} | {_format_file_size(token_path)}", str(token_path))
        else:
            self.token_combo.addItem("Файли емулятора токена не знайдено", "")
        self.token_combo.blockSignals(False)
        if not self.path_edit.text().strip():
            self.path_edit.setText(str(_next_managed_path(CONTAINERS_DIR, "secure_volume", CONTAINER_EXTENSION)))
        if not self.token_path_edit.text().strip() and tokens:
            self.token_path_edit.setText(str(tokens[0]))

    def refresh_usb_devices(self) -> None:
        self.window.run_operation("Оновлення USB-пристроїв", self.window.service.list_usb_devices, self._fill_usb_devices)

    def refresh_hardware_keys(self) -> None:
        self.window.run_operation("Оновлення FIDO2-ключів", self.window.service.list_hardware_keys, self._fill_hardware_keys)

    def _fill_usb_devices(self, devices: object) -> None:
        self._usb_devices = list(devices) if isinstance(devices, list) else []
        self.usb_combo.clear()
        if not self._usb_devices:
            self.usb_combo.addItem("Знімні USB-накопичувачі не знайдено", -1)
            return
        for index, device in enumerate(self._usb_devices):
            label = device.volume_label or "Без назви"
            model = device.disk_model or "Невідома модель"
            self.usb_combo.addItem(f"{device.drive_letter}:\\ | {label} | {model}", index)

    def _fill_hardware_keys(self, keys: object) -> None:
        self._hardware_keys = list(keys) if isinstance(keys, list) else []
        self.fido_combo.clear()
        if not self._hardware_keys:
            self.fido_combo.addItem("FIDO2-ключі не знайдено", "")
            return
        for key in self._hardware_keys:
            mode = "PRF/hmac-secret" if key.supports_hmac_secret else "підтвердження присутності"
            self.fido_combo.addItem(f"{key.label} | {key.backend} | {mode}", key.selection_id)

    def _sync_factor_page(self, *_args: object) -> None:
        self.factor_stack.setCurrentIndex(self.factor_combo.currentIndex())

    def _browse_container(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Створення контейнера",
            str(CONTAINERS_DIR / "secure_volume.sfc"),
            "Контейнери SAFILE (*.sfc);;Усі файли (*.*)",
        )
        if path:
            self.path_edit.setText(path)

    def _browse_token(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Вибір емулятора токена",
            str(TOKENS_DIR),
            "Емулятор токена (*.json);;Усі файли (*.*)",
        )
        if path:
            self.token_path_edit.setText(path)

    def _use_selected_token(self, *_args: object) -> None:
        path = self.token_combo.currentData()
        if path:
            self.token_path_edit.setText(str(path))

    def _create_container(self) -> None:
        try:
            container_path = _resolve_managed_path(
                self.path_edit.text(),
                CONTAINERS_DIR,
                CONTAINER_EXTENSION,
            )
            if container_path.exists():
                raise ValueError("Контейнер з такою назвою вже існує.")
            password = self.password_edit.text()
            confirmation = self.confirm_edit.text()
            if password != confirmation:
                raise ValueError("Паролі не збігаються.")
            if not password:
                raise ValueError("Пароль не може бути порожнім.")
            password_issues = _password_strength_issues(password)
            if password_issues:
                raise ValueError("Пароль занадто слабкий: " + "; ".join(password_issues) + ".")

            factor_choice = str(self.factor_combo.currentData())
            usb_device = None
            token_store_path = None
            token_provider = None
            token_device_selection = None
            factor_mode = VaultService.FACTOR_MODE_USB

            if factor_choice == VaultService.FACTOR_MODE_USB:
                selected_index = int(self.usb_combo.currentData() or -1)
                if selected_index < 0 or selected_index >= len(self._usb_devices):
                    raise UsbFactorError("Оновіть список і оберіть USB-пристрій для цього контейнера.")
                usb_device = self._usb_devices[selected_index]
            elif factor_choice == VaultService.TOKEN_PROVIDER_FIDO2:
                selection = str(self.fido_combo.currentData() or "")
                if not selection:
                    raise HardwareTokenError("Оновіть список і оберіть апаратний FIDO2-ключ.")
                factor_mode = VaultService.FACTOR_MODE_TOKEN
                token_provider = VaultService.TOKEN_PROVIDER_FIDO2
                token_device_selection = selection
            else:
                token_path_text = self.token_path_edit.text().strip()
                if not token_path_text:
                    raise ValueError("Оберіть файл емулятора токена.")
                token_store_path = _resolve_managed_path(token_path_text, TOKENS_DIR, TOKEN_EXTENSION)
                if not token_store_path.exists():
                    raise FileNotFoundError(token_store_path)
                factor_mode = VaultService.FACTOR_MODE_TOKEN
                token_provider = VaultService.TOKEN_PROVIDER_EMULATOR
        except Exception as exc:  # noqa: BLE001 - user input is converted to a safe GUI error.
            self.window.show_error("Створення контейнера", safe_error_message(exc))
            return

        def operation() -> None:
            self.window.service.create_secured_volume(
                container_path,
                password,
                self.size_selector.value_mb(),
                factor_mode,
                usb_device=usb_device,
                token_store_path=token_store_path,
                token_provider=token_provider,
                token_device_selection=token_device_selection,
            )

        def success(_: object) -> None:
            self.password_edit.clear()
            self.confirm_edit.clear()
            self.path_edit.setText(str(_next_managed_path(CONTAINERS_DIR, "secure_volume", CONTAINER_EXTENSION)))
            self.window.refresh_local_views()
            self.window.show_info("Контейнер створено", f"Створено:\n{container_path}")

        self.window.run_operation("Створення зашифрованого контейнера", operation, success)

    def _update_password_strength(self, *_args: object) -> None:
        message, is_strong = _password_strength_text(self.password_edit.text())
        self.password_strength_label.setText(message)
        self.password_strength_label.setProperty("passwordStrength", "ok" if is_strong else "weak")
        self.password_strength_label.style().unpolish(self.password_strength_label)
        self.password_strength_label.style().polish(self.password_strength_label)


class OpenContainerPage(QWidget):
    PROFILE_ROWS = [
        ("factor_mode", "Другий фактор"),
        ("active_session", "Активна сесія"),
        ("container_id", "ID контейнера"),
        ("created_at", "Створено"),
        ("usb_volume_label", "Мітка USB"),
        ("usb_device_model", "Модель USB"),
        ("usb_keyfile", "USB-файл ключа"),
        ("usb_hardware_fingerprint", "Відбиток USB"),
        ("token_provider", "Провайдер токена"),
        ("token_label", "Мітка токена"),
        ("token_device_id", "ID токена"),
        ("token_public_key_fingerprint", "Відбиток публічного ключа"),
        ("token_hint_path", "Підказка токена"),
        ("token_credential_fingerprint", "Відбиток облікових даних"),
        ("token_aaguid", "FIDO2 AAGUID"),
        ("token_rp_id", "FIDO2 RP ID"),
        ("token_hmac_secret_mode", "Режим секрету FIDO2"),
    ]

    def __init__(self, window: SafileMainWindow) -> None:
        super().__init__()
        self.window = window
        self.profile: Any | None = None
        self._hardware_keys: list[Any] = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(12)

        title = QLabel("Відкриття контейнера")
        title.setStyleSheet("font-size: 18pt; font-weight: 700;")
        root.addWidget(title)
        root.addWidget(_muted_label("Змонтуйте зашифрований контейнер як звичайний диск Windows."))

        select_group = QGroupBox("Контейнер")
        select_layout = QVBoxLayout(select_group)
        self.container_combo = QComboBox()
        self.container_combo.currentIndexChanged.connect(self._use_selected_container)
        self.container_path_edit = QLineEdit()
        self.container_path_edit.textChanged.connect(self._clear_loaded_profile)
        browse = QPushButton("Огляд")
        browse.clicked.connect(self._browse_container)
        load = QPushButton("Завантажити профіль")
        load.clicked.connect(self._load_profile)
        row = QHBoxLayout()
        row.addWidget(self.container_path_edit, 1)
        row.addWidget(browse)
        row.addWidget(load)
        select_layout.addWidget(self.container_combo)
        select_layout.addLayout(row)
        root.addWidget(select_group)

        auth_group = QGroupBox("Розблокування")
        auth_form = QFormLayout(auth_group)
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.drive_combo = QComboBox()
        self.drive_combo.addItem("Автоматично", "")
        for code in range(ord("D"), ord("Z") + 1):
            letter = chr(code)
            self.drive_combo.addItem(f"{letter}:", letter)
        auth_form.addRow(_form_label("Пароль:"), self.password_edit)
        auth_form.addRow(_form_label("Літера диска:"), self.drive_combo)

        self.factor_stack = QStackedWidget()
        self.usb_hint = _muted_label("Підключіть зареєстрований USB-пристрій перед монтуванням або перевіркою.")
        self.factor_stack.addWidget(self.usb_hint)
        self.factor_stack.addWidget(self._build_fido_panel())
        self.factor_stack.addWidget(self._build_token_panel())
        auth_form.addRow(_form_label("Другий фактор:"), self.factor_stack)
        root.addWidget(auth_group)

        profile_group = QGroupBox("Публічний MFA-профіль")
        profile_layout = QVBoxLayout(profile_group)
        self.profile_table = QTableWidget(0, 2)
        self.profile_table.setHorizontalHeaderLabels(["Поле", "Значення"])
        self.profile_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.profile_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.profile_table.verticalHeader().setVisible(False)
        self.profile_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.profile_table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        profile_layout.addWidget(self.profile_table)
        root.addWidget(profile_group, 1)

        actions = QHBoxLayout()
        self.verify_button = QPushButton("Перевірити фактор")
        self.verify_button.clicked.connect(self._verify_factor)
        self.mount_button = QPushButton("Змонтувати")
        self.mount_button.setProperty("primary", True)
        self.mount_button.clicked.connect(self._mount_container)
        actions.addStretch(1)
        actions.addWidget(self.verify_button)
        actions.addWidget(self.mount_button)
        root.addLayout(actions)

    def _build_fido_panel(self) -> QWidget:
        panel = QWidget()
        layout = QHBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        self.fido_combo = QComboBox()
        refresh = QPushButton("Оновити ключі")
        refresh.clicked.connect(self.refresh_hardware_keys)
        layout.addWidget(self.fido_combo, 1)
        layout.addWidget(refresh)
        return panel

    def _build_token_panel(self) -> QWidget:
        panel = QWidget()
        layout = QHBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        self.token_path_edit = QLineEdit()
        browse = QPushButton("Огляд")
        browse.clicked.connect(self._browse_token)
        layout.addWidget(self.token_path_edit, 1)
        layout.addWidget(browse)
        return panel

    def refresh_files(self) -> None:
        containers = _list_managed_files(CONTAINERS_DIR, CONTAINER_EXTENSION)
        current = self.container_path_edit.text()
        self.container_combo.blockSignals(True)
        self.container_combo.clear()
        if containers:
            for container_path in containers:
                self.container_combo.addItem(
                    f"{container_path.stem} | {_format_file_size(container_path)}",
                    str(container_path),
                )
            if not current:
                self.container_path_edit.setText(str(containers[0]))
        else:
            self.container_combo.addItem("Контейнери не знайдено", "")
        self.container_combo.blockSignals(False)

    def refresh_hardware_keys(self) -> None:
        self.window.run_operation("Оновлення FIDO2-ключів", self.window.service.list_hardware_keys, self._fill_hardware_keys)

    def _fill_hardware_keys(self, keys: object) -> None:
        self._hardware_keys = list(keys) if isinstance(keys, list) else []
        self.fido_combo.clear()
        if not self._hardware_keys:
            self.fido_combo.addItem("FIDO2-ключі не знайдено", "")
            return
        for key in self._hardware_keys:
            mode = "PRF/hmac-secret" if key.supports_hmac_secret else "підтвердження присутності"
            self.fido_combo.addItem(f"{key.label} | {key.backend} | {mode}", key.selection_id)

    def _use_selected_container(self, *_args: object) -> None:
        path = self.container_combo.currentData()
        if path:
            self.container_path_edit.setText(str(path))

    def _clear_loaded_profile(self, *_args: object) -> None:
        self.profile = None
        self.profile_table.setRowCount(0)

    def _browse_container(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Відкриття контейнера",
            str(CONTAINERS_DIR),
            "Контейнери SAFILE (*.sfc);;Усі файли (*.*)",
        )
        if path:
            self.container_path_edit.setText(path)
            self.profile = None
            self.profile_table.setRowCount(0)

    def _browse_token(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Вибір емулятора токена",
            str(TOKENS_DIR),
            "Емулятор токена (*.json);;Усі файли (*.*)",
        )
        if path:
            self.token_path_edit.setText(path)

    def _load_profile(self) -> None:
        try:
            container_path = _resolve_managed_path(
                self.container_path_edit.text(),
                CONTAINERS_DIR,
                CONTAINER_EXTENSION,
            )
        except Exception as exc:  # noqa: BLE001
            self.window.show_error("Завантаження профілю", safe_error_message(exc))
            return

        def operation() -> tuple[Any, dict[str, str]]:
            profile = self.window.service.load_security_profile(container_path)
            summary = self.window.service.get_public_mfa_profile(container_path)
            return profile, summary

        def success(result: object) -> None:
            profile, summary = result  # type: ignore[misc]
            self.profile = profile
            self._show_profile(summary)
            self._sync_factor_panel()

        self.window.run_operation("Завантаження MFA-профілю", operation, success)

    def _show_profile(self, summary: dict[str, str]) -> None:
        rows = [
            (label, _localize_profile_value(key, summary.get(key, "")))
            for key, label in self.PROFILE_ROWS
            if summary.get(key)
        ]
        self.profile_table.setRowCount(len(rows))
        for row, (label, value) in enumerate(rows):
            self.profile_table.setItem(row, 0, QTableWidgetItem(label))
            self.profile_table.setItem(row, 1, QTableWidgetItem(value))
        self.profile_table.resizeRowsToContents()

    def _sync_factor_panel(self) -> None:
        if self.profile is None:
            self.factor_stack.setCurrentIndex(0)
            return
        if self.profile.factor_mode == VaultService.FACTOR_MODE_USB:
            self.factor_stack.setCurrentIndex(0)
            return
        token_factor = self.profile.token_factor
        if token_factor and token_factor.provider == VaultService.TOKEN_PROVIDER_FIDO2:
            self.factor_stack.setCurrentIndex(1)
            return
        self.factor_stack.setCurrentIndex(2)
        if token_factor and token_factor.emulator_hint_path and not self.token_path_edit.text().strip():
            self.token_path_edit.setText(token_factor.emulator_hint_path)

    def _verify_factor(self) -> None:
        container_path, password, token_path, key_selection = self._auth_inputs(require_password_for_mount=False)
        if container_path is None:
            return

        def operation() -> dict[str, str]:
            return self.window.service.verify_mfa_factor(
                container_path,
                password=password,
                token_store_path=token_path,
                token_device_selection=key_selection,
            )

        def success(result: object) -> None:
            self.window.show_info("MFA підтверджено", "Обраний другий фактор успішно перевірено.")

        self.window.run_operation("Перевірка другого фактора", operation, success)

    def _mount_container(self) -> None:
        container_path, password, token_path, key_selection = self._auth_inputs(require_password_for_mount=True)
        if container_path is None:
            return
        drive_letter = str(self.drive_combo.currentData() or "") or None

        def operation() -> object:
            return self.window.service.mount_secured_volume(
                container_path,
                password or "",
                drive_letter,
                token_path,
                token_device_selection=key_selection,
            )

        def success(result: object) -> None:
            self.password_edit.clear()
            self.window.refresh_local_views()
            mount_point = getattr(result, "mount_point", "обраний диск")
            self.window.show_info("Контейнер змонтовано", f"Змонтовано як {mount_point}")

        self.window.run_operation("Монтування контейнера", operation, success)

    def _auth_inputs(
        self,
        require_password_for_mount: bool,
    ) -> tuple[Path | None, str | None, Path | None, str | None]:
        try:
            container_path = _resolve_managed_path(
                self.container_path_edit.text(),
                CONTAINERS_DIR,
                CONTAINER_EXTENSION,
            )
            if self.profile is None:
                self.profile = self.window.service.load_security_profile(container_path)
                self._sync_factor_panel()

            password = self.password_edit.text()
            if require_password_for_mount and not password:
                raise ValueError("Пароль не може бути порожнім.")

            token_path = None
            key_selection = None
            if self.profile.factor_mode == VaultService.FACTOR_MODE_USB:
                if not password:
                    raise ValueError("Для USB-фактора потрібен пароль.")
            elif self.profile.token_factor and self.profile.token_factor.provider == VaultService.TOKEN_PROVIDER_EMULATOR:
                raw_token_path = self.token_path_edit.text().strip() or self.profile.token_factor.emulator_hint_path
                if not raw_token_path:
                    raise ValueError("Оберіть файл емулятора токена.")
                token_path = _resolve_managed_path(raw_token_path, TOKENS_DIR, TOKEN_EXTENSION)
                if not token_path.exists():
                    raise FileNotFoundError(token_path)
            elif self.profile.token_factor and self.profile.token_factor.provider == VaultService.TOKEN_PROVIDER_FIDO2:
                key_selection = str(self.fido_combo.currentData() or "") or None
            else:
                raise ValueError("MFA-профіль містить непідтримуваний другий фактор.")
            return container_path, password, token_path, key_selection
        except Exception as exc:  # noqa: BLE001
            self.window.show_error("Відкриття контейнера", safe_error_message(exc))
            return None, None, None, None


class SessionsPage(QWidget):
    def __init__(self, window: SafileMainWindow) -> None:
        super().__init__()
        self.window = window
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(12)

        title = QLabel("Активні сесії")
        title.setStyleSheet("font-size: 18pt; font-weight: 700;")
        root.addWidget(title)
        root.addWidget(_muted_label("Переглядайте змонтовані диски, закривайте активні томи та очищуйте застарілі записи."))

        self.mounts_table = _table(["Монтування", "Контейнер", "Розмір", "ID сесії"])
        self.sessions_table = _table(["Стан", "Контейнер", "Деталі", "Відкрито", "Розмір"])

        mounted_group = QGroupBox("Монтування WinFsp")
        mounted_layout = QVBoxLayout(mounted_group)
        mounted_layout.addWidget(self.mounts_table)
        root.addWidget(mounted_group, 1)

        sessions_group = QGroupBox("Блокові сесії")
        sessions_layout = QVBoxLayout(sessions_group)
        sessions_layout.addWidget(self.sessions_table)
        root.addWidget(sessions_group, 1)

        actions = QHBoxLayout()
        refresh = QPushButton("Оновити")
        refresh.clicked.connect(self.refresh)
        cleanup = QPushButton("Очистити застарілі")
        cleanup.clicked.connect(self._cleanup_stale)
        dismount = QPushButton("Відмонтувати вибране")
        dismount.setProperty("primary", True)
        dismount.clicked.connect(self._dismount_selected)
        actions.addStretch(1)
        actions.addWidget(refresh)
        actions.addWidget(cleanup)
        actions.addWidget(dismount)
        root.addLayout(actions)

    def refresh(self) -> None:
        try:
            mounts = self.window.service.list_volume_mounts()
            statuses = self.window.service.inspect_mount_sessions()
        except Exception as exc:  # noqa: BLE001
            self.window.show_error("Сесії", safe_error_message(exc))
            return

        self.mounts_table.setRowCount(len(mounts))
        for row, mount in enumerate(mounts):
            values = [
                mount.mount_point,
                compact_path(mount.container_path),
                format_bytes(mount.logical_size),
                mount.session_id[:12],
            ]
            _set_row(self.mounts_table, row, values, user_data=str(mount.container_path))

        self.sessions_table.setRowCount(len(statuses))
        for row, status in enumerate(statuses):
            record = status.session
            values = [
                _localize_state(status.state),
                compact_path(record.container_path),
                _localize_session_detail(status.detail),
                record.opened_at,
                format_bytes(record.logical_size),
            ]
            _set_row(self.sessions_table, row, values, user_data=record.container_path)
        self.mounts_table.resizeRowsToContents()
        self.sessions_table.resizeRowsToContents()

    def _dismount_selected(self) -> None:
        container_path = _selected_user_data(self.mounts_table) or _selected_user_data(self.sessions_table)
        if not container_path:
            self.window.show_error("Відмонтування", "Спершу оберіть змонтований том або активну блокову сесію.")
            return

        def operation() -> None:
            self.window.service.dismount_secured_volume(Path(str(container_path)))

        def success(_: object) -> None:
            self.window.refresh_local_views()
            self.window.show_info("Відмонтовано", "Зашифрований том закрито.")

        self.window.run_operation("Відмонтування тому", operation, success)

    def _cleanup_stale(self) -> None:
        def operation() -> object:
            return self.window.service.cleanup_stale_mount_sessions()

        def success(result: object) -> None:
            self.window.refresh_local_views()
            report = result
            message = (
                f"Перевірено: {getattr(report, 'scanned_sessions', 0)}\n"
                f"Активних залишено: {getattr(report, 'active_sessions', 0)}\n"
                f"Застарілих видалено: {getattr(report, 'removed_sessions', 0)}"
            )
            errors = getattr(report, "errors", [])
            if errors:
                message += "\n\nПопередження:\n" + "\n".join(str(error) for error in errors[:3])
            self.window.show_info("Очищення завершено", message)

        self.window.run_operation("Очищення застарілих сесій", operation, success)


class TokenPage(QWidget):
    def __init__(self, window: SafileMainWindow) -> None:
        super().__init__()
        self.window = window
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(12)

        title = QLabel("Керування токеном")
        title.setStyleSheet("font-size: 18pt; font-weight: 700;")
        root.addWidget(title)
        root.addWidget(_muted_label("Створюйте токени-емулятори для тестів і перевіряйте доступні апаратні FIDO2-ключі."))

        create_group = QGroupBox("Емулятор токена")
        form = QFormLayout(create_group)
        self.token_path_edit = QLineEdit(str(_next_managed_path(TOKENS_DIR, "demo_token", TOKEN_EXTENSION)))
        browse = QPushButton("Огляд")
        browse.clicked.connect(self._browse_token)
        self.token_label_edit = QLineEdit("DemoToken")
        create = QPushButton("Створити токен")
        create.setProperty("primary", True)
        create.clicked.connect(self._create_token)
        form.addRow(_form_label("Файл:"), _with_button(self.token_path_edit, browse))
        form.addRow(_form_label("Мітка:"), self.token_label_edit)
        form.addRow("", create)
        root.addWidget(create_group)

        self.tokens_table = _table(["Файл токена", "Розмір", "Шлях"])
        tokens_group = QGroupBox("Наявні файли емулятора")
        tokens_layout = QVBoxLayout(tokens_group)
        tokens_layout.addWidget(self.tokens_table)
        root.addWidget(tokens_group, 1)

        self.keys_table = _table(["Мітка", "Механізм", "Режим секрету", "AAGUID"])
        keys_group = QGroupBox("Апаратні FIDO2-ключі")
        keys_layout = QVBoxLayout(keys_group)
        keys_layout.addWidget(self.keys_table)
        root.addWidget(keys_group, 1)

        actions = QHBoxLayout()
        refresh_tokens = QPushButton("Оновити токени")
        refresh_tokens.clicked.connect(self.refresh_tokens)
        refresh_keys = QPushButton("Оновити ключі")
        refresh_keys.clicked.connect(self.refresh_hardware_keys)
        actions.addStretch(1)
        actions.addWidget(refresh_tokens)
        actions.addWidget(refresh_keys)
        root.addLayout(actions)

    def refresh_tokens(self) -> None:
        tokens = _list_managed_files(TOKENS_DIR, TOKEN_EXTENSION)
        self.tokens_table.setRowCount(len(tokens))
        for row, token_path in enumerate(tokens):
            _set_row(
                self.tokens_table,
                row,
                [token_path.stem, _format_file_size(token_path), compact_path(token_path)],
                user_data=str(token_path),
            )
        self.tokens_table.resizeRowsToContents()

    def refresh_hardware_keys(self) -> None:
        self.window.run_operation("Оновлення FIDO2-ключів", self.window.service.list_hardware_keys, self._fill_keys)

    def _fill_keys(self, keys: object) -> None:
        key_list = list(keys) if isinstance(keys, list) else []
        self.keys_table.setRowCount(len(key_list))
        for row, key in enumerate(key_list):
            mode = "PRF/hmac-secret" if key.supports_hmac_secret else "підтвердження присутності"
            _set_row(
                self.keys_table,
                row,
                [key.label, key.backend, mode, key.aaguid or ""],
                user_data=key.selection_id,
            )
        self.keys_table.resizeRowsToContents()

    def _browse_token(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Створення емулятора токена",
            str(TOKENS_DIR / "demo_token.json"),
            "Емулятор токена (*.json);;Усі файли (*.*)",
        )
        if path:
            self.token_path_edit.setText(path)

    def _create_token(self) -> None:
        try:
            token_path = _resolve_managed_path(self.token_path_edit.text(), TOKENS_DIR, TOKEN_EXTENSION)
            label = self.token_label_edit.text().strip() or "DemoToken"
            if token_path.exists():
                raise ValueError("Файл емулятора токена з такою назвою вже існує.")
        except Exception as exc:  # noqa: BLE001
            self.window.show_error("Створення токена", safe_error_message(exc))
            return

        def operation() -> dict[str, str]:
            return self.window.service.create_token_emulator(token_path, label)

        def success(result: object) -> None:
            self.token_path_edit.setText(str(_next_managed_path(TOKENS_DIR, "demo_token", TOKEN_EXTENSION)))
            self.window.refresh_local_views()
            payload = result if isinstance(result, dict) else {}
            device_id = payload.get("device_id", "")
            suffix = f"\nID токена: {device_id}" if device_id else ""
            self.window.show_info("Токен створено", f"Створено:\n{token_path}{suffix}")

        self.window.run_operation("Створення емулятора токена", operation, success)


class UsbPage(QWidget):
    def __init__(self, window: SafileMainWindow) -> None:
        super().__init__()
        self.window = window
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(12)

        title = QLabel("USB-фактори")
        title.setStyleSheet("font-size: 18pt; font-weight: 700;")
        root.addWidget(title)
        root.addWidget(_muted_label("Підключені знімні накопичувачі, які можна використати як другий фактор."))

        self.devices_table = _table(["Диск", "Мітка", "Модель", "Вільно", "Розмір"])
        root.addWidget(self.devices_table, 1)

        actions = QHBoxLayout()
        refresh = QPushButton("Оновити USB")
        refresh.setProperty("primary", True)
        refresh.clicked.connect(self.refresh_devices)
        actions.addStretch(1)
        actions.addWidget(refresh)
        root.addLayout(actions)

    def refresh_devices(self) -> None:
        self.window.run_operation("Оновлення USB-пристроїв", self.window.service.list_usb_devices, self._fill_devices)

    def _fill_devices(self, devices: object) -> None:
        device_list = list(devices) if isinstance(devices, list) else []
        self.devices_table.setRowCount(len(device_list))
        for row, device in enumerate(device_list):
            values = [
                f"{device.drive_letter}:\\",
                device.volume_label or "Без назви",
                device.disk_model or "Невідома модель",
                format_bytes(device.free_space),
                format_bytes(device.size),
            ]
            _set_row(self.devices_table, row, values, user_data=device.hardware_id)
        self.devices_table.resizeRowsToContents()


def run_gui(argv: list[str] | None = None) -> int:
    app = QApplication(argv or sys.argv)
    app.setApplicationName("SAFILE Захищене сховище")

    try:
        service = VaultService()
    except Exception as exc:  # noqa: BLE001 - fatal startup error shown without traceback.
        QMessageBox.critical(None, "SAFILE Захищене сховище", safe_error_message(exc))
        return 1

    window = SafileMainWindow(service)
    window.show()
    return app.exec()


def _with_button(widget: QWidget, button: QPushButton) -> QWidget:
    frame = QFrame()
    layout = QHBoxLayout(frame)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(8)
    layout.addWidget(widget, 1)
    layout.addWidget(button)
    return frame


def _muted_label(text: str) -> QLabel:
    label = QLabel(text)
    label.setProperty("muted", True)
    label.setWordWrap(True)
    return label


def _form_label(text: str) -> QLabel:
    label = QLabel(text)
    label.setProperty("formLabel", True)
    label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
    return label


def _format_size_step(value_mb: int) -> str:
    if value_mb >= 1024:
        return f"{value_mb // 1024} ГБ"
    return f"{value_mb} МБ"


def _localize_profile_value(key: str, value: str) -> str:
    if key == "factor_mode":
        return {
            "USB storage device": "USB-накопичувач",
            "hardware token": "апаратний токен",
            "unknown factor": "невідомий фактор",
        }.get(value, value)
    if key == "active_session":
        return {
            "none": "немає",
            "block session": "блокова сесія",
        }.get(value, value)
    if key == "token_provider":
        return {
            "emulator": "емулятор",
            "fido2": "FIDO2",
        }.get(value, value)
    return value


def _localize_state(value: str) -> str:
    return {
        "active": "активна",
        "stale": "застаріла",
    }.get(value, value)


def _localize_session_detail(value: str) -> str:
    return {
        "Session owner process is running.": "Процес-власник сесії працює.",
    }.get(value, value)


def _theme_stylesheet(mode: str) -> str:
    if mode == "dark":
        colors = {
            "window": "#15191f",
            "panel": "#1d232b",
            "panel_alt": "#242b35",
            "panel_soft": "#202732",
            "text": "#e6edf5",
            "muted": "#aab6c5",
            "border": "#354150",
            "field": "#11161c",
            "field_border": "#455367",
            "hover": "#2e3a49",
            "primary": "#3f7edb",
            "primary_hover": "#326fc7",
            "selection": "#25476f",
            "form_label": "#2a3340",
            "form_label_text": "#f1f5f9",
            "arrow": "#d7e1ee",
            "danger": "#f87171",
            "success": "#4ade80",
        }
    else:
        colors = {
            "window": "#f4f6f9",
            "panel": "#ffffff",
            "panel_alt": "#edf1f6",
            "panel_soft": "#f7f9fc",
            "text": "#17202c",
            "muted": "#506174",
            "border": "#cfd7e3",
            "field": "#ffffff",
            "field_border": "#b9c6d6",
            "hover": "#eef4ff",
            "primary": "#2457a6",
            "primary_hover": "#1f4d94",
            "selection": "#dbeafe",
            "form_label": "#dce5f0",
            "form_label_text": "#132033",
            "arrow": "#334155",
            "danger": "#b91c1c",
            "success": "#15803d",
        }

    return f"""
        QMainWindow, QWidget {{
            background: {colors["window"]};
            color: {colors["text"]};
            font-size: 10.5pt;
        }}
        QFrame#topBar {{
            background: {colors["panel"]};
            border-bottom: 1px solid {colors["border"]};
        }}
        QLabel#appTitle {{
            font-size: 13pt;
            font-weight: 700;
            background: transparent;
        }}
        QTabWidget::pane {{
            border: 1px solid {colors["border"]};
            background: {colors["panel"]};
        }}
        QTabBar::tab {{
            padding: 9px 18px;
            background: {colors["panel_alt"]};
            border: 1px solid {colors["border"]};
            border-bottom: none;
        }}
        QTabBar::tab:selected {{
            background: {colors["panel"]};
            color: {colors["text"]};
        }}
        QGroupBox {{
            background: {colors["panel"]};
            border: 1px solid {colors["border"]};
            border-radius: 6px;
            margin-top: 12px;
            padding: 14px 12px 10px 12px;
            font-weight: 600;
        }}
        QGroupBox::title {{
            subcontrol-origin: margin;
            left: 10px;
            padding: 0 4px;
            background: {colors["panel"]};
        }}
        QLabel[formLabel="true"] {{
            background: {colors["form_label"]};
            color: {colors["form_label_text"]};
            border-radius: 4px;
            padding: 6px 8px;
            font-weight: 600;
            min-height: 22px;
        }}
        QLineEdit, QComboBox, QSpinBox {{
            min-height: 30px;
            border: 1px solid {colors["field_border"]};
            border-radius: 4px;
            padding: 3px 8px;
            background: {colors["field"]};
            color: {colors["text"]};
        }}
        QComboBox {{
            padding-right: 34px;
        }}
        QComboBox::drop-down {{
            subcontrol-origin: padding;
            subcontrol-position: top right;
            width: 32px;
            border-left: 1px solid {colors["field_border"]};
            border-top-right-radius: 4px;
            border-bottom-right-radius: 4px;
            background: transparent;
        }}
        QComboBox::down-arrow {{
            width: 0;
            height: 0;
            border-left: 5px solid transparent;
            border-right: 5px solid transparent;
            border-top: 6px solid {colors["arrow"]};
            margin-right: 10px;
        }}
        QComboBox QAbstractItemView {{
            background: {colors["panel"]};
            color: {colors["text"]};
            border: 1px solid {colors["border"]};
            selection-background-color: {colors["selection"]};
        }}
        QSlider::groove:horizontal {{
            height: 6px;
            border-radius: 3px;
            background: {colors["border"]};
        }}
        QSlider::sub-page:horizontal {{
            border-radius: 3px;
            background: {colors["primary"]};
        }}
        QSlider::handle:horizontal {{
            width: 18px;
            height: 18px;
            margin: -7px 0;
            border-radius: 9px;
            background: {colors["primary"]};
            border: 2px solid {colors["panel"]};
        }}
        QLabel[valueBadge="true"] {{
            background: {colors["form_label"]};
            color: {colors["form_label_text"]};
            border-radius: 4px;
            padding: 5px 8px;
            font-weight: 700;
        }}
        QLabel[sliderTick="true"] {{
            color: {colors["muted"]};
            background: transparent;
            font-size: 8.5pt;
        }}
        QLabel[passwordStrength="weak"] {{
            color: {colors["danger"]};
            background: transparent;
            font-size: 9.5pt;
        }}
        QLabel[passwordStrength="ok"] {{
            color: {colors["success"]};
            background: transparent;
            font-size: 9.5pt;
            font-weight: 600;
        }}
        QPushButton {{
            min-height: 30px;
            border: 1px solid {colors["field_border"]};
            border-radius: 4px;
            padding: 4px 12px;
            background: {colors["panel"]};
            color: {colors["text"]};
        }}
        QPushButton:hover {{
            background: {colors["hover"]};
            border-color: {colors["primary"]};
        }}
        QPushButton[primary="true"] {{
            background: {colors["primary"]};
            border-color: {colors["primary"]};
            color: #ffffff;
            font-weight: 600;
        }}
        QPushButton[primary="true"]:hover {{
            background: {colors["primary_hover"]};
        }}
        QPushButton[themeChoice="true"] {{
            min-width: 74px;
            padding: 4px 10px;
            background: {colors["panel_alt"]};
        }}
        QPushButton[themeChoice="true"]:checked {{
            background: {colors["primary"]};
            border-color: {colors["primary"]};
            color: #ffffff;
            font-weight: 600;
        }}
        QTableWidget {{
            background: {colors["panel"]};
            border: 1px solid {colors["border"]};
            gridline-color: {colors["border"]};
            selection-background-color: {colors["selection"]};
            selection-color: {colors["text"]};
        }}
        QHeaderView::section {{
            background: {colors["panel_alt"]};
            border: none;
            border-right: 1px solid {colors["border"]};
            padding: 6px;
            font-weight: 600;
            color: {colors["text"]};
        }}
        QStatusBar {{
            background: {colors["panel"]};
            color: {colors["muted"]};
            border-top: 1px solid {colors["border"]};
        }}
        QProgressBar {{
            border: 1px solid {colors["border"]};
            border-radius: 4px;
            background: {colors["field"]};
        }}
        QProgressBar::chunk {{
            background: {colors["primary"]};
        }}
        QLabel[muted="true"] {{
            color: {colors["muted"]};
            background: transparent;
        }}
    """


def _table(headers: list[str]) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.verticalHeader().setVisible(False)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.horizontalHeader().setStretchLastSection(True)
    for index in range(len(headers) - 1):
        table.horizontalHeader().setSectionResizeMode(index, QHeaderView.ResizeMode.ResizeToContents)
    table.horizontalHeader().setSectionResizeMode(len(headers) - 1, QHeaderView.ResizeMode.Stretch)
    return table


def _set_row(table: QTableWidget, row: int, values: list[str], user_data: str = "") -> None:
    for column, value in enumerate(values):
        item = QTableWidgetItem(value)
        if column == 0 and user_data:
            item.setData(Qt.ItemDataRole.UserRole, user_data)
        table.setItem(row, column, item)


def _selected_user_data(table: QTableWidget) -> str:
    selected = table.selectedItems()
    if not selected:
        return ""
    item = table.item(selected[0].row(), 0)
    return str(item.data(Qt.ItemDataRole.UserRole) or "") if item else ""


def _next_managed_path(directory: Path, stem: str, extension: str) -> Path:
    candidate = directory / f"{stem}{extension}"
    if not candidate.exists():
        return candidate
    for index in range(2, 1000):
        candidate = directory / f"{stem}_{index}{extension}"
        if not candidate.exists():
            return candidate
    return directory / f"{stem}_{os.getpid()}{extension}"
