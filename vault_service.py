from __future__ import annotations

import base64
import binascii
import hashlib
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path

from auth_metadata import ContainerSecurityProfile, MetadataError, MetadataStore
from block_store_service import (
    BlockStoreError,
    OnTheFlyCleanupReport,
    OnTheFlySessionManager,
    OnTheFlySessionRecord,
    OnTheFlySessionStatus,
)
from fido2_hardware_key_service import Fido2HardwareKeyInfo
from hardware_token_service import HardwareTokenService
from usb_factor_service import UsbDevice, UsbFactorService
from winfsp_mount_service import WinFspMountedVolume, WinFspMountService


@dataclass
class _SessionGuard:
    stop_event: threading.Event
    thread: threading.Thread


class VaultService:
    """Координує MFA, зашифровані блочні сесії та WinFsp-літерні монтування дисків."""

    FACTOR_MODE_USB = "usb"
    FACTOR_MODE_TOKEN = "token"
    TOKEN_PROVIDER_EMULATOR = HardwareTokenService.PROVIDER_EMULATOR
    TOKEN_PROVIDER_FIDO2 = HardwareTokenService.PROVIDER_FIDO2
    MFA_INPUT_PERSON = b"SAFILE-MFA-v2"
    MFA_INPUT_PREFIX = b"safile-mfa-input-v2"
    FACTOR_WATCH_INTERVAL_SECONDS = 1.0
    FACTOR_MISSING_THRESHOLD = 1

    def __init__(self) -> None:
        self.block_session_manager = OnTheFlySessionManager()
        self.winfsp_mount_service = WinFspMountService()
        self.usb_service = UsbFactorService()
        self.token_service = HardwareTokenService()
        self.metadata_store = MetadataStore()
        self._guards: dict[str, _SessionGuard] = {}
        self._guards_lock = threading.RLock()
        self._mounted_volumes: dict[str, WinFspMountedVolume] = {}
        self._mounts_lock = threading.RLock()

    def list_usb_devices(self) -> list[UsbDevice]:
        return self.usb_service.list_usb_devices()

    def list_hardware_keys(self) -> list[Fido2HardwareKeyInfo]:
        return self.token_service.list_hardware_keys()

    def list_mount_sessions(self) -> list[OnTheFlySessionRecord]:
        return self.block_session_manager.list_sessions()

    def inspect_mount_sessions(self) -> list[OnTheFlySessionStatus]:
        return self.block_session_manager.inspect_sessions()

    def cleanup_stale_mount_sessions(self) -> OnTheFlyCleanupReport:
        return self.block_session_manager.cleanup_stale_sessions()

    def list_volume_mounts(self) -> list[WinFspMountedVolume]:
        with self._mounts_lock:
            return list(self._mounted_volumes.values())

    def create_token_emulator(self, store_path: Path, label: str) -> dict[str, str]:
        return self.token_service.create_emulator(store_path, label)

    def load_security_profile(self, container_path: Path) -> ContainerSecurityProfile:
        return self.metadata_store.load_profile(container_path)

    def get_public_mfa_profile(self, container_path: Path) -> dict[str, str]:
        profile = self.metadata_store.load_profile(container_path)
        mounted_volume = self._find_mounted_volume(container_path)
        block_session = self._find_logical_session(container_path)
        active_session = mounted_volume.mount_point if mounted_volume else ("block session" if block_session else "none")

        summary = {
            "container_path": str(container_path),
            "metadata_path": str(self.metadata_store.metadata_path_for(container_path)),
            "container_id": profile.container_id,
            "created_at": profile.created_at,
            "factor_mode": self.factor_mode_label(profile.factor_mode),
            "active_session": active_session,
        }

        if profile.factor_mode == self.FACTOR_MODE_USB:
            if profile.usb_factor is None:
                raise MetadataError("MFA-метадані не містять прив'язки USB-фактора.")
            summary.update(
                {
                    "usb_volume_label": profile.usb_factor.volume_label_hint or "unnamed",
                    "usb_device_model": profile.usb_factor.device_model or "unknown",
                    "usb_keyfile": profile.usb_factor.keyfile_relative_path,
                    "usb_hardware_fingerprint": profile.usb_factor.hardware_id_hash[:16],
                }
            )
            return summary

        if profile.factor_mode == self.FACTOR_MODE_TOKEN:
            if profile.token_factor is None:
                raise MetadataError("MFA-метадані не містять прив'язки токен-фактора.")
            summary.update(self._public_token_profile(profile.token_factor))
            return summary

        self._validate_factor_mode(profile.factor_mode)
        return summary

    def verify_mfa_factor(
        self,
        container_path: Path,
        password: str | None = None,
        token_store_path: Path | None = None,
        token_device_selection: str | None = None,
    ) -> dict[str, str]:
        profile = self.metadata_store.load_profile(container_path)
        self._validate_factor_mode(profile.factor_mode)

        if profile.factor_mode == self.FACTOR_MODE_USB:
            if profile.usb_factor is None:
                raise MetadataError("MFA-метадані не містять прив'язки USB-фактора.")
            if not password:
                raise ValueError("Для перевірки USB-фактора потрібен пароль.")
            self.usb_service.load_registered_secret(password, profile.usb_factor)
            return {
                "factor_mode": self.factor_mode_label(profile.factor_mode),
                "status": "ok",
                "detail": "USB factor is present and the keyfile was decrypted.",
            }

        if profile.token_factor is None:
            raise MetadataError("MFA-метадані не містять прив'язки токен-фактора.")
        self._authenticate_token_factor(profile, token_store_path, token_device_selection)
        return {
            "factor_mode": self.factor_mode_label(profile.factor_mode),
            "status": "ok",
            "detail": f"Token '{profile.token_factor.device_label}' passed hardware-factor verification.",
        }

    def create_secured_volume(
        self,
        container_path: Path,
        password: str,
        size_mb: int,
        factor_mode: str,
        usb_device: UsbDevice | None = None,
        token_store_path: Path | None = None,
        token_provider: str | None = None,
        token_device_selection: str | None = None,
    ) -> None:
        container_id = uuid.uuid4().hex
        self._validate_factor_mode(factor_mode)

        usb_binding = None
        token_binding = None
        usb_secret = None
        token_secret = None

        if factor_mode == self.FACTOR_MODE_USB:
            if usb_device is None:
                raise ValueError("Для режиму USB потрібно обрати USB-пристрій.")
            usb_binding, usb_secret = self.usb_service.register_factor(container_id, password, usb_device)
        elif factor_mode == self.FACTOR_MODE_TOKEN:
            # Один режим TOKEN підтримує і реальний FIDO2-ключ, і файл емулятора.
            selected_provider = token_provider or (
                self.TOKEN_PROVIDER_EMULATOR if token_store_path is not None else self.TOKEN_PROVIDER_FIDO2
            )
            if selected_provider == self.TOKEN_PROVIDER_EMULATOR:
                if token_store_path is None:
                    raise ValueError("Для режиму емулятора токена потрібен файл токена.")
                token_binding, token_secret = self.token_service.register_emulator(container_id, token_store_path)
            elif selected_provider == self.TOKEN_PROVIDER_FIDO2:
                token_binding, token_secret = self.token_service.register_hardware_key(
                    container_id,
                    token_device_selection,
                )
            else:
                raise ValueError(f"Непідтримуваний провайдер токена: {selected_provider}")

        unlock_secret = self._derive_unlock_secret(password, container_id, usb_secret, token_secret)
        self.block_session_manager.create_container(container_path, unlock_secret, size_mb * 1024 * 1024)

        profile = ContainerSecurityProfile.new(
            container_id=container_id,
            factor_mode=factor_mode,
            usb_factor=usb_binding,
            token_factor=token_binding,
        )
        self.metadata_store.save_profile(container_path, profile)

    def mount_secured_volume(
        self,
        container_path: Path,
        password: str,
        preferred_drive_letter: str | None,
        token_store_path: Path | None = None,
        token_device_selection: str | None = None,
    ) -> WinFspMountedVolume:
        profile = self.metadata_store.load_profile(container_path)
        resolved_container = container_path.resolve()
        session_key = self._session_key(resolved_container)
        with self._mounts_lock:
            if session_key in self._mounted_volumes:
                raise BlockStoreError(f"Цей контейнер вже встановлений: {resolved_container}")

        usb_secret, token_secret, token_reference = self._resolve_factor_secrets(
            profile,
            password,
            token_store_path,
            token_device_selection,
        )
        unlock_secret = self._derive_unlock_secret(password, profile.container_id, usb_secret, token_secret)
        session = self.block_session_manager.open_session(resolved_container, unlock_secret)
        try:
            mounted_volume = self.winfsp_mount_service.mount(
                session,
                preferred_drive_letter=preferred_drive_letter,
                volume_label=resolved_container.stem[:32] or "SAFILE",
            )
        except Exception:
            session.abort()
            raise

        with self._mounts_lock:
            self._mounted_volumes[session_key] = mounted_volume
        self._start_guard(resolved_container, profile, token_reference)
        return mounted_volume

    def dismount_secured_volume(self, container_path: Path) -> None:
        resolved_container = container_path.resolve()
        self._stop_guard(resolved_container)
        self._close_mounted_volume(resolved_container)

    def factor_mode_label(self, factor_mode: str) -> str:
        if factor_mode == self.FACTOR_MODE_USB:
            return "USB storage device"
        if factor_mode == self.FACTOR_MODE_TOKEN:
            return "hardware token"
        return "unknown factor"

    def _public_token_profile(self, token_factor) -> dict[str, str]:
        summary = {
            "token_provider": token_factor.provider,
            "token_label": token_factor.device_label,
            "token_device_id": token_factor.device_id,
            "token_public_key_fingerprint": self._fingerprint_b64(token_factor.public_key_b64),
        }
        if token_factor.provider == self.TOKEN_PROVIDER_EMULATOR:
            summary["token_hint_path"] = token_factor.emulator_hint_path
        elif token_factor.provider == self.TOKEN_PROVIDER_FIDO2:
            summary.update(
                {
                    "token_credential_fingerprint": self._fingerprint_b64(token_factor.credential_id_b64),
                    "token_aaguid": token_factor.aaguid,
                    "token_rp_id": token_factor.rp_id,
                    "token_hmac_secret_mode": token_factor.hmac_secret_mode,
                }
            )
        return summary

    def _authenticate_token_factor(
        self,
        profile: ContainerSecurityProfile,
        token_store_path: Path | None,
        token_device_selection: str | None,
    ) -> tuple[bytes, Path | str | None]:
        if profile.token_factor is None:
            raise MetadataError("MFA-метадані не містять прив'язки токен-фактора.")

        if profile.token_factor.provider == self.TOKEN_PROVIDER_EMULATOR:
            effective_token_path = token_store_path or Path(profile.token_factor.emulator_hint_path)
            return (
                self.token_service.authenticate(profile.token_factor, profile.container_id, effective_token_path),
                effective_token_path,
            )

        if profile.token_factor.provider == self.TOKEN_PROVIDER_FIDO2:
            return (
                self.token_service.authenticate(
                    profile.token_factor,
                    profile.container_id,
                    device_selection=token_device_selection,
                ),
                token_device_selection,
            )

        raise MetadataError(f"Непідтримуваний провайдер токена: {profile.token_factor.provider}")

    def _resolve_factor_secrets(
        self,
        profile: ContainerSecurityProfile,
        password: str,
        token_store_path: Path | None,
        token_device_selection: str | None,
    ) -> tuple[bytes | None, bytes | None, Path | str | None]:
        self._validate_factor_mode(profile.factor_mode)

        if profile.factor_mode == self.FACTOR_MODE_USB:
            if profile.usb_factor is None:
                raise MetadataError("MFA-метадані не містять прив'язки USB-фактора.")
            return self.usb_service.load_registered_secret(password, profile.usb_factor), None, None

        if profile.token_factor is None:
            raise MetadataError("MFA-метадані не містять прив'язки токен-фактора.")
        token_secret, token_reference = self._authenticate_token_factor(
            profile,
            token_store_path,
            token_device_selection,
        )
        return None, token_secret, token_reference

    def _derive_unlock_secret(
        self,
        password: str,
        container_id: str,
        usb_secret: bytes | None = None,
        token_secret: bytes | None = None,
    ) -> str:
        if not password:
            raise ValueError("Пароль не може бути порожнім.")
        if not container_id:
            raise ValueError("ID контейнера не може бути порожнім.")

        factors = [
            (self.FACTOR_MODE_USB.encode("ascii"), usb_secret),
            (self.FACTOR_MODE_TOKEN.encode("ascii"), token_secret),
        ]
        present_factors = [(label, secret) for label, secret in factors if secret is not None]
        if len(present_factors) != 1:
            raise MetadataError("Для формування MFA-матеріалу потрібен рівно один другий фактор.")

        factor_label, factor_secret = present_factors[0]
        mfa_material = b"".join(
            [
                self.MFA_INPUT_PREFIX,
                self._pack_mfa_field(b"container-id", container_id.encode("utf-8")),
                self._pack_mfa_field(b"password", password.encode("utf-8")),
                self._pack_mfa_field(b"factor-mode", factor_label),
                self._pack_mfa_field(b"factor-secret", factor_secret),
            ]
        )
        digest = hashlib.blake2b(mfa_material, digest_size=64, person=self.MFA_INPUT_PERSON).digest()
        return "safile-mfa-v2:" + base64.urlsafe_b64encode(digest).decode("ascii")

    def _pack_mfa_field(self, label: bytes, value: bytes) -> bytes:
        return len(label).to_bytes(2, "big") + label + len(value).to_bytes(4, "big") + value

    def _validate_factor_mode(self, factor_mode: str) -> None:
        if factor_mode not in {self.FACTOR_MODE_USB, self.FACTOR_MODE_TOKEN}:
            raise MetadataError(f"Непідтримуваний режим другого фактора: {factor_mode}")

    def _start_guard(
        self,
        container_path: Path,
        profile: ContainerSecurityProfile,
        token_reference: Path | str | None,
    ) -> None:
        session_key = self._session_key(container_path)
        self._stop_guard(container_path)

        stop_event = threading.Event()
        thread = threading.Thread(
            target=self._guard_session,
            args=(container_path, profile, token_reference, stop_event),
            daemon=True,
            name=f"safile-guard-{container_path.name}",
        )
        with self._guards_lock:
            self._guards[session_key] = _SessionGuard(stop_event=stop_event, thread=thread)
        thread.start()

    def _stop_guard(self, container_path: Path) -> None:
        session_key = self._session_key(container_path)
        with self._guards_lock:
            guard = self._guards.pop(session_key, None)
        if guard is not None:
            guard.stop_event.set()

    def _guard_session(
        self,
        container_path: Path,
        profile: ContainerSecurityProfile,
        token_reference: Path | str | None,
        stop_event: threading.Event,
    ) -> None:
        missing_checks = 0

        while not stop_event.wait(self.FACTOR_WATCH_INTERVAL_SECONDS):
            if not self._is_any_session_active(container_path):
                self._stop_guard(container_path)
                return

            if self._is_factor_present(profile, token_reference):
                missing_checks = 0
                continue

            missing_checks += 1
            if missing_checks < self.FACTOR_MISSING_THRESHOLD:
                continue

            factor_label = self._factor_mode_display_label(profile.factor_mode)
            try:
                self._close_mounted_volume(container_path)
                print(
                    f"\n[Захист] Фактор '{factor_label}' було від'єднано. "
                    "Зашифрований том закрито.",
                    flush=True,
                )
            except Exception as exc:
                print(
                    f"\n[Захист] Фактор '{factor_label}' було від'єднано, "
                    f"але автоматичне закриття не вдалося: {exc}",
                    flush=True,
                )
            finally:
                self._stop_guard(container_path)
            return

    def _factor_mode_display_label(self, factor_mode: str) -> str:
        if factor_mode == self.FACTOR_MODE_USB:
            return "USB-накопичувач"
        if factor_mode == self.FACTOR_MODE_TOKEN:
            return "апаратний токен"
        return "невідомий фактор"

    def _close_mounted_volume(self, container_path: Path) -> None:
        resolved_container = container_path.resolve()
        session_key = self._session_key(resolved_container)
        with self._mounts_lock:
            mounted_volume = self._mounted_volumes.pop(session_key, None)

        first_error: Exception | None = None
        if mounted_volume is not None:
            try:
                self.winfsp_mount_service.unmount(mounted_volume)
            except Exception as exc:
                first_error = exc

        try:
            self.block_session_manager.close_session(resolved_container)
        except Exception as exc:
            if first_error is None:
                first_error = exc

        if first_error is not None:
            raise first_error

    def _is_factor_present(self, profile: ContainerSecurityProfile, token_reference: Path | str | None) -> bool:
        if profile.factor_mode == self.FACTOR_MODE_USB:
            return profile.usb_factor is not None and self.usb_service.is_registered_device_present(profile.usb_factor)

        if profile.token_factor is None:
            return False
        if hasattr(self.token_service, "is_factor_present"):
            if profile.token_factor.provider == self.TOKEN_PROVIDER_EMULATOR:
                effective_path = token_reference if isinstance(token_reference, Path) else None
                return self.token_service.is_factor_present(profile.token_factor, store_path=effective_path)
            device_selection = token_reference if isinstance(token_reference, str) else None
            return self.token_service.is_factor_present(
                profile.token_factor,
                device_selection=device_selection,
            )

        effective_path = token_reference if isinstance(token_reference, Path) else Path(profile.token_factor.emulator_hint_path)
        return self.token_service.is_emulator_present(effective_path)

    def _is_session_still_mounted(self, container_path: Path) -> bool:
        return self._find_mounted_volume(container_path) is not None

    def _is_logical_session_open(self, container_path: Path) -> bool:
        return self._find_logical_session(container_path) is not None

    def _is_any_session_active(self, container_path: Path) -> bool:
        return self._is_session_still_mounted(container_path) or self._is_logical_session_open(container_path)

    def _session_key(self, container_path: Path) -> str:
        return str(container_path.resolve()).casefold()

    def _find_mounted_volume(self, container_path: Path) -> WinFspMountedVolume | None:
        session_key = self._session_key(container_path)
        with self._mounts_lock:
            return self._mounted_volumes.get(session_key)

    def _find_logical_session(self, container_path: Path):
        manager = getattr(self, "block_session_manager", None)
        if manager is None:
            return None
        target = str(container_path.resolve()).casefold()
        for session in manager.list_sessions():
            if session.container_path.casefold() == target:
                return session
        return None

    def _fingerprint_b64(self, value: str) -> str:
        try:
            raw_value = base64.b64decode(value, validate=True)
        except (ValueError, binascii.Error):
            raw_value = value.encode("utf-8")
        return hashlib.sha256(raw_value).hexdigest()[:16]
