from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from auth_metadata import TokenFactorBinding
from fido2_hardware_key_service import Fido2HardwareKeyError, Fido2HardwareKeyInfo, Fido2HardwareKeyService
from token_emulator import TokenEmulatorError, verify_signature


class HardwareTokenError(RuntimeError):
    """Виникає коли фактор апаратно-токена виходить з ладу."""


class HardwareTokenService:
    """Працює з окремим апаратним емулятором токенів і перевіряє сигнатури токенів."""

    PROVIDER_EMULATOR = "emulator"
    PROVIDER_FIDO2 = Fido2HardwareKeyService.PROVIDER

    def __init__(self, fido2_service: Fido2HardwareKeyService | None = None) -> None:
        self.emulator_script = Path(__file__).resolve().parent / "token_emulator.py"
        self.fido2_service = fido2_service or Fido2HardwareKeyService()

    def create_emulator(self, store_path: Path, label: str) -> dict[str, str]:
        return self._call_emulator("create", "--store", str(store_path), "--label", label)

    def list_hardware_keys(self) -> list[Fido2HardwareKeyInfo]:
        try:
            return self.fido2_service.list_keys()
        except Fido2HardwareKeyError as exc:
            raise HardwareTokenError(str(exc)) from exc

    def register_hardware_key(
        self,
        container_id: str,
        selection_id: str | None = None,
    ) -> tuple[TokenFactorBinding, bytes]:
        try:
            return self.fido2_service.register_key(container_id, selection_id)
        except Fido2HardwareKeyError as exc:
            raise HardwareTokenError(str(exc)) from exc

    def register_emulator(self, container_id: str, store_path: Path) -> tuple[TokenFactorBinding, bytes]:
        info = self._call_emulator("info", "--store", str(store_path))
        device_id = self._require_field(info, "device_id")
        public_key_b64 = self._require_field(info, "public_key_b64")
        token_secret = self._authenticate_emulator(container_id, store_path, public_key_b64, device_id)

        binding = TokenFactorBinding(
            provider=self.PROVIDER_EMULATOR,
            device_id=device_id,
            device_label=info.get("label", "Емулятор токена"),
            public_key_b64=public_key_b64,
            derived_secret_digest=hashlib.sha256(token_secret).hexdigest(),
            emulator_hint_path=str(store_path),
        )
        return binding, token_secret

    def authenticate(
        self,
        binding: TokenFactorBinding,
        container_id: str,
        store_path: Path | None = None,
        device_selection: str | None = None,
    ) -> bytes:
        if binding.provider == self.PROVIDER_FIDO2:
            try:
                return self.fido2_service.authenticate_key(binding, device_selection)
            except Fido2HardwareKeyError as exc:
                raise HardwareTokenError(str(exc)) from exc

        if binding.provider != self.PROVIDER_EMULATOR:
            raise HardwareTokenError(f"Непідтримуваний тип токена: {binding.provider}")

        if not binding.device_id.strip():
            raise HardwareTokenError("У MFA-метаданих відсутній ідентифікатор токена.")
        if not binding.public_key_b64.strip():
            raise HardwareTokenError("У MFA-метаданих відсутній публічний ключ токена.")

        if store_path is None and not binding.emulator_hint_path.strip():
            raise HardwareTokenError("Не вказано шлях до файлу емулятора апаратного ключа.")

        emulator_path = store_path or Path(binding.emulator_hint_path)
        token_secret = self._authenticate_emulator(container_id, emulator_path, binding.public_key_b64, binding.device_id)

        if hashlib.sha256(token_secret).hexdigest() != binding.derived_secret_digest:
            raise HardwareTokenError(
                "Емулятор токена має інший factor_secret для цього контейнера. "
                "Оберіть токен, який використовувався під час створення сховища."
            )

        return token_secret

    def is_emulator_present(self, store_path: Path | None) -> bool:
        if store_path is None:
            return False
        try:
            return store_path.exists() and store_path.is_file()
        except OSError:
            return False

    def is_factor_present(
        self,
        binding: TokenFactorBinding,
        store_path: Path | None = None,
        device_selection: str | None = None,
    ) -> bool:
        if binding.provider == self.PROVIDER_EMULATOR:
            effective_path = store_path or Path(binding.emulator_hint_path)
            return self.is_emulator_present(effective_path)
        if binding.provider == self.PROVIDER_FIDO2:
            return self.fido2_service.is_hardware_key_present(binding, device_selection)
        return False

    def _authenticate_emulator(
        self,
        container_id: str,
        store_path: Path,
        public_key_b64: str,
        expected_device_id: str,
    ) -> bytes:
        # Одноразовий challenge не дає повторно використати старий підпис токена.
        challenge = os.urandom(32)
        challenge_b64 = base64.b64encode(challenge).decode("ascii")
        response = self._call_emulator(
            "authenticate",
            "--store",
            str(store_path),
            "--challenge",
            challenge_b64,
            "--container-id",
            container_id,
        )

        device_id = self._require_field(response, "device_id")
        if device_id != expected_device_id:
            raise HardwareTokenError(
                "Підключено не той файл токена-емулятора: device_id не збігається з MFA-профілем контейнера."
            )

        signature_b64 = self._require_field(response, "signature_b64")
        if not self._verify_signature(public_key_b64, challenge, signature_b64):
            raise HardwareTokenError("Підпис challenge від апаратного ключа не пройшов перевірку.")

        try:
            return base64.b64decode(self._require_field(response, "derived_secret_b64"), validate=True)
        except (ValueError, binascii.Error) as exc:
            raise HardwareTokenError("Емулятор токена повернув некоректний формат похідного секрета.") from exc

    def _verify_signature(self, public_key_b64: str, challenge: bytes, signature_b64: str) -> bool:
        try:
            verify_signature(public_key_b64, challenge, signature_b64)
            return True
        except TokenEmulatorError:
            return False

    def _call_emulator(self, *args: str) -> dict[str, str]:
        # Емулятор запускається окремим процесом, щоб основна програма працювала з ним як із зовнішнім пристроєм.
        completed = subprocess.run(
            [sys.executable, str(self.emulator_script), *args],
            capture_output=True,
            text=True,
            check=False,
        )

        output = (completed.stdout or "").strip()
        if completed.returncode != 0:
            if output:
                try:
                    payload = json.loads(output)
                    message = payload.get("error", output)
                except json.JSONDecodeError:
                    message = output
            else:
                message = (completed.stderr or "").strip() or "Емулятор апаратного ключа завершився з помилкою."
            raise HardwareTokenError(str(message))

        try:
            payload = json.loads(output)
        except json.JSONDecodeError as exc:
            raise HardwareTokenError(f"Емулятор токена повернув некоректний JSON: {output}") from exc

        if not isinstance(payload, dict):
            raise HardwareTokenError("Емулятор токена повернув дані у неочікуваному форматі.")

        return {str(key): "" if value is None else str(value) for key, value in payload.items()}

    def _require_field(self, payload: dict[str, str], field_name: str) -> str:
        value = payload.get(field_name, "").strip()
        if not value:
            raise HardwareTokenError(
                f"Емулятор токена не повернув поле '{field_name}'. "
                "Створіть новий файл токена через пункт меню '4'."
            )
        return value
