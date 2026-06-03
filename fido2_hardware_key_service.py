from __future__ import annotations

import base64
import binascii
import getpass
import hashlib
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from auth_metadata import TokenFactorBinding


Fido2PinCallback = Callable[[Any, str | None], str | None]


class Fido2HardwareKeyError(RuntimeError):
    """Виникає коли справжня робота апаратного ключа FIDO2 не справляється."""


class Fido2SecretUnavailableError(Fido2HardwareKeyError):
    """Виникає коли ключ доводить присутність, але не може вивести PRF/hmac-секретне значення."""


@dataclass(frozen=True)
class Fido2HardwareKeyInfo:
    selection_id: str
    label: str
    path: str
    product_name: str
    manufacturer: str
    serial_number: str
    aaguid: str
    versions: tuple[str, ...]
    extensions: tuple[str, ...]
    supports_hmac_secret: bool
    backend: str


class Fido2HardwareKeyService:
    """Реєструє та автентифікує справжні ключі безпеки FIDO2/CTAP2 через PRF/hmac-secret."""

    PROVIDER = "fido2"
    DEFAULT_RP_ID = "safile.local"
    DEFAULT_RP_NAME = "SAFILE Secure Storage"
    DEFAULT_ORIGIN = "https://safile.local"
    USER_VERIFICATION = "discouraged"
    HMAC_SECRET_EXTENSION = "hmac-secret"
    PRF_EXTENSION = "prf"
    SECRET_MODE_PRF = "prf"
    SECRET_MODE_HMAC = "hmac-secret"
    SECRET_MODE_PRESENCE = "presence-only"
    WINDOWS_SELECTION_ID = "windows-webauthn"

    def __init__(
        self,
        rp_id: str = DEFAULT_RP_ID,
        rp_name: str = DEFAULT_RP_NAME,
        origin: str = DEFAULT_ORIGIN,
        pin_callback: Fido2PinCallback | None = None,
    ) -> None:
        self.rp_id = rp_id
        self.rp_name = rp_name
        self.origin = origin
        self._pin_callback = pin_callback

    def set_pin_callback(self, callback: Fido2PinCallback | None) -> None:
        self._pin_callback = callback

    def list_keys(self) -> list[Fido2HardwareKeyInfo]:
        modules = self._load_modules()
        keys: list[Fido2HardwareKeyInfo] = []

        for device in modules["CtapHidDevice"].list_devices():
            try:
                key_info = self._describe_hid_device(device)
                keys.append(key_info)
            finally:
                close = getattr(device, "close", None)
                if callable(close):
                    close()

        windows_client = modules.get("WindowsClient")
        if windows_client is not None and windows_client.is_available():
            keys.append(
                Fido2HardwareKeyInfo(
                    selection_id=self.WINDOWS_SELECTION_ID,
                    label="Запит ключа безпеки Windows WebAuthn",
                    path=self.WINDOWS_SELECTION_ID,
                    product_name="Windows WebAuthn",
                    manufacturer="Microsoft",
                    serial_number="",
                    aaguid="",
                    versions=("WebAuthn",),
                    extensions=(self.PRF_EXTENSION, self.HMAC_SECRET_EXTENSION),
                    supports_hmac_secret=True,
                    backend="windows",
                )
            )

        return keys

    def register_key(
        self,
        container_id: str,
        selection_id: str | None = None,
    ) -> tuple[TokenFactorBinding, bytes]:
        client_handle = self._open_client(selection_id)
        try:
            credential_salt = os.urandom(32)
            secret_mode = self._preferred_secret_mode(
                client_handle["backend"],
                client_handle["supports_hmac_secret"],
            )
            user_handle = hashlib.sha256(f"safile:fido2:user:{container_id}".encode("utf-8")).digest()
            server = self._server(client_handle["rp_id"], client_handle["origin"])
            extensions = (
                None
                if secret_mode == self.SECRET_MODE_PRESENCE
                else self._extension_input(credential_salt, secret_mode, for_registration=True)
            )
            create_options, state = server.register_begin(
                {
                    "id": user_handle,
                    "name": f"safile-{container_id[:12]}",
                    "displayName": f"SAFILE контейнер {container_id[:12]}",
                },
                user_verification=self.USER_VERIFICATION,
                authenticator_attachment="cross-platform",
                extensions=extensions,
            )

            print("Торкніться апаратного FIDO2-ключа, щоб зареєструвати його для цього контейнера.", flush=True)
            try:
                result = client_handle["client"].make_credential(create_options.public_key)
            except Exception as exc:
                raise Fido2HardwareKeyError(self._operation_error("register", secret_mode, exc)) from exc
            auth_data = server.register_complete(state, result)
            credential_data = auth_data.credential_data
            if credential_data is None:
                raise Fido2HardwareKeyError("Реєстрація FIDO2 не повернула credential data.")

            presence_secret_b64 = ""
            # Якщо ключ не віддає PRF/hmac-secret, лишаємо безпечний fallback на перевірку фізичної присутності.
            if secret_mode == self.SECRET_MODE_PRESENCE:
                token_secret, presence_secret_b64 = self._new_presence_secret()
            else:
                token_secret = self._extract_secret(result, secret_mode)
                if token_secret is None:
                    self._close_client_handle(client_handle)
                    client_handle["device"] = None
                    try:
                        token_secret, secret_mode = self._authenticate_with_fallback(
                            credential_data=credential_data,
                            credential_salt=credential_salt,
                            selection_id=client_handle["selection_id"],
                            rp_id=client_handle["rp_id"],
                            origin=client_handle["origin"],
                            preferred_mode=secret_mode,
                        )
                    except Fido2SecretUnavailableError:
                        token_secret, presence_secret_b64 = self._new_presence_secret()
                        secret_mode = self.SECRET_MODE_PRESENCE
                    except Fido2HardwareKeyError as exc:
                        self._authenticate_presence(
                            credential_data,
                            client_handle["selection_id"],
                            client_handle["rp_id"],
                            client_handle["origin"],
                        )
                        token_secret, presence_secret_b64 = self._new_presence_secret()
                        secret_mode = self.SECRET_MODE_PRESENCE

            credential_id = credential_data.credential_id
            device_id = "fido2:" + hashlib.sha256(credential_id).hexdigest()[:32]
            public_key_b64 = self._encode_public_key(credential_data.public_key)
            credential_data_b64 = base64.b64encode(bytes(credential_data)).decode("ascii")
            credential_id_b64 = base64.b64encode(credential_id).decode("ascii")

            binding = TokenFactorBinding(
                provider=self.PROVIDER,
                device_id=device_id,
                device_label=client_handle["label"],
                public_key_b64=public_key_b64,
                derived_secret_digest=hashlib.sha256(token_secret).hexdigest(),
                emulator_hint_path="",
                credential_id_b64=credential_id_b64,
                credential_data_b64=credential_data_b64,
                rp_id=client_handle["rp_id"],
                origin=client_handle["origin"],
                hmac_salt_b64=base64.b64encode(credential_salt).decode("ascii"),
                hmac_secret_mode=secret_mode,
                presence_secret_b64=presence_secret_b64,
                aaguid=str(credential_data.aaguid),
                user_handle_b64=base64.b64encode(user_handle).decode("ascii"),
            )
            return binding, token_secret
        finally:
            self._close_client_handle(client_handle)

    def authenticate_key(
        self,
        binding: TokenFactorBinding,
        selection_id: str | None = None,
    ) -> bytes:
        self._require_fido2_binding(binding)
        credential_data = self._decode_credential_data(binding)
        requested_mode = binding.hmac_secret_mode or self.SECRET_MODE_PRF
        if requested_mode == self.SECRET_MODE_PRESENCE:
            return self._authenticate_presence_secret(binding, credential_data, selection_id)

        credential_salt = self._decode_required_b64(binding.hmac_salt_b64, "hmac_salt_b64")
        if len(credential_salt) != 32:
            raise Fido2HardwareKeyError("FIDO2 hmac_salt_b64 має декодуватися рівно у 32 байти.")

        modes = [requested_mode]
        if not binding.hmac_secret_mode:
            modes.append(self.SECRET_MODE_HMAC)

        last_error: Exception | None = None
        for mode in dict.fromkeys(modes):
            try:
                token_secret = self._authenticate_credential(
                    credential_data,
                    credential_salt,
                    selection_id,
                    binding.rp_id or self.rp_id,
                    binding.origin or self.origin,
                    mode,
                )
            except Fido2HardwareKeyError as exc:
                last_error = exc
                continue

            if hashlib.sha256(token_secret).hexdigest() == binding.derived_secret_digest:
                return token_secret
            last_error = Fido2HardwareKeyError(
                "FIDO2-ключ повернув інший апаратний секрет для цього контейнера. "
                "Використайте той самий ключ, який було зареєстровано під час створення тому."
            )

        if last_error is not None:
            raise last_error
        raise Fido2HardwareKeyError("Автентифікація апаратного FIDO2-ключа не вдалася.")

    def is_hardware_key_present(
        self,
        binding: TokenFactorBinding | None = None,
        selection_id: str | None = None,
    ) -> bool:
        try:
            keys = self.list_keys()
        except Fido2HardwareKeyError:
            return False

        if selection_id:
            return any(key.selection_id == selection_id for key in keys)

        if binding is not None and binding.aaguid:
            return any(key.aaguid == binding.aaguid or key.backend == "windows" for key in keys)

        return bool(keys)

    def _authenticate_credential(
        self,
        credential_data: Any,
        credential_salt: bytes,
        selection_id: str | None,
        rp_id: str,
        origin: str,
        secret_mode: str,
    ) -> bytes:
        client_handle = self._open_client(selection_id, rp_id=rp_id, origin=origin)
        try:
            server = self._server(rp_id, origin)
            request_options, state = server.authenticate_begin(
                [credential_data],
                user_verification=self.USER_VERIFICATION,
                extensions=self._extension_input(credential_salt, secret_mode, for_registration=False),
            )

            print("Торкніться апаратного FIDO2-ключа, щоб розблокувати цей контейнер.", flush=True)
            try:
                assertions = client_handle["client"].get_assertion(request_options.public_key)
            except Exception as exc:
                raise Fido2HardwareKeyError(self._operation_error("unlock", secret_mode, exc)) from exc
            result = assertions.get_response(0)
            server.authenticate_complete(state, [credential_data], result)

            token_secret = self._extract_secret(result, secret_mode)
            if token_secret is None:
                raise Fido2SecretUnavailableError(
                    f"FIDO2-ключ не повернув результат {secret_mode}. "
                    "Переконайтеся, що credential було створено з увімкненим hmac-secret."
                )
            return token_secret
        finally:
            self._close_client_handle(client_handle)

    def _authenticate_with_fallback(
        self,
        credential_data: Any,
        credential_salt: bytes,
        selection_id: str | None,
        rp_id: str,
        origin: str,
        preferred_mode: str,
    ) -> tuple[bytes, str]:
        modes = [preferred_mode]
        if preferred_mode == self.SECRET_MODE_PRF:
            modes.append(self.SECRET_MODE_HMAC)
        errors: list[tuple[str, Exception]] = []
        secret_unavailable = False
        for mode in dict.fromkeys(modes):
            try:
                return (
                    self._authenticate_credential(
                        credential_data,
                        credential_salt,
                        selection_id,
                        rp_id,
                        origin,
                        mode,
                    ),
                    mode,
                )
            except Fido2SecretUnavailableError as exc:
                secret_unavailable = True
                errors.append((mode, exc))
            except Fido2HardwareKeyError as exc:
                errors.append((mode, exc))
        message = self._fallback_error(errors)
        if secret_unavailable:
            raise Fido2SecretUnavailableError(message)
        raise Fido2HardwareKeyError(message)

    def _authenticate_presence_secret(
        self,
        binding: TokenFactorBinding,
        credential_data: Any,
        selection_id: str | None,
    ) -> bytes:
        token_secret = self._decode_presence_secret(binding)
        self._authenticate_presence(
            credential_data,
            selection_id,
            binding.rp_id or self.rp_id,
            binding.origin or self.origin,
        )
        if hashlib.sha256(token_secret).hexdigest() != binding.derived_secret_digest:
            raise Fido2HardwareKeyError("Збережений FIDO2 presence secret не відповідає MFA-метаданим.")
        return token_secret

    def _authenticate_presence(
        self,
        credential_data: Any,
        selection_id: str | None,
        rp_id: str,
        origin: str,
    ) -> None:
        client_handle = self._open_client(selection_id, rp_id=rp_id, origin=origin)
        try:
            server = self._server(rp_id, origin)
            request_options, state = server.authenticate_begin(
                [credential_data],
                user_verification=self.USER_VERIFICATION,
            )

            print("Торкніться апаратного FIDO2-ключа, щоб підтвердити його фізичну присутність.", flush=True)
            assertions = client_handle["client"].get_assertion(request_options.public_key)
            result = assertions.get_response(0)
            server.authenticate_complete(state, [credential_data], result)
        finally:
            self._close_client_handle(client_handle)

    def _server(self, rp_id: str, origin: str) -> Any:
        modules = self._load_modules()

        def verify_origin(candidate_origin: str) -> bool:
            return candidate_origin == origin

        return modules["Fido2Server"](
            {"id": rp_id, "name": self.rp_name},
            attestation="none",
            verify_origin=verify_origin,
        )

    def _open_client(
        self,
        selection_id: str | None = None,
        rp_id: str | None = None,
        origin: str | None = None,
    ) -> dict[str, Any]:
        modules = self._load_modules()
        effective_rp_id = rp_id or self.rp_id
        effective_origin = origin or self.origin

        if selection_id == self.WINDOWS_SELECTION_ID:
            return self._open_windows_client(modules, effective_rp_id, effective_origin)

        devices = list(modules["CtapHidDevice"].list_devices())
        if not devices and selection_id is None:
            windows_client = modules.get("WindowsClient")
            if windows_client is not None and windows_client.is_available():
                return self._open_windows_client(modules, effective_rp_id, effective_origin)

        selected_device = None
        selected_info = None
        try:
            for device in devices:
                info = self._describe_hid_device(device)
                if selection_id is None:
                    if len(devices) == 1:
                        selected_device = device
                        selected_info = info
                        break
                elif info.selection_id == selection_id:
                    selected_device = device
                    selected_info = info
                    break

            if selected_device is None:
                for device in devices:
                    close = getattr(device, "close", None)
                    if callable(close):
                        close()
                if selection_id is None and len(devices) > 1:
                    raise Fido2HardwareKeyError(
                        "Підключено кілька апаратних FIDO2-ключів. Оберіть потрібний ключ явно."
                    )
                raise Fido2HardwareKeyError("Не знайдено відповідного апаратного FIDO2-ключа.")

            client = self._make_client(modules, selected_device, effective_origin)
            info = getattr(client, "info", None)
            extensions = tuple(str(item) for item in getattr(info, "extensions", ()) or ())
            supports_hmac_secret = self.HMAC_SECRET_EXTENSION in extensions or self.PRF_EXTENSION in extensions
            return {
                "client": client,
                "device": selected_device,
                "selection_id": selected_info.selection_id,
                "label": selected_info.label,
                "backend": selected_info.backend,
                "rp_id": effective_rp_id,
                "origin": effective_origin,
                "supports_hmac_secret": supports_hmac_secret,
            }
        except Exception:
            for device in devices:
                close = getattr(device, "close", None)
                if callable(close):
                    close()
            raise

    def _open_windows_client(self, modules: dict[str, Any], rp_id: str, origin: str) -> dict[str, Any]:
        windows_client = modules.get("WindowsClient")
        if windows_client is None or not windows_client.is_available():
            raise Fido2HardwareKeyError("Клієнт Windows WebAuthn недоступний у цій системі.")

        collector = self._client_data_collector(modules, origin)
        client = windows_client(collector, allow_hmac_secret=True)
        return {
            "client": client,
            "device": None,
            "selection_id": self.WINDOWS_SELECTION_ID,
            "label": "Запит ключа безпеки Windows WebAuthn",
            "backend": "windows",
            "rp_id": rp_id,
            "origin": origin,
            "supports_hmac_secret": True,
        }

    def _make_client(self, modules: dict[str, Any], device: Any, origin: str) -> Any:
        collector = self._client_data_collector(modules, origin)
        interaction = self._user_interaction(modules)
        extensions = [modules["HmacSecretExtension"](allow_hmac_secret=True)]
        return modules["Fido2Client"](
            device,
            collector,
            user_interaction=interaction,
            extensions=extensions,
        )

    def _client_data_collector(self, modules: dict[str, Any], origin: str) -> Any:
        return modules["DefaultClientDataCollector"](
            origin,
            verify=lambda rp_id, candidate_origin: bool(rp_id and candidate_origin == origin),
        )

    def _user_interaction(self, modules: dict[str, Any]) -> Any:
        base_class = modules["UserInteraction"]
        service = self

        class ConsoleUserInteraction(base_class):
            def prompt_up(self) -> None:
                print("Торкніться FIDO2-ключа, коли він блимає.", flush=True)

            def request_pin(self, permissions: Any, rp_id: str | None) -> str | None:
                return service._request_pin(permissions, rp_id)

            def request_uv(self, permissions: Any, rp_id: str | None) -> bool:
                del permissions
                prompt_rp = f" для {rp_id}" if rp_id else ""
                print(f"Підтвердіть перевірку користувача на FIDO2-ключі{prompt_rp}.", flush=True)
                return True

        return ConsoleUserInteraction()

    def _request_pin(self, permissions: Any, rp_id: str | None) -> str | None:
        if self._pin_callback is not None:
            return self._pin_callback(permissions, rp_id)
        prompt_rp = f" для {rp_id}" if rp_id else ""
        return getpass.getpass(f"FIDO2 PIN{prompt_rp}: ")

    def _describe_hid_device(self, device: Any) -> Fido2HardwareKeyInfo:
        modules = self._load_modules()
        descriptor = getattr(device, "descriptor", None)
        path = self._read_attr(descriptor, "path") or self._read_attr(device, "path") or repr(device)
        product = (
            self._read_attr(descriptor, "product_name")
            or self._read_attr(descriptor, "product")
            or self._read_attr(device, "product_name")
            or "FIDO2-ключ безпеки"
        )
        manufacturer = (
            self._read_attr(descriptor, "manufacturer_string")
            or self._read_attr(descriptor, "manufacturer")
            or self._read_attr(device, "manufacturer")
            or ""
        )
        serial = (
            self._read_attr(descriptor, "serial_number")
            or self._read_attr(device, "serial_number")
            or ""
        )
        selection_id = hashlib.sha256(path.encode("utf-8", errors="replace")).hexdigest()[:16]

        client = self._make_client(modules, device, self.origin)
        info = getattr(client, "info", None)
        versions = tuple(str(item) for item in getattr(info, "versions", ()) or ())
        extensions = tuple(str(item) for item in getattr(info, "extensions", ()) or ())
        aaguid_value = getattr(info, "aaguid", "")
        aaguid = str(aaguid_value) if aaguid_value else ""
        supports_hmac_secret = self.HMAC_SECRET_EXTENSION in extensions or self.PRF_EXTENSION in extensions
        label = product if not manufacturer else f"{manufacturer} {product}"
        if aaguid:
            label = f"{label} ({aaguid})"

        return Fido2HardwareKeyInfo(
            selection_id=selection_id,
            label=label,
            path=path,
            product_name=product,
            manufacturer=manufacturer,
            serial_number=serial,
            aaguid=aaguid,
            versions=versions,
            extensions=extensions,
            supports_hmac_secret=supports_hmac_secret,
            backend="hid",
        )

    def _extract_prf_secret(self, response: Any) -> bytes | None:
        extension_results = getattr(response, "client_extension_results", None)
        if extension_results is None:
            return None

        prf = getattr(extension_results, "prf", None)
        if prf is None and hasattr(extension_results, "get"):
            prf = extension_results.get("prf")
        if prf is None:
            return None

        results = self._get_member(prf, "results")
        if results is None:
            return None

        first = self._get_member(results, "first")
        if first is None:
            return None
        if isinstance(first, str):
            first = self._decode_websafe_b64(first)
        if len(first) != 32:
            raise Fido2HardwareKeyError("Результат FIDO2 PRF має бути рівно 32 байти.")
        return bytes(first)

    def _extract_hmac_secret(self, response: Any) -> bytes | None:
        extension_results = getattr(response, "client_extension_results", None)
        if extension_results is None:
            return None

        hmac_result = getattr(extension_results, "hmac_get_secret", None)
        if hmac_result is None:
            hmac_result = getattr(extension_results, "hmacGetSecret", None)
        if hmac_result is None and hasattr(extension_results, "get"):
            hmac_result = extension_results.get("hmacGetSecret")
        if hmac_result is None:
            return None

        output1 = self._get_member(hmac_result, "output1")
        if output1 is None:
            return None
        if isinstance(output1, str):
            output1 = self._decode_websafe_b64(output1)
        if len(output1) != 32:
            raise Fido2HardwareKeyError("Результат FIDO2 hmac-secret має бути рівно 32 байти.")
        return bytes(output1)

    def _extract_secret(self, response: Any, secret_mode: str) -> bytes | None:
        if secret_mode == self.SECRET_MODE_PRF:
            return self._extract_prf_secret(response)
        if secret_mode == self.SECRET_MODE_HMAC:
            return self._extract_hmac_secret(response)
        raise Fido2HardwareKeyError(f"Непідтримуваний режим FIDO2 hmac-secret: {secret_mode}")

    def _preferred_secret_mode(self, backend: str, supports_hmac_secret: bool = True) -> str:
        if not supports_hmac_secret:
            return self.SECRET_MODE_PRESENCE
        if backend == "windows":
            return self.SECRET_MODE_PRF
        return self.SECRET_MODE_HMAC

    def _extension_input(self, salt: bytes, secret_mode: str, for_registration: bool) -> dict[str, object]:
        if len(salt) != 32:
            raise ValueError("FIDO2 hmac-secret salt має бути рівно 32 байти.")
        if secret_mode == self.SECRET_MODE_PRF:
            return {"prf": {"eval": {"first": salt}}}
        if secret_mode == self.SECRET_MODE_HMAC:
            payload: dict[str, object] = {"hmacGetSecret": {"salt1": salt}}
            if for_registration:
                payload["hmacCreateSecret"] = True
            return payload
        raise Fido2HardwareKeyError(f"Непідтримуваний режим FIDO2 hmac-secret: {secret_mode}")

    def _new_presence_secret(self) -> tuple[bytes, str]:
        token_secret = os.urandom(32)
        return token_secret, base64.b64encode(token_secret).decode("ascii")

    def _decode_presence_secret(self, binding: TokenFactorBinding) -> bytes:
        token_secret = self._decode_required_b64(binding.presence_secret_b64, "presence_secret_b64")
        if len(token_secret) != 32:
            raise Fido2HardwareKeyError("FIDO2 presence_secret_b64 має декодуватися рівно у 32 байти.")
        return token_secret

    def _operation_error(self, action: str, secret_mode: str, exc: Exception) -> str:
        detail = str(exc).strip() or exc.__class__.__name__
        action_label = {"register": "реєстрація", "unlock": "розблокування"}.get(action, action)
        return f"Операція FIDO2-ключа '{action_label}' не вдалася в режимі {secret_mode}: {detail}"

    def _fallback_error(self, errors: list[tuple[str, Exception]]) -> str:
        if not errors:
            return "FIDO2-ключ не повернув придатний апаратний секрет."
        details = "; ".join(f"{mode}: {error}" for mode, error in errors)
        return f"FIDO2-ключ не повернув придатний результат PRF/hmac-secret ({details})."

    def _encode_public_key(self, public_key: Any) -> str:
        modules = self._load_modules()
        return base64.b64encode(modules["cbor"].encode(public_key)).decode("ascii")

    def _decode_credential_data(self, binding: TokenFactorBinding) -> Any:
        modules = self._load_modules()
        raw_credential = self._decode_required_b64(binding.credential_data_b64, "credential_data_b64")
        try:
            return modules["AttestedCredentialData"](raw_credential)
        except Exception as exc:
            raise Fido2HardwareKeyError("Збережене FIDO2 credential_data_b64 є некоректним.") from exc

    def _require_fido2_binding(self, binding: TokenFactorBinding) -> None:
        if binding.provider != self.PROVIDER:
            raise Fido2HardwareKeyError(f"Непідтримуваний провайдер FIDO2 binding: {binding.provider}")
        required_fields = ["credential_data_b64", "derived_secret_digest"]
        if binding.hmac_secret_mode == self.SECRET_MODE_PRESENCE:
            required_fields.append("presence_secret_b64")
        else:
            required_fields.append("hmac_salt_b64")
        for field_name in required_fields:
            if not getattr(binding, field_name).strip():
                raise Fido2HardwareKeyError(f"У FIDO2-метаданих відсутнє поле '{field_name}'.")

    def _decode_required_b64(self, value: str, field_name: str) -> bytes:
        try:
            return base64.b64decode(value, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise Fido2HardwareKeyError(f"Поле FIDO2-метаданих '{field_name}' не є коректним Base64.") from exc

    def _decode_websafe_b64(self, value: str) -> bytes:
        padded = value + "=" * (-len(value) % 4)
        try:
            return base64.urlsafe_b64decode(padded.encode("ascii"))
        except (ValueError, binascii.Error) as exc:
            raise Fido2HardwareKeyError("Вихід FIDO2 extension не є коректним Base64URL.") from exc

    def _get_member(self, value: Any, name: str) -> Any:
        if hasattr(value, name):
            return getattr(value, name)
        if isinstance(value, dict):
            return value.get(name)
        if hasattr(value, "get"):
            return value.get(name)
        return None

    def _read_attr(self, value: Any, name: str) -> str:
        if value is None:
            return ""
        attr = getattr(value, name, "")
        if isinstance(attr, bytes):
            try:
                return attr.decode("utf-8", errors="replace")
            except Exception:
                return repr(attr)
        return str(attr) if attr else ""

    def _close_client_handle(self, client_handle: dict[str, Any]) -> None:
        device = client_handle.get("device")
        close = getattr(device, "close", None)
        if callable(close):
            close()

    def _load_modules(self) -> dict[str, Any]:
        try:
            from fido2 import cbor
            from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction
            from fido2.ctap2.extensions import HmacSecretExtension
            from fido2.hid import CtapHidDevice
            from fido2.server import Fido2Server
            from fido2.webauthn import AttestedCredentialData
        except ImportError as exc:
            raise Fido2HardwareKeyError(
                "Підтримка реального апаратного FIDO2-ключа потребує пакета 'fido2'. "
                "Встановіть залежності командою: py -m pip install -r requirements.txt"
            ) from exc

        windows_client = None
        if sys.platform == "win32":
            try:
                from fido2.client.windows import WindowsClient

                windows_client = WindowsClient
            except ImportError:
                windows_client = None

        return {
            "AttestedCredentialData": AttestedCredentialData,
            "CtapHidDevice": CtapHidDevice,
            "DefaultClientDataCollector": DefaultClientDataCollector,
            "Fido2Client": Fido2Client,
            "Fido2Server": Fido2Server,
            "HmacSecretExtension": HmacSecretExtension,
            "UserInteraction": UserInteraction,
            "WindowsClient": windows_client,
            "cbor": cbor,
        }
