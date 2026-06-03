from __future__ import annotations

import base64
import hashlib
import threading
import unittest
import uuid
from pathlib import Path

from auth_metadata import ContainerSecurityProfile, TokenFactorBinding, UsbFactorBinding
from fido2_hardware_key_service import Fido2HardwareKeyError, Fido2HardwareKeyService
from hardware_token_service import HardwareTokenError, HardwareTokenService
from token_emulator import TokenEmulatorError, token_info
from usb_factor_service import UsbDevice, UsbFactorError, UsbFactorService
from vault_service import VaultService


RUNTIME_DIR = Path(__file__).resolve().parent / ".runtime"


class FakeMetadataStore:
    def __init__(self, profile: ContainerSecurityProfile) -> None:
        self.profile = profile

    def load_profile(self, container_path: Path) -> ContainerSecurityProfile:
        return self.profile

    def metadata_path_for(self, container_path: Path) -> Path:
        return container_path.with_suffix(container_path.suffix + ".mfa.json")


class FakeBlockSessionManager:
    def __init__(self, sessions: list[object] | None = None) -> None:
        self.sessions = sessions or []

    def list_sessions(self) -> list[object]:
        return self.sessions


class FakeBlockSession:
    def __init__(self, container_path: Path) -> None:
        self.container_path = str(container_path.resolve())


class FakeTokenService:
    def __init__(self) -> None:
        self.last_path: Path | None = None
        self.last_device_selection: str | None = None

    def authenticate(
        self,
        binding: TokenFactorBinding,
        container_id: str,
        store_path: Path | None = None,
        device_selection: str | None = None,
    ) -> bytes:
        del container_id
        if binding.provider == VaultService.TOKEN_PROVIDER_FIDO2:
            if device_selection is None:
                raise HardwareTokenError("FIDO2 device selection is required in this test")
            self.last_device_selection = device_selection
            return b"token-secret"
        if store_path is None:
            raise HardwareTokenError("token path is required in this test")
        self.last_path = store_path
        return b"token-secret"


class FakeFido2Service:
    def __init__(self) -> None:
        self.registered_selection: str | None = None
        self.authenticated_selection: str | None = None

    def list_keys(self) -> list[object]:
        return []

    def register_key(self, container_id: str, selection_id: str | None = None) -> tuple[TokenFactorBinding, bytes]:
        self.registered_selection = selection_id
        return fido2_profile().token_factor, b"token-secret"

    def authenticate_key(self, binding: TokenFactorBinding, selection_id: str | None = None) -> bytes:
        del binding
        self.authenticated_selection = selection_id
        return b"token-secret"

    def is_hardware_key_present(self, binding: TokenFactorBinding, selection_id: str | None = None) -> bool:
        del binding
        return selection_id == "present-key"


def runtime_path(prefix: str, suffix: str = ".sfc") -> Path:
    RUNTIME_DIR.mkdir(exist_ok=True)
    return RUNTIME_DIR / f"{prefix}_{uuid.uuid4().hex}{suffix}"


def token_profile(public_key: bytes = b"public-key") -> ContainerSecurityProfile:
    token_factor = TokenFactorBinding(
        provider="emulator",
        device_id="token-123",
        device_label="DiplomaToken",
        public_key_b64=base64.b64encode(public_key).decode("ascii"),
        derived_secret_digest=hashlib.sha256(b"token-secret").hexdigest(),
        emulator_hint_path=str(runtime_path("token", ".json")),
    )
    return ContainerSecurityProfile.new(
        container_id="container-123",
        factor_mode=VaultService.FACTOR_MODE_TOKEN,
        token_factor=token_factor,
    )


def fido2_profile(public_key: bytes = b"public-key") -> ContainerSecurityProfile:
    token_factor = TokenFactorBinding(
        provider="fido2",
        device_id="fido2-token-123",
        device_label="SecurityKey",
        public_key_b64=base64.b64encode(public_key).decode("ascii"),
        derived_secret_digest=hashlib.sha256(b"token-secret").hexdigest(),
        emulator_hint_path="",
        credential_id_b64=base64.b64encode(b"credential-id").decode("ascii"),
        credential_data_b64=base64.b64encode(b"credential-data").decode("ascii"),
        rp_id="safile.local",
        origin="https://safile.local",
        hmac_salt_b64=base64.b64encode(b"0" * 32).decode("ascii"),
        hmac_secret_mode="prf",
        aaguid="00000000-0000-0000-0000-000000000000",
        user_handle_b64=base64.b64encode(b"user").decode("ascii"),
    )
    return ContainerSecurityProfile.new(
        container_id="container-123",
        factor_mode=VaultService.FACTOR_MODE_TOKEN,
        token_factor=token_factor,
    )


def usb_binding_for(service: UsbFactorService, hardware_id: str) -> UsbFactorBinding:
    return UsbFactorBinding(
        hardware_id_hash=service._hardware_id_hash(hardware_id),
        keyfile_relative_path=".safile\\container.usbkey",
        volume_label_hint="DIPLOMA",
        device_model="USB Disk",
        secret_digest=hashlib.sha256(b"usb-secret").hexdigest(),
    )


def usb_device(root_path: Path, hardware_id: str) -> UsbDevice:
    return UsbDevice(
        drive_letter="U",
        root_path=str(root_path),
        volume_label="DIPLOMA",
        disk_model="USB Disk",
        serial_number=hardware_id,
        pnp_device_id=hardware_id,
        hardware_id=hardware_id,
        size=1024,
        free_space=512,
    )


class MfaFlowTests(unittest.TestCase):
    def test_public_mfa_profile_summarizes_token_without_secret_material(self) -> None:
        container_path = runtime_path("profile")
        profile = token_profile()
        service = VaultService.__new__(VaultService)
        service.metadata_store = FakeMetadataStore(profile)
        service.block_session_manager = FakeBlockSessionManager([FakeBlockSession(container_path)])
        service._mounted_volumes = {}
        service._mounts_lock = threading.RLock()

        summary = service.get_public_mfa_profile(container_path)

        self.assertEqual(summary["factor_mode"], "hardware token")
        self.assertEqual(summary["active_session"], "block session")
        self.assertEqual(summary["token_device_id"], "token-123")
        self.assertEqual(summary["token_public_key_fingerprint"], hashlib.sha256(b"public-key").hexdigest()[:16])
        self.assertNotIn("derived_secret_digest", summary)
        self.assertNotIn("public_key_b64", summary)

    def test_public_mfa_profile_summarizes_fido2_without_secret_material(self) -> None:
        container_path = runtime_path("profile_fido2")
        profile = fido2_profile()
        service = VaultService.__new__(VaultService)
        service.metadata_store = FakeMetadataStore(profile)
        service.block_session_manager = FakeBlockSessionManager([])
        service._mounted_volumes = {}
        service._mounts_lock = threading.RLock()

        summary = service.get_public_mfa_profile(container_path)

        self.assertEqual(summary["token_provider"], "fido2")
        self.assertEqual(summary["token_device_id"], "fido2-token-123")
        self.assertEqual(summary["token_rp_id"], "safile.local")
        self.assertEqual(summary["token_hmac_secret_mode"], "prf")
        self.assertIn("token_credential_fingerprint", summary)
        self.assertNotIn("hmac_salt_b64", summary)
        self.assertNotIn("credential_data_b64", summary)

    def test_verify_token_factor_uses_selected_token_path(self) -> None:
        container_path = runtime_path("verify_token")
        selected_token_path = runtime_path("selected_token", ".json")
        profile = token_profile()
        token_service = FakeTokenService()
        service = VaultService.__new__(VaultService)
        service.metadata_store = FakeMetadataStore(profile)
        service.token_service = token_service

        result = service.verify_mfa_factor(container_path, token_store_path=selected_token_path)

        self.assertEqual(result["status"], "ok")
        self.assertEqual(token_service.last_path, selected_token_path)

    def test_verify_fido2_factor_uses_selected_hardware_key(self) -> None:
        container_path = runtime_path("verify_fido2")
        profile = fido2_profile()
        token_service = FakeTokenService()
        service = VaultService.__new__(VaultService)
        service.metadata_store = FakeMetadataStore(profile)
        service.token_service = token_service

        result = service.verify_mfa_factor(container_path, token_device_selection="key-selection")

        self.assertEqual(result["status"], "ok")
        self.assertEqual(token_service.last_device_selection, "key-selection")

    def test_hardware_token_service_dispatches_fido2_provider(self) -> None:
        fido2_service = FakeFido2Service()
        service = HardwareTokenService(fido2_service=fido2_service)
        binding = fido2_profile().token_factor
        self.assertIsNotNone(binding)

        secret = service.authenticate(binding, "container-123", device_selection="selected-key")

        self.assertEqual(secret, b"token-secret")
        self.assertEqual(fido2_service.authenticated_selection, "selected-key")
        self.assertTrue(service.is_factor_present(binding, device_selection="present-key"))

    def test_fido2_prf_secret_extraction_validates_length(self) -> None:
        service = Fido2HardwareKeyService()
        response = type(
            "Response",
            (),
            {
                "client_extension_results": {
                    "prf": {
                        "results": {
                            "first": base64.urlsafe_b64encode(b"x" * 32).decode("ascii").rstrip("="),
                        }
                    }
                }
            },
        )()

        self.assertEqual(service._extract_prf_secret(response), b"x" * 32)

        bad_response = type(
            "Response",
            (),
            {"client_extension_results": {"prf": {"results": {"first": "eA"}}}},
        )()
        with self.assertRaisesRegex(Fido2HardwareKeyError, "32 bytes"):
            service._extract_prf_secret(bad_response)

    def test_fido2_hid_uses_raw_hmac_secret_extension(self) -> None:
        service = Fido2HardwareKeyService()
        salt = b"s" * 32

        self.assertEqual(service._preferred_secret_mode("hid"), "hmac-secret")
        self.assertEqual(service._preferred_secret_mode("windows"), "prf")
        self.assertEqual(service._preferred_secret_mode("hid", supports_hmac_secret=False), "presence-only")
        self.assertEqual(
            service._extension_input(salt, "hmac-secret", for_registration=True),
            {"hmacGetSecret": {"salt1": salt}, "hmacCreateSecret": True},
        )

        response = type(
            "Response",
            (),
            {
                "client_extension_results": {
                    "hmacGetSecret": {
                        "output1": base64.urlsafe_b64encode(b"h" * 32).decode("ascii").rstrip("="),
                    }
                }
            },
        )()

        self.assertEqual(service._extract_hmac_secret(response), b"h" * 32)

    def test_fido2_presence_mode_accepts_touch_only_keys(self) -> None:
        service = Fido2HardwareKeyService()
        binding = fido2_profile().token_factor
        self.assertIsNotNone(binding)
        binding.hmac_secret_mode = "presence-only"
        binding.hmac_salt_b64 = ""
        binding.presence_secret_b64 = base64.b64encode(b"p" * 32).decode("ascii")
        binding.derived_secret_digest = hashlib.sha256(b"p" * 32).hexdigest()

        service._require_fido2_binding(binding)

        self.assertEqual(service._decode_presence_secret(binding), b"p" * 32)

    def test_usb_factor_reports_missing_registered_device(self) -> None:
        service = UsbFactorService.__new__(UsbFactorService)
        binding = usb_binding_for(service, "EXPECTED-HW")
        service.list_usb_devices = lambda: [usb_device(runtime_path("other_usb", ""), "OTHER-HW")]

        with self.assertRaisesRegex(UsbFactorError, "USB"):
            service.load_registered_secret("password", binding)

    def test_usb_factor_reports_missing_keyfile_on_registered_device(self) -> None:
        service = UsbFactorService.__new__(UsbFactorService)
        binding = usb_binding_for(service, "EXPECTED-HW")
        usb_root = runtime_path("registered_usb", "")
        service.list_usb_devices = lambda: [usb_device(usb_root, "EXPECTED-HW")]

        with self.assertRaisesRegex(UsbFactorError, "keyfile"):
            service.load_registered_secret("password", binding)

    def test_token_info_rejects_damaged_token_file(self) -> None:
        token_path = runtime_path("damaged_token", ".json")
        token_path.write_text("{}", encoding="utf-8")

        with self.assertRaisesRegex(TokenEmulatorError, "device_id"):
            token_info(token_path)


if __name__ == "__main__":
    unittest.main()
