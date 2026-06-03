from __future__ import annotations

import unittest
import uuid
from pathlib import Path

from block_store_service import OnTheFlySessionManager
from container_service import ContainerFormatError, EncryptedContainerService

RUNTIME_DIR = Path(__file__).resolve().parent / ".runtime"


class IdentityUnitCrypto:
    def encrypt_xts_unit(
        self,
        plaintext: bytes,
        key: bytes,
        data_unit_number: int,
        data_unit_size: int = 4096,
    ) -> bytes:
        return plaintext

    def decrypt_xts_unit(
        self,
        ciphertext: bytes,
        key: bytes,
        data_unit_number: int,
        data_unit_size: int = 4096,
    ) -> bytes:
        return ciphertext

    def encrypt_xts(self, plaintext: bytes, key: bytes, data_unit_number: int = 0, data_unit_size: int = 4096) -> bytes:
        raise AssertionError("whole-buffer XTS is disabled")

    def decrypt_xts(self, ciphertext: bytes, key: bytes, data_unit_number: int = 0, data_unit_size: int = 4096) -> bytes:
        raise AssertionError("whole-buffer XTS is disabled")


def make_service() -> EncryptedContainerService:
    service = EncryptedContainerService.__new__(EncryptedContainerService)
    service.crypto = IdentityUnitCrypto()
    service.ARGON2_MEMORY_COST_KIB = 1024
    service.ARGON2_TIME_COST = 1
    service.ARGON2_PARALLELISM = 1
    return service


def runtime_path(prefix: str) -> Path:
    return RUNTIME_DIR / f"{prefix}_{uuid.uuid4().hex}.sfc"


class ContainerServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        RUNTIME_DIR.mkdir(exist_ok=True)

    def test_block_container_round_trip_with_backup_header(self) -> None:
        service = make_service()
        container_path = runtime_path("block_round_trip")
        service.create_block_container(container_path, 4096 * 8, "correct horse battery staple")
        manager = OnTheFlySessionManager(service, state_file=runtime_path("block_round_trip_state"))

        with manager.open_session(container_path, "correct horse battery staple") as session:
            session.write(0, b"A" * 4096)
            session.flush()

        with manager.open_session(container_path, "correct horse battery staple") as session:
            self.assertEqual(session.read(0, 4096), b"A" * 4096)
        self.assertIn(service.BACKUP_FOOTER_MAGIC, container_path.read_bytes())

    def test_wrong_credential_does_not_unlock_keyslot(self) -> None:
        service = make_service()
        container_path = runtime_path("wrong_credential")
        service.create_block_container(container_path, 4096 * 8, "right-password")

        with self.assertRaises(ContainerFormatError):
            service.open_container_access(container_path, "wrong-password")

    def test_backup_header_recovers_when_primary_magic_is_damaged(self) -> None:
        service = make_service()
        container_path = runtime_path("backup_recovery")
        service.create_block_container(container_path, 4096 * 8, "password")
        manager = OnTheFlySessionManager(service, state_file=runtime_path("backup_recovery_state"))

        with manager.open_session(container_path, "password") as session:
            session.write(0, b"C" * 4096)
            session.flush()

        container_bytes = bytearray(container_path.read_bytes())
        container_bytes[:4] = b"BAD!"
        container_path.write_bytes(container_bytes)

        with manager.open_session(container_path, "password") as session:
            self.assertEqual(session.read(0, 4096), b"C" * 4096)

    def test_block_container_without_backup_header_is_rejected(self) -> None:
        service = make_service()
        container_path = runtime_path("missing_backup")
        service.create_block_container(container_path, 4096 * 8, "password")

        container_bytes = container_path.read_bytes()
        footer_start = len(container_bytes) - service.BACKUP_FOOTER_STRUCT.size
        _, backup_len = service.BACKUP_FOOTER_STRUCT.unpack(container_bytes[footer_start:])
        container_path.write_bytes(container_bytes[: footer_start - backup_len])

        with self.assertRaisesRegex(ContainerFormatError, "backup header"):
            service.open_container_access(container_path, "password")

    def test_saf1_is_rejected(self) -> None:
        service = make_service()
        container_path = runtime_path("saf1_unsupported")
        container_path.write_bytes(b"SAF1" + b"\x00" * 64)

        with self.assertRaisesRegex(ContainerFormatError, "Unsupported container format"):
            service.open_container_access(container_path, "password")

    def test_legacy_whole_file_api_is_disabled(self) -> None:
        service = make_service()
        with self.assertRaisesRegex(ContainerFormatError, "Legacy whole-file"):
            service.create_container(runtime_path("legacy_disabled"), b"A" * 4096, "password")


if __name__ == "__main__":
    unittest.main()
