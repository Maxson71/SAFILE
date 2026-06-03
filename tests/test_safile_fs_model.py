from __future__ import annotations

import unittest
import uuid
from pathlib import Path

from block_store_service import OnTheFlySessionManager
from container_service import EncryptedContainerService
from safile_fs_model import SafileFilesystem, SafileFilesystemError
from winfsp_mount_service import (
    CREATE_FILE_CREATE_OPTIONS,
    FileContext,
    SafileWinFspOperations,
    WinFspMountError,
    WinFspMountService,
)


RUNTIME_DIR = Path(__file__).resolve().parent / ".runtime"


class TrackingUnitCrypto:
    def __init__(self) -> None:
        self.unit_calls = 0
        self.max_buffer_len = 0
        self.whole_buffer_calls = 0

    def encrypt_xts_unit(self, plaintext: bytes, key: bytes, data_unit_number: int, data_unit_size: int = 4096) -> bytes:
        self.unit_calls += 1
        self.max_buffer_len = max(self.max_buffer_len, len(plaintext))
        return plaintext

    def decrypt_xts_unit(self, ciphertext: bytes, key: bytes, data_unit_number: int, data_unit_size: int = 4096) -> bytes:
        self.unit_calls += 1
        self.max_buffer_len = max(self.max_buffer_len, len(ciphertext))
        return ciphertext

    def encrypt_xts(self, plaintext: bytes, key: bytes, data_unit_number: int = 0, data_unit_size: int = 4096) -> bytes:
        self.whole_buffer_calls += 1
        raise AssertionError("Whole-buffer XTS must not be used.")

    def decrypt_xts(self, ciphertext: bytes, key: bytes, data_unit_number: int = 0, data_unit_size: int = 4096) -> bytes:
        self.whole_buffer_calls += 1
        raise AssertionError("Whole-buffer XTS must not be used.")


def make_service() -> tuple[EncryptedContainerService, TrackingUnitCrypto]:
    crypto = TrackingUnitCrypto()
    service = EncryptedContainerService.__new__(EncryptedContainerService)
    service.crypto = crypto
    service.ARGON2_MEMORY_COST_KIB = 1024
    service.ARGON2_TIME_COST = 1
    service.ARGON2_PARALLELISM = 1
    return service, crypto


def runtime_path(prefix: str, suffix: str = ".sfc") -> Path:
    RUNTIME_DIR.mkdir(exist_ok=True)
    return RUNTIME_DIR / f"{prefix}_{uuid.uuid4().hex}{suffix}"


class SafileFilesystemModelTests(unittest.TestCase):
    def test_filesystem_persists_directories_sparse_writes_and_random_overwrites(self) -> None:
        service, crypto = make_service()
        container_path = runtime_path("fs_model")
        state_file = runtime_path("fs_model_state", ".json")
        service.create_block_container(container_path, 32 * 1024 * 1024, "password")
        manager = OnTheFlySessionManager(service, state_file=state_file)

        with manager.open_session(container_path, "password", max_cache_units=8) as session:
            fs = SafileFilesystem(session)
            fs.create("/docs", is_directory=True)
            fs.create("/docs/report.txt", is_directory=False)
            fs.write_file("/docs/report.txt", b"hello", 0)
            fs.write_file("/docs/report.txt", b"world", 1024)
            fs.write_file("/docs/report.txt", b"HELLO", 0)
            self.assertEqual(fs.read_file("/docs/report.txt", 0, 5), b"HELLO")
            self.assertEqual(fs.read_file("/docs/report.txt", 5, 1019), b"\x00" * 1019)
            self.assertEqual(fs.read_file("/docs/report.txt", 1024, 5), b"world")
            fs.flush()

        with manager.open_session(container_path, "password", max_cache_units=8) as session:
            reopened = SafileFilesystem(session)
            self.assertEqual(reopened.read_file("/docs/report.txt", 0, 5), b"HELLO")
            self.assertEqual(reopened.read_file("/docs/report.txt", 1024, 5), b"world")
            names = [item["file_name"] for item in reopened.list_directory("/docs")]
            self.assertEqual(names, ["report.txt"])

        self.assertEqual(crypto.whole_buffer_calls, 0)
        self.assertLessEqual(crypto.max_buffer_len, service.DATA_UNIT_SIZE)

    def test_rename_and_delete_are_catalog_operations(self) -> None:
        service, _ = make_service()
        container_path = runtime_path("fs_catalog")
        state_file = runtime_path("fs_catalog_state", ".json")
        service.create_block_container(container_path, 32 * 1024 * 1024, "password")
        manager = OnTheFlySessionManager(service, state_file=state_file)

        with manager.open_session(container_path, "password", max_cache_units=8) as session:
            fs = SafileFilesystem(session)
            fs.create("/a", is_directory=True)
            fs.create("/a/file.bin", is_directory=False)
            fs.write_file("/a/file.bin", b"payload", 0)
            fs.rename("/a/file.bin", "/a/renamed.bin")
            self.assertEqual(fs.read_file("/a/renamed.bin", 0, 7), b"payload")
            fs.delete("/a/renamed.bin")
            with self.assertRaises(SafileFilesystemError):
                fs.get_file_info("/a/renamed.bin")

    def test_operations_wrapper_uses_filesystem_model_without_driver(self) -> None:
        service, _ = make_service()
        container_path = runtime_path("fs_ops")
        state_file = runtime_path("fs_ops_state", ".json")
        service.create_block_container(container_path, 32 * 1024 * 1024, "password")
        manager = OnTheFlySessionManager(service, state_file=state_file)

        with manager.open_session(container_path, "password", max_cache_units=8) as session:
            ops = SafileWinFspOperations(session)
            ops.create("\\folder", int(CREATE_FILE_CREATE_OPTIONS.FILE_DIRECTORY_FILE), 0, 0, None, 0)
            ctx = ops.create("\\folder\\file.txt", 0, 0, 0, None, 0)
            self.assertIsInstance(ctx, FileContext)
            self.assertEqual(ops.write(ctx, b"abc", 0, False, False), 3)
            self.assertEqual(ops.read(ctx, 0, 3), b"abc")

    def test_mount_service_reports_missing_winfsp_dependency_clearly(self) -> None:
        service = WinFspMountService()
        if service.is_available():
            self.skipTest("winfspy is installed on this host")

        class FakeSession:
            data_unit_size = 4096
            logical_size = 16 * 1024 * 1024

        with self.assertRaisesRegex(WinFspMountError, "WinFsp"):
            service.mount(FakeSession(), "M")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
