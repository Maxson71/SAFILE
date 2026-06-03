from __future__ import annotations

import hashlib
import random
import unittest
import uuid
from pathlib import Path

from block_store_service import BlockStoreError, OnTheFlySessionManager
from container_service import EncryptedContainerService


RUNTIME_DIR = Path(__file__).resolve().parent / ".runtime"
GIB = 1024 * 1024 * 1024


class TrackingUnitCrypto:
    def __init__(self) -> None:
        self.unit_calls = 0
        self.max_buffer_len = 0
        self.whole_buffer_calls = 0

    def encrypt_xts_unit(
        self,
        plaintext: bytes,
        key: bytes,
        data_unit_number: int,
        data_unit_size: int = 4096,
    ) -> bytes:
        self.unit_calls += 1
        self.max_buffer_len = max(self.max_buffer_len, len(plaintext))
        return plaintext

    def decrypt_xts_unit(
        self,
        ciphertext: bytes,
        key: bytes,
        data_unit_number: int,
        data_unit_size: int = 4096,
    ) -> bytes:
        self.unit_calls += 1
        self.max_buffer_len = max(self.max_buffer_len, len(ciphertext))
        return ciphertext

    def encrypt_xts(
        self,
        plaintext: bytes,
        key: bytes,
        data_unit_number: int = 0,
        data_unit_size: int = 4096,
    ) -> bytes:
        self.whole_buffer_calls += 1
        raise AssertionError("Whole-buffer XTS must not be used by block-level sessions.")

    def decrypt_xts(
        self,
        ciphertext: bytes,
        key: bytes,
        data_unit_number: int = 0,
        data_unit_size: int = 4096,
    ) -> bytes:
        self.whole_buffer_calls += 1
        raise AssertionError("Whole-buffer XTS must not be used by block-level sessions.")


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


class OnTheFlyBlockStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        RUNTIME_DIR.mkdir(exist_ok=True)

    def test_sparse_8gb_boundary_writes_flush_and_reopen_without_whole_buffer_xts(self) -> None:
        service, crypto = make_service()
        container_path = runtime_path("sparse_8gb")
        state_file = runtime_path("sparse_8gb_sessions", ".json")
        logical_size = 8 * GIB
        service.create_block_container(container_path, logical_size, "password")
        manager = OnTheFlySessionManager(service, state_file=state_file)

        last_payload = b"last-thirty-two-bytes-of-container"
        writes = {
            0: b"start",
            service.DATA_UNIT_SIZE - 3: b"crosses-data-unit-boundary",
            logical_size - service.DATA_UNIT_SIZE: b"tail-unit",
            logical_size - len(last_payload): last_payload,
        }

        with manager.open_session(container_path, "password", max_cache_units=2) as session:
            self.assertEqual(session.logical_size, logical_size)
            for offset, payload in writes.items():
                session.write(offset, payload)
                self.assertEqual(session.read(offset, len(payload)), payload)
            session.flush()

        self.assertEqual(manager.list_sessions(), [])
        self.assertEqual(crypto.whole_buffer_calls, 0)
        self.assertGreater(crypto.unit_calls, 0)
        self.assertLessEqual(crypto.max_buffer_len, service.DATA_UNIT_SIZE)

        with manager.open_session(container_path, "password", max_cache_units=2) as reopened:
            for offset, payload in writes.items():
                self.assertEqual(reopened.read(offset, len(payload)), payload)
            self.assertEqual(reopened.read(service.DATA_UNIT_SIZE * 100, 16), b"\x00" * 16)

    def test_sparse_16gb_random_writes_survive_reopen(self) -> None:
        service, crypto = make_service()
        container_path = runtime_path("sparse_16gb")
        state_file = runtime_path("sparse_16gb_sessions", ".json")
        logical_size = 16 * GIB
        service.create_block_container(container_path, logical_size, "password")
        manager = OnTheFlySessionManager(service, state_file=state_file)

        rng = random.Random(6)
        writes: dict[int, bytes] = {}
        with manager.open_session(container_path, "password", max_cache_units=4) as session:
            for index in range(32):
                payload = hashlib.sha256(f"payload-{index}".encode("ascii")).digest()
                offset = rng.randrange(0, logical_size - len(payload))
                writes[offset] = payload
                session.write(offset, payload)
            session.flush()

        with manager.open_session(container_path, "password", max_cache_units=4) as reopened:
            for offset, payload in writes.items():
                self.assertEqual(reopened.read(offset, len(payload)), payload)

        self.assertEqual(crypto.whole_buffer_calls, 0)
        self.assertLessEqual(crypto.max_buffer_len, service.DATA_UNIT_SIZE)

    def test_parallel_access_is_blocked_until_session_closes(self) -> None:
        service, _ = make_service()
        container_path = runtime_path("parallel_lock")
        state_file = runtime_path("parallel_lock_sessions", ".json")
        service.create_block_container(container_path, 64 * 1024 * 1024, "password")
        manager = OnTheFlySessionManager(service, state_file=state_file)

        session = manager.open_session(container_path, "password")
        try:
            with self.assertRaisesRegex(BlockStoreError, "active on-the-fly session"):
                manager.open_session(container_path, "password")
        finally:
            session.close()

        reopened = manager.open_session(container_path, "password")
        reopened.close()

    def test_write_failure_aborts_session_and_allows_recovery(self) -> None:
        service, _ = make_service()
        container_path = runtime_path("write_failure")
        state_file = runtime_path("write_failure_sessions", ".json")
        service.create_block_container(container_path, 64 * 1024 * 1024, "password")
        manager = OnTheFlySessionManager(service, state_file=state_file)

        session = manager.open_session(container_path, "password")

        def fail_write(unit_index: int, plaintext: bytes) -> None:
            raise OSError("simulated write failure")

        session.store._write_plaintext_unit = fail_write  # type: ignore[method-assign]
        with self.assertRaisesRegex(OSError, "simulated write failure"):
            session.write(0, b"not-persisted")

        self.assertEqual(manager.list_sessions(), [])
        recovered = manager.open_session(container_path, "password")
        try:
            self.assertEqual(recovered.read(0, len(b"not-persisted")), b"\x00" * len(b"not-persisted"))
        finally:
            recovered.close()


if __name__ == "__main__":
    unittest.main()
