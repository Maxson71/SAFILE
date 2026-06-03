from __future__ import annotations

import base64
import hashlib
import threading
import time
import unittest
import uuid
from pathlib import Path

from auth_metadata import ContainerSecurityProfile, TokenFactorBinding
from block_store_service import BlockStoreError
from vault_service import VaultService
from winfsp_mount_service import WinFspMountedVolume


RUNTIME_DIR = Path(__file__).resolve().parent / ".runtime"


class FakeMetadataStore:
    def __init__(self, profile: ContainerSecurityProfile) -> None:
        self.profile = profile

    def load_profile(self, container_path: Path) -> ContainerSecurityProfile:
        return self.profile

    def metadata_path_for(self, container_path: Path) -> Path:
        return container_path.with_suffix(container_path.suffix + ".mfa.json")


class FakeTokenService:
    def __init__(self, present: bool = True) -> None:
        self.present = present
        self.authenticated_paths: list[Path] = []

    def authenticate(self, binding: TokenFactorBinding, container_id: str, store_path: Path | None = None) -> bytes:
        del binding, container_id
        if store_path is not None:
            self.authenticated_paths.append(store_path)
        return b"token-secret"

    def is_emulator_present(self, store_path: Path) -> bool:
        del store_path
        return self.present


class FakeBlockSession:
    logical_size = 64 * 1024 * 1024
    data_unit_size = 4096

    def __init__(self, container_path: Path) -> None:
        self.record = type(
            "Record",
            (),
            {
                "container_path": str(container_path.resolve()),
                "session_id": uuid.uuid4().hex,
            },
        )()
        self.aborted = False

    def abort(self) -> None:
        self.aborted = True


class FakeBlockSessionManager:
    def __init__(self) -> None:
        self.opened: list[FakeBlockSession] = []
        self.closed: list[Path] = []

    def open_session(self, container_path: Path, unlock_secret: str) -> FakeBlockSession:
        del unlock_secret
        session = FakeBlockSession(container_path)
        self.opened.append(session)
        return session

    def close_session(self, container_path: Path) -> None:
        self.closed.append(container_path.resolve())

    def list_sessions(self) -> list[object]:
        return []


class FakeWinFspMountService:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.unmounted: list[WinFspMountedVolume] = []

    def mount(
        self,
        session: FakeBlockSession,
        preferred_drive_letter: str | None = None,
        volume_label: str = "SAFILE",
    ) -> WinFspMountedVolume:
        if self.fail:
            raise RuntimeError("mount failed")
        letter = (preferred_drive_letter or "M").strip(":\\").upper()
        return WinFspMountedVolume(
            container_path=session.record.container_path,
            session_id=session.record.session_id,
            drive_letter=letter,
            mount_point=f"{letter}:\\",
            opened_at="now",
            logical_size=session.logical_size,
            data_unit_size=session.data_unit_size,
            volume_label=volume_label,
            filesystem=object(),
            operations=object(),  # type: ignore[arg-type]
        )

    def unmount(self, mounted_volume: WinFspMountedVolume) -> None:
        self.unmounted.append(mounted_volume)


def runtime_path(prefix: str, suffix: str = ".sfc") -> Path:
    RUNTIME_DIR.mkdir(exist_ok=True)
    return RUNTIME_DIR / f"{prefix}_{uuid.uuid4().hex}{suffix}"


def token_profile() -> ContainerSecurityProfile:
    token_factor = TokenFactorBinding(
        provider="emulator",
        device_id="token-123",
        device_label="DiplomaToken",
        public_key_b64=base64.b64encode(b"public-key").decode("ascii"),
        derived_secret_digest=hashlib.sha256(b"token-secret").hexdigest(),
        emulator_hint_path=str(runtime_path("token", ".json")),
    )
    return ContainerSecurityProfile.new(
        container_id="container-123",
        factor_mode=VaultService.FACTOR_MODE_TOKEN,
        token_factor=token_factor,
    )


def make_service(mount_service: FakeWinFspMountService, token_service: FakeTokenService | None = None) -> VaultService:
    service = VaultService.__new__(VaultService)
    service.block_session_manager = FakeBlockSessionManager()
    service.winfsp_mount_service = mount_service
    service.token_service = token_service or FakeTokenService()
    service.metadata_store = FakeMetadataStore(token_profile())
    service.usb_service = object()
    service._guards = {}
    service._guards_lock = threading.RLock()
    service._mounted_volumes = {}
    service._mounts_lock = threading.RLock()
    service.FACTOR_WATCH_INTERVAL_SECONDS = 0.01
    service.FACTOR_MISSING_THRESHOLD = 1
    return service


class VaultWinFspMountTests(unittest.TestCase):
    def test_mount_and_dismount_use_winfsp_without_unmount_password(self) -> None:
        mount_service = FakeWinFspMountService()
        service = make_service(mount_service)
        container_path = runtime_path("vault_mount")
        token_path = runtime_path("token", ".json")

        mounted = service.mount_secured_volume(container_path, "password", "R", token_path)
        self.assertEqual(mounted.mount_point, "R:\\")
        self.assertEqual(len(service.list_volume_mounts()), 1)

        service.dismount_secured_volume(container_path)

        self.assertEqual(mount_service.unmounted, [mounted])
        self.assertEqual(service.list_volume_mounts(), [])
        self.assertEqual(service.block_session_manager.closed, [container_path.resolve()])

    def test_parallel_mount_of_same_container_is_blocked(self) -> None:
        service = make_service(FakeWinFspMountService())
        container_path = runtime_path("parallel")

        service.mount_secured_volume(container_path, "password", "R", runtime_path("token", ".json"))

        with self.assertRaises(BlockStoreError):
            service.mount_secured_volume(container_path, "password", "S", runtime_path("token2", ".json"))

        service.dismount_secured_volume(container_path)

    def test_mount_failure_aborts_block_session_and_leaves_no_mount_record(self) -> None:
        service = make_service(FakeWinFspMountService(fail=True))
        container_path = runtime_path("mount_failure")

        with self.assertRaisesRegex(RuntimeError, "mount failed"):
            service.mount_secured_volume(container_path, "password", "R", runtime_path("token", ".json"))

        self.assertTrue(service.block_session_manager.opened[0].aborted)
        self.assertEqual(service.list_volume_mounts(), [])

    def test_factor_loss_closes_active_mount(self) -> None:
        token_service = FakeTokenService(present=False)
        mount_service = FakeWinFspMountService()
        service = make_service(mount_service, token_service)
        container_path = runtime_path("factor_loss")

        mounted = service.mount_secured_volume(container_path, "password", "R", runtime_path("token", ".json"))
        deadline = time.time() + 1
        while time.time() < deadline and service.list_volume_mounts():
            time.sleep(0.02)

        self.assertEqual(mount_service.unmounted, [mounted])
        self.assertEqual(service.list_volume_mounts(), [])
        self.assertEqual(service.block_session_manager.closed, [container_path.resolve()])


if __name__ == "__main__":
    unittest.main()
