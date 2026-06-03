from __future__ import annotations

import ctypes
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import IntFlag
from pathlib import Path
from typing import Any

from block_store_service import OnTheFlyContainerSession
from safile_fs_model import (
    FILE_ATTRIBUTE_ARCHIVE,
    FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL,
    INVALID_FILE_ATTRIBUTES,
    SafileFilesystem,
    SafileFilesystemError,
)


class WinFspMountError(RuntimeError):
    """Виникає коли зашифрований том із підтримкою WinFsp не може бути змонтований."""


class _FallbackCreateOptions(IntFlag):
    FILE_DIRECTORY_FILE = 0x00000001


class _FallbackCleanupFlags(IntFlag):
    FspCleanupDelete = 0x01
    FspCleanupSetAllocationSize = 0x02
    FspCleanupSetArchiveBit = 0x10
    FspCleanupSetLastAccessTime = 0x20
    FspCleanupSetLastWriteTime = 0x40
    FspCleanupSetChangeTime = 0x80


class _FallbackFileAttributes(IntFlag):
    FILE_ATTRIBUTE_NORMAL = FILE_ATTRIBUTE_NORMAL
    FILE_ATTRIBUTE_DIRECTORY = FILE_ATTRIBUTE_DIRECTORY
    FILE_ATTRIBUTE_ARCHIVE = FILE_ATTRIBUTE_ARCHIVE


class _NtStatusError(OSError):
    pass


try:  # pragma: no cover - exercised only on a Windows host with winfspy installed.
    import winfspy as _winfspy  # type: ignore

    BaseFileContext = _winfspy.BaseFileContext
    BaseFileSystemOperations = _winfspy.BaseFileSystemOperations
    CREATE_FILE_CREATE_OPTIONS = _winfspy.CREATE_FILE_CREATE_OPTIONS
    FILE_ATTRIBUTE = _winfspy.FILE_ATTRIBUTE
    FileSystem = _winfspy.FileSystem
    enable_debug_log = _winfspy.enable_debug_log
    NTStatusAccessDenied = _winfspy.NTStatusAccessDenied
    NTStatusDirectoryNotEmpty = _winfspy.NTStatusDirectoryNotEmpty
    NTStatusEndOfFile = _winfspy.NTStatusEndOfFile
    NTStatusMediaWriteProtected = _winfspy.NTStatusMediaWriteProtected
    NTStatusNotADirectory = _winfspy.NTStatusNotADirectory
    NTStatusObjectNameCollision = _winfspy.NTStatusObjectNameCollision
    NTStatusObjectNameNotFound = _winfspy.NTStatusObjectNameNotFound
    NTStatusObjectPathNotFound = getattr(_winfspy, "NTStatusObjectPathNotFound", NTStatusObjectNameNotFound)
    from winfspy.plumbing.security_descriptor import SecurityDescriptor  # type: ignore

    WINFSP_AVAILABLE = True
    WINFSP_IMPORT_ERROR: Exception | None = None
    FspCleanupFlags = _FallbackCleanupFlags  # type: ignore
except Exception as exc:  # pragma: no cover - fallback is covered by normal tests.
    BaseFileContext = object  # type: ignore
    BaseFileSystemOperations = object  # type: ignore
    CREATE_FILE_CREATE_OPTIONS = _FallbackCreateOptions  # type: ignore
    FILE_ATTRIBUTE = _FallbackFileAttributes  # type: ignore
    FspCleanupFlags = _FallbackCleanupFlags  # type: ignore
    FileSystem = None  # type: ignore
    SecurityDescriptor = None  # type: ignore
    WINFSP_AVAILABLE = False
    WINFSP_IMPORT_ERROR = exc

    class NTStatusObjectNameNotFound(_NtStatusError):  # type: ignore
        pass

    class NTStatusObjectPathNotFound(_NtStatusError):  # type: ignore
        pass

    class NTStatusObjectNameCollision(_NtStatusError):  # type: ignore
        pass

    class NTStatusDirectoryNotEmpty(_NtStatusError):  # type: ignore
        pass

    class NTStatusAccessDenied(_NtStatusError):  # type: ignore
        pass

    class NTStatusNotADirectory(_NtStatusError):  # type: ignore
        pass

    class NTStatusEndOfFile(_NtStatusError):  # type: ignore
        pass

    class NTStatusMediaWriteProtected(_NtStatusError):  # type: ignore
        pass

    def enable_debug_log() -> None:  # type: ignore
        return None


DEFAULT_SECURITY_DESCRIPTOR_SDDL = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)"


@dataclass
class WinFspMountedVolume:
    container_path: str
    session_id: str
    drive_letter: str
    mount_point: str
    opened_at: str
    logical_size: int
    data_unit_size: int
    volume_label: str
    filesystem: Any
    operations: "SafileWinFspOperations"


class FileContext(BaseFileContext):  # type: ignore[misc]
    def __init__(self, path: str) -> None:
        super().__init__()
        self.path = path


class SafileWinFspOperations(BaseFileSystemOperations):  # type: ignore[misc]
    def __init__(self, session: OnTheFlyContainerSession, volume_label: str = "SAFILE") -> None:
        super().__init__()
        self.volume = SafileFilesystem(session)
        self.volume_label = volume_label[:32] or "SAFILE"
        self.read_only = False
        self._security_descriptor = self._build_security_descriptor()

    def get_volume_info(self) -> dict[str, int | str]:
        return self.volume.get_volume_info(self.volume_label)

    def set_volume_label(self, volume_label: str) -> dict[str, int | str]:
        self.volume_label = (volume_label or "SAFILE")[:32]
        return self.get_volume_info()

    def get_security_by_name(self, file_name: str) -> tuple[int, Any, int]:
        try:
            file_info = self.volume.get_file_info(file_name)
        except SafileFilesystemError as exc:
            raise NTStatusObjectNameNotFound() from exc
        return int(file_info["file_attributes"]), self._security_descriptor_handle(), int(self._security_descriptor_size())

    def create(
        self,
        file_name: str,
        create_options: int,
        granted_access: int,
        file_attributes: int,
        security_descriptor: Any,
        allocation_size: int,
    ) -> FileContext:
        del granted_access, security_descriptor
        is_directory = self._has_flag(create_options, CREATE_FILE_CREATE_OPTIONS.FILE_DIRECTORY_FILE)
        try:
            file_info = self.volume.create(
                file_name,
                is_directory=is_directory,
                file_attributes=int(file_attributes or 0),
                allocation_size=int(allocation_size or 0),
            )
            del file_info
            return FileContext(self._actual_path(file_name))
        except SafileFilesystemError as exc:
            if "already exists" in str(exc):
                raise NTStatusObjectNameCollision() from exc
            if "Parent" in str(exc):
                raise NTStatusObjectPathNotFound() from exc
            raise NTStatusAccessDenied() from exc

    def open(self, file_name: str, create_options: int, granted_access: int) -> FileContext:
        del create_options, granted_access
        try:
            self.volume.get_file_info(file_name)
            return FileContext(self._actual_path(file_name))
        except SafileFilesystemError as exc:
            raise NTStatusObjectNameNotFound() from exc

    def overwrite(
        self,
        file_context: FileContext,
        file_attributes: int,
        replace_file_attributes: bool,
        allocation_size: int,
    ) -> None:
        if not replace_file_attributes:
            file_attributes = INVALID_FILE_ATTRIBUTES
        try:
            self.volume.overwrite_file(file_context.path, int(file_attributes), int(allocation_size or 0))
        except SafileFilesystemError as exc:
            raise NTStatusAccessDenied() from exc

    def cleanup(self, file_context: FileContext, file_name: str, flags: int) -> None:
        del file_name
        try:
            if self._has_flag(flags, FspCleanupFlags.FspCleanupDelete):
                self.volume.delete(file_context.path)
            elif self._has_flag(flags, FspCleanupFlags.FspCleanupSetAllocationSize):
                info = self.volume.get_file_info(file_context.path)
                self.volume.set_file_size(file_context.path, int(info["file_size"]), set_allocation_size=True)
        except SafileFilesystemError as exc:
            raise NTStatusAccessDenied() from exc

    def close(self, file_context: FileContext) -> None:
        del file_context

    def read(self, file_context: FileContext, offset: int, length: int) -> bytes:
        try:
            info = self.volume.get_file_info(file_context.path)
            if offset >= int(info["file_size"]):
                raise NTStatusEndOfFile()
            return self.volume.read_file(file_context.path, int(offset), int(length))
        except SafileFilesystemError as exc:
            raise NTStatusObjectNameNotFound() from exc

    def write(
        self,
        file_context: FileContext,
        buffer: bytes,
        offset: int,
        write_to_end_of_file: bool,
        constrained_io: bool,
    ) -> int:
        if self.read_only:
            raise NTStatusMediaWriteProtected()
        try:
            written = self.volume.write_file(
                file_context.path,
                bytes(buffer),
                int(offset),
                write_to_end=bool(write_to_end_of_file),
                constrained_io=bool(constrained_io),
            )
            return written
        except SafileFilesystemError as exc:
            raise NTStatusAccessDenied() from exc

    def flush(self, file_context: FileContext | None = None) -> None:
        del file_context
        self.volume.flush()

    def get_file_info(self, file_context: FileContext) -> dict[str, int]:
        try:
            return self.volume.get_file_info(file_context.path)
        except SafileFilesystemError as exc:
            raise NTStatusObjectNameNotFound() from exc

    def set_basic_info(
        self,
        file_context: FileContext,
        file_attributes: int,
        creation_time: int,
        last_access_time: int,
        last_write_time: int,
        change_time: int,
        file_info: dict[str, int],
    ) -> dict[str, int]:
        del file_info
        try:
            return self.volume.set_basic_info(
                file_context.path,
                int(file_attributes),
                int(creation_time or 0),
                int(last_access_time or 0),
                int(last_write_time or 0),
                int(change_time or 0),
            )
        except SafileFilesystemError as exc:
            raise NTStatusAccessDenied() from exc

    def set_file_size(
        self,
        file_context: FileContext,
        new_size: int,
        set_allocation_size: bool,
    ) -> None:
        try:
            self.volume.set_file_size(file_context.path, int(new_size), bool(set_allocation_size))
        except SafileFilesystemError as exc:
            raise NTStatusAccessDenied() from exc

    def can_delete(self, file_context: FileContext, file_name: str) -> None:
        del file_name
        try:
            self.volume.can_delete(file_context.path)
        except SafileFilesystemError as exc:
            if "not empty" in str(exc):
                raise NTStatusDirectoryNotEmpty() from exc
            raise NTStatusAccessDenied() from exc

    def rename(
        self,
        file_context: FileContext,
        file_name: str,
        new_file_name: str,
        replace_if_exists: bool,
    ) -> None:
        del file_name
        try:
            self.volume.rename(file_context.path, new_file_name, bool(replace_if_exists))
            file_context.path = self._actual_path(new_file_name)
        except SafileFilesystemError as exc:
            message = str(exc)
            if "already exists" in message:
                raise NTStatusObjectNameCollision() from exc
            if "Destination parent" in message:
                raise NTStatusObjectPathNotFound() from exc
            raise NTStatusAccessDenied() from exc

    def get_security(self, file_context: FileContext) -> Any:
        del file_context
        return self._security_descriptor

    def set_security(self, file_context: FileContext, security_information: int, modification_descriptor: Any) -> None:
        del file_context, security_information, modification_descriptor

    def read_directory(self, file_context: FileContext, marker: str | None) -> list[dict[str, object]]:
        try:
            entries = []
            if marker is None and file_context.path != "/":
                current = self.volume.get_file_info(file_context.path)
                parent_path = self._parent_path(file_context.path)
                parent = self.volume.get_file_info(parent_path)
                entries.append({"file_name": ".", **current})
                entries.append({"file_name": "..", **parent})
            entries.extend(self.volume.list_directory(file_context.path, marker))
            return entries
        except SafileFilesystemError as exc:
            raise NTStatusNotADirectory() from exc

    def get_dir_info_by_name(self, file_context: FileContext, file_name: str) -> dict[str, object]:
        try:
            return self.volume.get_dir_info_by_name(file_context.path, file_name)
        except SafileFilesystemError as exc:
            raise NTStatusObjectNameNotFound() from exc

    def _build_security_descriptor(self) -> Any:
        if SecurityDescriptor is None:
            return DEFAULT_SECURITY_DESCRIPTOR_SDDL
        return SecurityDescriptor.from_string(DEFAULT_SECURITY_DESCRIPTOR_SDDL)

    def _security_descriptor_size(self) -> int:
        descriptor = self._security_descriptor
        return int(getattr(descriptor, "size", 0) or len(DEFAULT_SECURITY_DESCRIPTOR_SDDL))

    def _security_descriptor_handle(self) -> Any:
        return getattr(self._security_descriptor, "handle", self._security_descriptor)

    def _actual_path(self, path: str) -> str:
        info = self.volume.get_file_info(path)
        del info
        return self.volume._get_node(path).path

    def _parent_path(self, path: str) -> str:
        return self.volume._parent_path(path)

    def _has_flag(self, value: int, flag: Any) -> bool:
        return bool(int(value) & int(flag))


class WinFspMountService:
    """Монтує розблоковану сесію блоку SAFILE як літеру WinFsp-диска."""

    def __init__(self, debug: bool = False) -> None:
        self.debug = debug

    def mount(
        self,
        session: OnTheFlyContainerSession,
        preferred_drive_letter: str | None = None,
        volume_label: str = "SAFILE",
    ) -> WinFspMountedVolume:
        self._ensure_available()
        drive_letter = self._select_drive_letter(preferred_drive_letter)
        winfsp_mount_point = self._winfsp_mount_point(drive_letter)
        visible_mount_point = f"{drive_letter}:\\"
        operations = SafileWinFspOperations(session, volume_label=volume_label)

        if self.debug:
            enable_debug_log()

        sectors_per_allocation_unit = max(1, session.data_unit_size // 512)
        filesystem = FileSystem(  # type: ignore[operator]
            winfsp_mount_point,
            operations,
            sector_size=512,
            sectors_per_allocation_unit=sectors_per_allocation_unit,
            volume_creation_time=operations.volume._filetime_now(),
            volume_serial_number=self._volume_serial_number(session.record.session_id),
            file_info_timeout=1000,
            case_sensitive_search=0,
            case_preserved_names=1,
            unicode_on_disk=1,
            persistent_acls=0,
            post_cleanup_when_modified_only=1,
            flush_and_purge_on_cleanup=1,
            um_file_context_is_user_context2=1,
            file_system_name="SAFILE",
            debug=self.debug,
            reject_irp_prior_to_transact0=0,
        )
        filesystem.start()
        try:
            self._wait_for_visible_mount(visible_mount_point)
        except Exception:
            filesystem.stop()
            raise

        return WinFspMountedVolume(
            container_path=session.record.container_path,
            session_id=session.record.session_id,
            drive_letter=drive_letter,
            mount_point=visible_mount_point,
            opened_at=datetime.now(timezone.utc).isoformat(),
            logical_size=session.logical_size,
            data_unit_size=session.data_unit_size,
            volume_label=volume_label,
            filesystem=filesystem,
            operations=operations,
        )

    def unmount(self, mounted_volume: WinFspMountedVolume) -> None:
        try:
            mounted_volume.operations.flush()
        finally:
            mounted_volume.filesystem.stop()

    def is_available(self) -> bool:
        return WINFSP_AVAILABLE

    def _ensure_available(self) -> None:
        if WINFSP_AVAILABLE:
            return
        detail = f" ({WINFSP_IMPORT_ERROR})" if WINFSP_IMPORT_ERROR else ""
        raise WinFspMountError(
            "WinFsp mount mode requires the WinFsp driver and the Python winfspy package. "
            "Install WinFsp, install dependencies from requirements.txt, then run the app again."
            + detail
        )

    def _select_drive_letter(self, preferred_drive_letter: str | None) -> str:
        if preferred_drive_letter:
            letter = self._normalize_drive_letter(preferred_drive_letter)
            if letter in self._used_drive_letters():
                raise WinFspMountError(f"Drive letter {letter}: is already in use.")
            return letter

        used = self._used_drive_letters()
        for code in range(ord("Z"), ord("D") - 1, -1):
            letter = chr(code)
            if letter not in used:
                return letter
        raise WinFspMountError("No free drive letter is available.")

    def _normalize_drive_letter(self, value: str) -> str:
        cleaned = value.strip().rstrip(":\\/")
        if len(cleaned) != 1 or not cleaned.isalpha():
            raise WinFspMountError("Drive letter must be a single letter, for example M.")
        return cleaned.upper()

    def _winfsp_mount_point(self, drive_letter: str) -> str:
        if os.name == "nt":
            return f"\\\\.\\{drive_letter}:"
        return f"{drive_letter}:"

    def _wait_for_visible_mount(self, mount_point: str) -> None:
        deadline = time.time() + 2.0
        last_error: OSError | None = None
        while time.time() < deadline:
            try:
                os.listdir(mount_point)
                return
            except OSError as exc:
                last_error = exc
                time.sleep(0.05)
        detail = f": {last_error}" if last_error is not None else ""
        raise WinFspMountError(f"WinFsp reported the volume as started, but {mount_point} is not visible{detail}")

    def _used_drive_letters(self) -> set[str]:
        if os.name == "nt":
            mask = ctypes.windll.kernel32.GetLogicalDrives()
            return {chr(ord("A") + index) for index in range(26) if mask & (1 << index)}
        return {letter for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ" if Path(f"{letter}:\\").exists()}

    def _volume_serial_number(self, session_id: str) -> int:
        try:
            return int(session_id[:8], 16)
        except ValueError:
            return 0x53414645
