from __future__ import annotations

import base64
import ctypes
import json
import os
import threading
import uuid
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from container_service import ContainerAccessContext, ContainerFormatError, EncryptedContainerService


class BlockStoreError(RuntimeError):
    """Виникає коли блок на льоту не дає результату."""


@dataclass
class OnTheFlySessionRecord:
    container_path: str
    session_id: str
    pid: int
    opened_at: str
    logical_size: int
    data_unit_size: int
    state: str = "active"


@dataclass
class OnTheFlySessionStatus:
    session: OnTheFlySessionRecord
    state: str
    detail: str


@dataclass
class OnTheFlyCleanupReport:
    scanned_sessions: int = 0
    active_sessions: int = 0
    removed_sessions: int = 0
    errors: list[str] = field(default_factory=list)


class FileBackedBlockStore:
    """Reads and writes SAF2 encrypted payload data units without materializing the whole payload."""

    def __init__(
        self,
        container_service: EncryptedContainerService,
        access: ContainerAccessContext,
        max_cache_units: int = 64,
    ) -> None:
        if access.header.access_mode != container_service.ACCESS_MODE_BLOCK:
            raise BlockStoreError("Container is not configured for block-level on-the-fly access.")
        if access.header.logical_size is None:
            raise BlockStoreError("Block-level container metadata does not contain a logical size.")
        if access.header.allocation_map_b64 is None:
            raise BlockStoreError("Block-level container metadata does not contain an allocation map.")

        self.container_service = container_service
        self.access = access
        self.container_path = access.container_path
        self.logical_size = access.header.logical_size
        self.data_unit_size = access.header.data_unit_size
        self.unit_count = access.header.payload_len // access.header.data_unit_size
        self._allocation_map = bytearray(base64.b64decode(access.header.allocation_map_b64))
        self._cache: OrderedDict[int, bytes] = OrderedDict()
        self._max_cache_units = max(0, max_cache_units)
        self._header_dirty = False
        self._closed = False
        self._lock = threading.RLock()
        self._file = self.container_path.open("r+b")

    def read(self, offset: int, length: int) -> bytes:
        with self._lock:
            self._ensure_open()
            self._validate_range(offset, length, allow_empty=True)
            if length == 0:
                return b""

            result = bytearray()
            position = offset
            remaining = length
            while remaining:
                unit_index = position // self.data_unit_size
                unit_offset = position % self.data_unit_size
                take = min(remaining, self.data_unit_size - unit_offset)
                unit_plaintext = self._read_plaintext_unit(unit_index)
                result.extend(unit_plaintext[unit_offset : unit_offset + take])
                position += take
                remaining -= take
            return bytes(result)

    def write(self, offset: int, data: bytes) -> None:
        with self._lock:
            self._ensure_open()
            self._validate_range(offset, len(data), allow_empty=True)
            if not data:
                return

            source_offset = 0
            position = offset
            remaining = len(data)
            while remaining:
                unit_index = position // self.data_unit_size
                unit_offset = position % self.data_unit_size
                take = min(remaining, self.data_unit_size - unit_offset)

                if unit_offset == 0 and take == self.data_unit_size:
                    unit_plaintext = data[source_offset : source_offset + take]
                else:
                    current = bytearray(self._read_plaintext_unit(unit_index))
                    current[unit_offset : unit_offset + take] = data[source_offset : source_offset + take]
                    unit_plaintext = bytes(current)

                self._write_plaintext_unit(unit_index, unit_plaintext)
                self._set_allocated(unit_index)
                self._put_cache(unit_index, unit_plaintext)

                source_offset += take
                position += take
                remaining -= take

    def flush(self) -> None:
        with self._lock:
            self._ensure_open()
            self._file.flush()
            os.fsync(self._file.fileno())

            if not self._header_dirty:
                return

            self.access.header.allocation_map_b64 = base64.b64encode(bytes(self._allocation_map)).decode("ascii")
            self.container_service._rewrite_header_preserving_payload(
                self.container_path,
                self.access.header,
                self.access.hik,
                expected_header_len=len(self.access.header_bytes),
            )
            self._header_dirty = False

    def close(self, flush: bool = True) -> None:
        with self._lock:
            if self._closed:
                return
            try:
                if flush:
                    self.flush()
            finally:
                self._file.close()
                self._cache.clear()
                self._closed = True

    def _read_plaintext_unit(self, unit_index: int) -> bytes:
        cached = self._cache.get(unit_index)
        if cached is not None:
            self._cache.move_to_end(unit_index)
            return cached

        if not self._is_allocated(unit_index):
            plaintext = b"\x00" * self.data_unit_size
            self._put_cache(unit_index, plaintext)
            return plaintext

        self._file.seek(self.access.payload_offset + unit_index * self.data_unit_size)
        ciphertext = self._file.read(self.data_unit_size)
        if len(ciphertext) != self.data_unit_size:
            raise BlockStoreError("Encrypted data unit is truncated.")

        plaintext = self._decrypt_unit(ciphertext, unit_index)
        self._put_cache(unit_index, plaintext)
        return plaintext

    def _write_plaintext_unit(self, unit_index: int, plaintext: bytes) -> None:
        if len(plaintext) != self.data_unit_size:
            raise BlockStoreError("Plaintext data unit has an unexpected size.")

        ciphertext = self._encrypt_unit(plaintext, unit_index)
        if len(ciphertext) != self.data_unit_size:
            raise BlockStoreError("Encrypted data unit has an unexpected size.")

        self._file.seek(self.access.payload_offset + unit_index * self.data_unit_size)
        written = self._file.write(ciphertext)
        if written != len(ciphertext):
            raise BlockStoreError("Failed to write a complete encrypted data unit.")

    def _encrypt_unit(self, plaintext: bytes, unit_index: int) -> bytes:
        crypto = self.container_service.crypto
        return crypto.encrypt_xts_unit(plaintext, self.access.dek_xts, unit_index, self.data_unit_size)

    def _decrypt_unit(self, ciphertext: bytes, unit_index: int) -> bytes:
        crypto = self.container_service.crypto
        return crypto.decrypt_xts_unit(ciphertext, self.access.dek_xts, unit_index, self.data_unit_size)

    def _is_allocated(self, unit_index: int) -> bool:
        byte_index = unit_index // 8
        bit_index = unit_index % 8
        return bool(self._allocation_map[byte_index] & (1 << bit_index))

    def _set_allocated(self, unit_index: int) -> None:
        byte_index = unit_index // 8
        bit_index = unit_index % 8
        mask = 1 << bit_index
        if not self._allocation_map[byte_index] & mask:
            self._allocation_map[byte_index] |= mask
            self._header_dirty = True

    def _put_cache(self, unit_index: int, plaintext: bytes) -> None:
        if self._max_cache_units <= 0:
            return
        self._cache[unit_index] = plaintext
        self._cache.move_to_end(unit_index)
        while len(self._cache) > self._max_cache_units:
            self._cache.popitem(last=False)

    def _validate_range(self, offset: int, length: int, allow_empty: bool = False) -> None:
        if offset < 0 or length < 0:
            raise ValueError("Offset and length must be non-negative.")
        if length == 0 and allow_empty:
            return
        if offset >= self.logical_size or offset + length > self.logical_size:
            raise ValueError("Requested range is outside the logical container size.")

    def _ensure_open(self) -> None:
        if self._closed:
            raise BlockStoreError("Block store session is closed.")


class OnTheFlyContainerSession:
    def __init__(self, manager: "OnTheFlySessionManager", record: OnTheFlySessionRecord, store: FileBackedBlockStore) -> None:
        self.manager = manager
        self.record = record
        self.store = store
        self._closed = False
        self._lock = threading.RLock()

    @property
    def logical_size(self) -> int:
        return self.store.logical_size

    @property
    def data_unit_size(self) -> int:
        return self.store.data_unit_size

    def read(self, offset: int, length: int) -> bytes:
        with self._lock:
            self._ensure_open()
            return self.store.read(offset, length)

    def write(self, offset: int, data: bytes) -> None:
        with self._lock:
            self._ensure_open()
            try:
                self.store.write(offset, data)
            except Exception:
                self._abort_after_failure()
                raise

    def flush(self) -> None:
        with self._lock:
            self._ensure_open()
            try:
                self.store.flush()
            except Exception:
                self._abort_after_failure()
                raise

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            try:
                self.store.close(flush=True)
            finally:
                self._closed = True
                self.manager._forget_session(self.record.container_path)

    def abort(self) -> None:
        with self._lock:
            if self._closed:
                return
            self.store.close(flush=False)
            self._closed = True
            self.manager._forget_session(self.record.container_path)

    def __enter__(self) -> "OnTheFlyContainerSession":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        if exc_type is None:
            self.close()
        else:
            self.abort()

    def _abort_after_failure(self) -> None:
        try:
            self.store.close(flush=False)
        finally:
            self._closed = True
            self.manager._forget_session(self.record.container_path)

    def _ensure_open(self) -> None:
        if self._closed:
            raise BlockStoreError("On-the-fly session is closed.")


class OnTheFlySessionManager:
    """Coordinates block-level sessions and prevents parallel access to one container."""

    STATE_FILE = Path(__file__).resolve().parent / ".onthefly_sessions.json"

    def __init__(
        self,
        container_service: EncryptedContainerService | None = None,
        state_file: Path | None = None,
    ) -> None:
        self.container_service = container_service or EncryptedContainerService()
        self.STATE_FILE = state_file or self.STATE_FILE
        self._state_lock = threading.RLock()
        self._sessions: dict[str, OnTheFlyContainerSession] = {}

    def create_container(self, container_path: Path, credential: str, logical_size: int) -> None:
        self.container_service.create_block_container(container_path, logical_size, credential)

    def open_session(
        self,
        container_path: Path,
        credential: str,
        max_cache_units: int = 64,
    ) -> OnTheFlyContainerSession:
        resolved_container = container_path.resolve()
        access = self.container_service.open_container_access(resolved_container, credential)
        if access.header.access_mode != self.container_service.ACCESS_MODE_BLOCK:
            raise ContainerFormatError("Container is a legacy whole-file payload container, not an on-the-fly block store.")

        with self._state_lock:
            sessions = self._load_sessions()
            session_key = self._session_key(resolved_container)
            existing = sessions.get(session_key)
            if existing is not None:
                status = self._status_from_payload(existing)
                if status.state == "active":
                    raise BlockStoreError(f"This container already has an active on-the-fly session: {resolved_container}")
                sessions.pop(session_key, None)

            record = OnTheFlySessionRecord(
                container_path=str(resolved_container),
                session_id=uuid.uuid4().hex,
                pid=os.getpid(),
                opened_at=datetime.now(timezone.utc).isoformat(),
                logical_size=access.header.logical_size or access.header.payload_len,
                data_unit_size=access.header.data_unit_size,
            )
            store = FileBackedBlockStore(self.container_service, access, max_cache_units=max_cache_units)
            session = OnTheFlyContainerSession(self, record, store)
            sessions[session_key] = asdict(record)
            self._save_sessions(sessions)
            self._sessions[session_key] = session
            return session

    def close_session(self, container_path: Path) -> None:
        session_key = self._session_key(container_path.resolve())
        with self._state_lock:
            session = self._sessions.get(session_key)
        if session is not None:
            session.close()
            return
        self._forget_session(str(container_path.resolve()))

    def list_sessions(self) -> list[OnTheFlySessionRecord]:
        return [status.session for status in self.inspect_sessions() if status.state == "active"]

    def inspect_sessions(self) -> list[OnTheFlySessionStatus]:
        with self._state_lock:
            return [self._status_from_payload(payload) for payload in self._load_sessions().values()]

    def cleanup_stale_sessions(self) -> OnTheFlyCleanupReport:
        with self._state_lock:
            sessions = self._load_sessions()
            kept: dict[str, dict[str, object]] = {}
            report = OnTheFlyCleanupReport()

            for session_key, payload in sessions.items():
                report.scanned_sessions += 1
                try:
                    status = self._status_from_payload(payload)
                except BlockStoreError as exc:
                    report.removed_sessions += 1
                    report.errors.append(f"Invalid on-the-fly session record removed: {session_key} ({exc})")
                    continue

                if status.state == "active":
                    report.active_sessions += 1
                    kept[session_key] = payload
                    continue

                report.removed_sessions += 1

            self._save_sessions(kept)
            return report

    def _forget_session(self, container_path: str) -> None:
        session_key = self._session_key(Path(container_path))
        with self._state_lock:
            self._sessions.pop(session_key, None)
            sessions = self._load_sessions()
            sessions.pop(session_key, None)
            self._save_sessions(sessions)

    def _load_sessions(self) -> dict[str, dict[str, object]]:
        if not self.STATE_FILE.exists():
            return {}
        try:
            return json.loads(self.STATE_FILE.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise BlockStoreError("Failed to read on-the-fly session state.") from exc

    def _save_sessions(self, sessions: dict[str, dict[str, object]]) -> None:
        self.STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.STATE_FILE.write_text(json.dumps(sessions, indent=2, ensure_ascii=False), encoding="utf-8")

    def _status_from_payload(self, payload: dict[str, object]) -> OnTheFlySessionStatus:
        try:
            record = OnTheFlySessionRecord(
                container_path=str(payload["container_path"]),
                session_id=str(payload["session_id"]),
                pid=int(payload["pid"]),
                opened_at=str(payload["opened_at"]),
                logical_size=int(payload["logical_size"]),
                data_unit_size=int(payload["data_unit_size"]),
                state=str(payload.get("state", "active")),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise BlockStoreError("On-the-fly session record has an invalid format.") from exc

        if record.state != "active":
            return OnTheFlySessionStatus(record, "stale", f"Session state is {record.state}.")
        if not self._is_pid_running(record.pid):
            return OnTheFlySessionStatus(record, "stale", f"Owner process {record.pid} is no longer running.")
        return OnTheFlySessionStatus(record, "active", "Session owner process is running.")

    def _session_key(self, container_path: Path) -> str:
        return str(container_path.resolve()).casefold()

    def _is_pid_running(self, pid: int) -> bool:
        if pid <= 0:
            return False
        if pid == os.getpid():
            return True
        if os.name != "nt":
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return False
            except PermissionError:
                return True
            return True

        process_query_limited_information = 0x1000
        still_active = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(process_query_limited_information, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)) == 0:
                return False
            return exit_code.value == still_active
        finally:
            kernel32.CloseHandle(handle)
