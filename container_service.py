from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import hmac
import json
import os
import struct
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap

from crypto_wrapper import CryptoWrapper


class ContainerFormatError(RuntimeError):
    """Виникає коли зашифрований контейнер деформується."""


@dataclass
class KeyslotRecord:
    slot_id: int
    status: str
    algorithm: str
    wrap_algorithm: str
    salt_b64: str
    memory_cost_kib: int
    time_cost: int
    parallelism: int
    wrapped_mvk_b64: str


@dataclass
class ContainerHeader:
    container_id: str
    created_at: str
    payload_len: int
    data_unit_size: int
    hkdf_salt_b64: str
    keyslots: list[KeyslotRecord]
    header_format_version: int = 2
    cipher_algorithm: str = "AES-256-XTS"
    header_mac_algorithm: str = "HMAC-SHA256"
    kdf_algorithm: str = "Argon2id"
    kdf_policy_version: int = 2
    key_wrap_algorithm: str = "AES-KW-256"
    flags: list[str] = field(default_factory=list)
    access_mode: str = "whole-file"
    access_scheme_version: int = 1
    logical_size: int | None = None
    payload_offset: int | None = None
    allocation_map_b64: str | None = None
    header_padding: str | None = None


@dataclass
class ContainerAccessContext:
    container_path: Path
    preheader: tuple[bytes, int, int]
    header_bytes: bytes
    header: ContainerHeader
    header_mac: bytes
    payload_offset: int
    payload_end: int
    mvk: bytes
    dek_xts: bytes
    hik: bytes


class EncryptedContainerService:
    """Handles container serialization, key derivation, key wrapping, and payload encryption."""

    MAGIC = b"SAF2"
    VERSION = 2
    PREHEADER_STRUCT = struct.Struct(">4sHI")
    BACKUP_FOOTER_MAGIC = b"SBK2"
    BACKUP_FOOTER_STRUCT = struct.Struct(">4sI")
    HEADER_FORMAT_VERSION = 2
    CIPHER_ALGORITHM = "AES-256-XTS"
    HEADER_MAC_ALGORITHM = "HMAC-SHA256"
    KDF_ALGORITHM = "Argon2id"
    KDF_POLICY_VERSION = 2
    KEY_WRAP_ALGORITHM = "AES-KW-256"
    BACKUP_HEADER_FLAG = "backup-header"
    ON_THE_FLY_FLAG = "on-the-fly"
    SPARSE_PAYLOAD_FLAG = "sparse-payload"
    ACCESS_MODE_WHOLE_FILE = "whole-file"
    ACCESS_MODE_BLOCK = "block"
    ACCESS_SCHEME_VERSION = 1
    HEADER_PADDING_SIZE = 64 * 1024
    MVK_SIZE = 32
    KEK_SIZE = 32
    DEK_XTS_SIZE = 64
    HIK_SIZE = 32
    HKDF_SALT_SIZE = 32
    HEADER_MAC_SIZE = 32
    DATA_UNIT_SIZE = 4096
    ARGON2_MEMORY_COST_KIB = 128 * 1024
    ARGON2_TIME_COST = 3
    ARGON2_PARALLELISM = 2
    ARGON2_SALT_SIZE = 16

    def __init__(self) -> None:
        self.crypto = CryptoWrapper()

    def create_container(
        self,
        output_path: Path,
        plaintext: bytes,
        credential: str,
        additional_credentials: list[str] | None = None,
    ) -> None:
        del output_path, plaintext, credential, additional_credentials
        raise ContainerFormatError(
            "Legacy whole-file container creation is disabled. Use create_block_container() for on-the-fly storage."
        )

    def create_block_container(
        self,
        output_path: Path,
        logical_size: int,
        credential: str,
        additional_credentials: list[str] | None = None,
        data_unit_size: int | None = None,
    ) -> None:
        if not credential:
            raise ValueError("Container credential cannot be empty.")

        unit_size = data_unit_size or self.DATA_UNIT_SIZE
        if logical_size <= 0:
            raise ValueError("Logical size must be greater than zero.")
        if unit_size < 16 or unit_size % 16 != 0:
            raise ValueError("Data unit size must be a positive multiple of 16 bytes.")

        output_path.parent.mkdir(parents=True, exist_ok=True)
        if output_path.exists():
            raise FileExistsError(f"Container file already exists: {output_path}")

        payload_len = self._round_up(logical_size, unit_size)
        unit_count = payload_len // unit_size
        allocation_map = b"\x00" * self._allocation_map_size(unit_count)

        credentials = [credential]
        if additional_credentials:
            credentials.extend(item for item in additional_credentials if item and item not in credentials)

        mvk = os.urandom(self.MVK_SIZE)
        hkdf_salt = os.urandom(self.HKDF_SALT_SIZE)
        header = ContainerHeader(
            container_id=os.urandom(16).hex(),
            created_at=datetime.now(timezone.utc).isoformat(),
            payload_len=payload_len,
            data_unit_size=unit_size,
            hkdf_salt_b64=base64.b64encode(hkdf_salt).decode("ascii"),
            keyslots=self._build_keyslots(mvk, credentials),
            flags=[self.BACKUP_HEADER_FLAG, self.ON_THE_FLY_FLAG, self.SPARSE_PAYLOAD_FLAG],
            access_mode=self.ACCESS_MODE_BLOCK,
            access_scheme_version=self.ACCESS_SCHEME_VERSION,
            logical_size=logical_size,
            allocation_map_b64=base64.b64encode(allocation_map).decode("ascii"),
            header_padding="0" * self.HEADER_PADDING_SIZE,
        )
        self._write_sparse_block_container(output_path, header, mvk)

    def decrypt_container(self, container_path: Path, credential: str) -> bytes:
        del container_path, credential
        raise ContainerFormatError(
            "Legacy whole-file decryption is disabled. Use open_container_access() through the block store session API."
        )

    def add_keyslot(self, container_path: Path, existing_credential: str, new_credential: str) -> None:
        if not new_credential:
            raise ValueError("New credential cannot be empty.")

        access = self.open_container_access(container_path, existing_credential)
        next_slot_id = max((slot.slot_id for slot in access.header.keyslots), default=-1) + 1
        access.header.keyslots.append(self._build_single_keyslot(access.mvk, new_credential, next_slot_id))
        self._rewrite_header_preserving_payload(
            container_path,
            access.header,
            access.hik,
            expected_header_len=len(access.header_bytes),
        )

    def open_container_access(self, container_path: Path, credential: str) -> ContainerAccessContext:
        if not credential:
            raise ValueError("Container credential cannot be empty.")
        if not container_path.exists():
            raise FileNotFoundError(f"Container file not found: {container_path}")

        preheader, header_bytes, header, header_mac, payload_offset = self._read_container_header_from_file(container_path)
        mvk = self._unlock_mvk(header, header_bytes, header_mac, credential)
        dek_xts, hik = self._derive_subkeys(mvk, base64.b64decode(header.hkdf_salt_b64))
        return ContainerAccessContext(
            container_path=container_path,
            preheader=preheader,
            header_bytes=header_bytes,
            header=header,
            header_mac=header_mac,
            payload_offset=payload_offset,
            payload_end=payload_offset + header.payload_len,
            mvk=mvk,
            dek_xts=dek_xts,
            hik=hik,
        )

    def _build_keyslots(self, mvk: bytes, credentials: list[str]) -> list[KeyslotRecord]:
        return [self._build_single_keyslot(mvk, credential, slot_id) for slot_id, credential in enumerate(credentials)]

    def _build_single_keyslot(self, mvk: bytes, credential: str, slot_id: int) -> KeyslotRecord:
        salt = os.urandom(self.ARGON2_SALT_SIZE)
        kek = self._derive_kek(credential, salt, self.ARGON2_MEMORY_COST_KIB, self.ARGON2_TIME_COST, self.ARGON2_PARALLELISM)
        wrapped_mvk = aes_key_wrap(kek, mvk)
        return KeyslotRecord(
            slot_id=slot_id,
            status="active",
            algorithm=self.KDF_ALGORITHM,
            wrap_algorithm=self.KEY_WRAP_ALGORITHM,
            salt_b64=base64.b64encode(salt).decode("ascii"),
            memory_cost_kib=self.ARGON2_MEMORY_COST_KIB,
            time_cost=self.ARGON2_TIME_COST,
            parallelism=self.ARGON2_PARALLELISM,
            wrapped_mvk_b64=base64.b64encode(wrapped_mvk).decode("ascii"),
        )

    def _write_sparse_block_container(self, output_path: Path, header: ContainerHeader, mvk: bytes) -> None:
        hkdf_salt = base64.b64decode(header.hkdf_salt_b64)
        _, hik = self._derive_subkeys(mvk, hkdf_salt)
        if header.payload_offset is None:
            header.payload_offset = 1
        self._normalize_header_for_write(header)
        header_bytes, payload_offset = self._serialize_header_with_payload_offset(header)
        header_mac = hmac.new(hik, header_bytes, hashlib.sha256).digest()

        preheader = self.PREHEADER_STRUCT.pack(self.MAGIC, self.VERSION, len(header_bytes))
        primary_header = preheader + header_bytes + header_mac
        backup_header = primary_header
        backup_footer = self.BACKUP_FOOTER_STRUCT.pack(self.BACKUP_FOOTER_MAGIC, len(backup_header))

        with output_path.open("wb") as target:
            self._mark_sparse_file(target)
            target.write(primary_header)
            target.seek(payload_offset + header.payload_len)
            target.write(backup_header)
            target.write(backup_footer)
            target.flush()
            os.fsync(target.fileno())

    def _unlock_mvk(self, header: ContainerHeader, header_bytes: bytes, header_mac: bytes, credential: str) -> bytes:
        hkdf_salt = base64.b64decode(header.hkdf_salt_b64)

        for slot in header.keyslots:
            if slot.status != "active":
                continue

            salt = base64.b64decode(slot.salt_b64)
            kek = self._derive_kek(credential, salt, slot.memory_cost_kib, slot.time_cost, slot.parallelism)
            wrapped_mvk = base64.b64decode(slot.wrapped_mvk_b64)

            try:
                mvk = aes_key_unwrap(kek, wrapped_mvk)
            except InvalidUnwrap:
                continue

            _, hik = self._derive_subkeys(mvk, hkdf_salt)
            expected_mac = hmac.new(hik, header_bytes, hashlib.sha256).digest()
            if hmac.compare_digest(header_mac, expected_mac):
                return mvk

        raise ContainerFormatError("Failed to unlock the container. The credential is incorrect or the header was modified.")

    def _derive_kek(
        self,
        credential: str,
        salt: bytes,
        memory_cost_kib: int,
        time_cost: int,
        parallelism: int,
    ) -> bytes:
        return hash_secret_raw(
            secret=credential.encode("utf-8"),
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_cost_kib,
            parallelism=parallelism,
            hash_len=self.KEK_SIZE,
            type=Type.ID,
        )

    def _derive_subkeys(self, mvk: bytes, hkdf_salt: bytes) -> tuple[bytes, bytes]:
        dek_xts = HKDF(
            algorithm=hashes.SHA256(),
            length=self.DEK_XTS_SIZE,
            salt=hkdf_salt,
            info=b"safile/dek/xts",
        ).derive(mvk)
        hik = HKDF(
            algorithm=hashes.SHA256(),
            length=self.HIK_SIZE,
            salt=hkdf_salt,
            info=b"safile/header/hmac",
        ).derive(mvk)
        return dek_xts, hik

    def _is_on_the_fly_header(self, header: ContainerHeader) -> bool:
        return header.access_mode == self.ACCESS_MODE_BLOCK or self.ON_THE_FLY_FLAG in header.flags

    def _round_up(self, value: int, unit: int) -> int:
        return ((value + unit - 1) // unit) * unit

    def _allocation_map_size(self, unit_count: int) -> int:
        return (unit_count + 7) // 8

    def _serialize_header_with_payload_offset(self, header: ContainerHeader) -> tuple[bytes, int]:
        for _ in range(8):
            header_bytes = self._serialize_header(header)
            payload_offset = self.PREHEADER_STRUCT.size + len(header_bytes) + self.HEADER_MAC_SIZE
            if header.payload_offset == payload_offset:
                return header_bytes, payload_offset
            header.payload_offset = payload_offset

        raise ContainerFormatError("Failed to stabilize SAF2 payload offset metadata.")

    def _serialize_header_preserving_size(self, header: ContainerHeader, expected_header_len: int) -> bytes:
        header.payload_offset = self.PREHEADER_STRUCT.size + expected_header_len + self.HEADER_MAC_SIZE

        if header.header_padding is None:
            header_bytes = self._serialize_header(header)
            if len(header_bytes) != expected_header_len:
                raise ContainerFormatError("SAF2 header size changed; payload would have to be moved.")
            return header_bytes

        header.header_padding = ""
        base_header_bytes = self._serialize_header(header)
        padding_len = expected_header_len - len(base_header_bytes)
        if padding_len < 0:
            raise ContainerFormatError("SAF2 reserved header padding is exhausted.")
        header.header_padding = "0" * padding_len
        header_bytes = self._serialize_header(header)
        if len(header_bytes) != expected_header_len:
            raise ContainerFormatError("Failed to preserve SAF2 header size.")
        return header_bytes

    def _rewrite_header_preserving_payload(
        self,
        container_path: Path,
        header: ContainerHeader,
        hik: bytes,
        expected_header_len: int,
    ) -> None:
        self._normalize_header_for_write(header)
        header_bytes = self._serialize_header_preserving_size(header, expected_header_len)
        header_mac = hmac.new(hik, header_bytes, hashlib.sha256).digest()

        preheader = self.PREHEADER_STRUCT.pack(self.MAGIC, self.VERSION, len(header_bytes))
        header_record = preheader + header_bytes + header_mac
        backup_footer = self.BACKUP_FOOTER_STRUCT.pack(self.BACKUP_FOOTER_MAGIC, len(header_record))
        payload_offset = self.PREHEADER_STRUCT.size + len(header_bytes) + self.HEADER_MAC_SIZE

        with container_path.open("r+b") as target:
            target.seek(0)
            target.write(header_record)
            target.seek(payload_offset + header.payload_len)
            target.write(header_record)
            target.write(backup_footer)
            target.flush()
            os.fsync(target.fileno())

    def _mark_sparse_file(self, target) -> None:
        if os.name != "nt":
            return

        import msvcrt

        fsctl_set_sparse = 0x000900C4
        bytes_returned = ctypes.c_ulong(0)
        handle = msvcrt.get_osfhandle(target.fileno())
        result = ctypes.windll.kernel32.DeviceIoControl(
            ctypes.c_void_p(handle),
            fsctl_set_sparse,
            None,
            0,
            None,
            0,
            ctypes.byref(bytes_returned),
            None,
        )
        if result == 0:
            raise OSError("Failed to mark the block-level container file as sparse.")

    def _read_container_header_from_file(
        self,
        container_path: Path,
    ) -> tuple[tuple[bytes, int, int], bytes, ContainerHeader, bytes, int]:
        file_size = container_path.stat().st_size
        with container_path.open("rb") as source:
            try:
                preheader_bytes = source.read(self.PREHEADER_STRUCT.size)
                preheader, header_bytes, header, header_mac, payload_offset = self._parse_header_record(
                    preheader_bytes + self._read_header_tail(source, preheader_bytes),
                    "SAF2 primary header",
                )
                self._validate_payload_offset(header, payload_offset)
                self._validate_trailing_header_copy_from_file(
                    source,
                    file_size,
                    payload_offset,
                    header,
                    header_bytes,
                    header_mac,
                )
                return preheader, header_bytes, header, header_mac, payload_offset
            except ContainerFormatError as primary_error:
                backup_record = self._read_backup_header_record_from_file(source, file_size)
                if backup_record is None:
                    if preheader_bytes[:4] != self.MAGIC:
                        raise ContainerFormatError("Unsupported container format.") from primary_error
                    raise primary_error

                preheader, header_bytes, header, header_mac, _ = self._parse_header_record(
                    backup_record,
                    "SAF2 backup header",
                )
                payload_offset = self.PREHEADER_STRUCT.size + len(header_bytes) + self.HEADER_MAC_SIZE
                self._validate_payload_offset(header, payload_offset)
                self._validate_trailing_header_copy_from_file(
                    source,
                    file_size,
                    payload_offset,
                    header,
                    header_bytes,
                    header_mac,
                )
                return preheader, header_bytes, header, header_mac, payload_offset

    def _read_header_tail(self, source, preheader_bytes: bytes) -> bytes:
        if len(preheader_bytes) < self.PREHEADER_STRUCT.size:
            raise ContainerFormatError("Container is too small to contain a valid SAF2 header.")
        magic, version, header_len = self.PREHEADER_STRUCT.unpack(preheader_bytes)
        if magic != self.MAGIC:
            raise ContainerFormatError("Unsupported SAF2 primary header magic.")
        if version != self.VERSION:
            raise ContainerFormatError(f"Unsupported SAF2 primary header version: {version}")
        if header_len <= 0:
            raise ContainerFormatError("Invalid SAF2 primary header length.")
        tail = source.read(header_len + self.HEADER_MAC_SIZE)
        if len(tail) != header_len + self.HEADER_MAC_SIZE:
            raise ContainerFormatError("SAF2 primary header is truncated.")
        return tail

    def _extract_payload_and_validate_backup(
        self,
        container_bytes: bytes,
        payload_offset: int,
        header: ContainerHeader,
        header_bytes: bytes,
        header_mac: bytes,
    ) -> bytes:
        payload_end = payload_offset + header.payload_len
        if len(container_bytes) < payload_end:
            raise ContainerFormatError("SAF2 payload is truncated.")

        payload_ciphertext = container_bytes[payload_offset:payload_end]
        trailing_bytes = container_bytes[payload_end:]
        self._validate_trailing_header_copy(trailing_bytes, header_bytes, header_mac, header)
        return payload_ciphertext

    def _read_primary_header_record(
        self,
        container_bytes: bytes,
    ) -> tuple[tuple[bytes, int, int], bytes, ContainerHeader, bytes, int]:
        if len(container_bytes) < self.PREHEADER_STRUCT.size + self.HEADER_MAC_SIZE:
            raise ContainerFormatError("Container is too small to contain a valid SAF2 header.")

        return self._parse_header_record(container_bytes, "SAF2 primary header")

    def _parse_header_record(
        self,
        source_bytes: bytes,
        location: str,
    ) -> tuple[tuple[bytes, int, int], bytes, ContainerHeader, bytes, int]:
        magic, version, header_len = self.PREHEADER_STRUCT.unpack(source_bytes[: self.PREHEADER_STRUCT.size])
        if magic != self.MAGIC:
            raise ContainerFormatError(f"Unsupported {location} magic.")
        if version != self.VERSION:
            raise ContainerFormatError(f"Unsupported {location} version: {version}")
        if header_len <= 0:
            raise ContainerFormatError(f"Invalid {location} length.")

        offset = self.PREHEADER_STRUCT.size
        header_end = offset + header_len
        mac_end = header_end + self.HEADER_MAC_SIZE
        if len(source_bytes) < mac_end:
            raise ContainerFormatError(f"{location} is truncated.")

        header_bytes = source_bytes[offset:header_end]
        header_mac = source_bytes[header_end:mac_end]

        header = self._deserialize_header(header_bytes)
        self._validate_header(header)

        return (magic, version, header_len), header_bytes, header, header_mac, mac_end

    def _serialize_header(self, header: ContainerHeader) -> bytes:
        payload = {
            "format": "SAF2",
            "header_format_version": header.header_format_version,
            "container_id": header.container_id,
            "created_at": header.created_at,
            "payload_len": header.payload_len,
            "data_unit_size": header.data_unit_size,
            "cipher_algorithm": header.cipher_algorithm,
            "header_mac_algorithm": header.header_mac_algorithm,
            "kdf_algorithm": header.kdf_algorithm,
            "kdf_policy_version": header.kdf_policy_version,
            "key_wrap_algorithm": header.key_wrap_algorithm,
            "flags": header.flags,
            "access_mode": header.access_mode,
            "access_scheme_version": header.access_scheme_version,
            "logical_size": header.logical_size,
            "payload_offset": header.payload_offset,
            "hkdf_salt_b64": header.hkdf_salt_b64,
            "keyslots": [asdict(slot) for slot in header.keyslots],
        }
        if header.allocation_map_b64 is not None:
            payload["allocation_map_b64"] = header.allocation_map_b64
        if header.header_padding is not None:
            payload["header_padding"] = header.header_padding
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def _deserialize_header(self, header_bytes: bytes) -> ContainerHeader:
        try:
            payload = json.loads(header_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ContainerFormatError("SAF2 header is not valid JSON.") from exc

        try:
            if str(payload["format"]) != "SAF2":
                raise ContainerFormatError("SAF2 header format marker is invalid.")
            flags = payload["flags"]
            if not isinstance(flags, list):
                raise ContainerFormatError("SAF2 header flags must be a list.")

            return ContainerHeader(
                container_id=str(payload["container_id"]),
                created_at=str(payload["created_at"]),
                payload_len=int(payload["payload_len"]),
                data_unit_size=int(payload["data_unit_size"]),
                hkdf_salt_b64=str(payload["hkdf_salt_b64"]),
                keyslots=[KeyslotRecord(**slot) for slot in payload["keyslots"]],
                header_format_version=int(payload["header_format_version"]),
                cipher_algorithm=str(payload["cipher_algorithm"]),
                header_mac_algorithm=str(payload["header_mac_algorithm"]),
                kdf_algorithm=str(payload["kdf_algorithm"]),
                kdf_policy_version=int(payload["kdf_policy_version"]),
                key_wrap_algorithm=str(payload["key_wrap_algorithm"]),
                flags=[str(flag) for flag in flags],
                access_mode=str(payload.get("access_mode", self.ACCESS_MODE_WHOLE_FILE)),
                access_scheme_version=int(payload.get("access_scheme_version", self.ACCESS_SCHEME_VERSION)),
                logical_size=int(payload["logical_size"]) if payload.get("logical_size") is not None else None,
                payload_offset=int(payload["payload_offset"]) if payload.get("payload_offset") is not None else None,
                allocation_map_b64=str(payload["allocation_map_b64"]) if payload.get("allocation_map_b64") is not None else None,
                header_padding=str(payload["header_padding"]) if payload.get("header_padding") is not None else None,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ContainerFormatError("SAF2 header has an invalid structure.") from exc

    def _normalize_header_for_write(self, header: ContainerHeader) -> None:
        header.header_format_version = self.HEADER_FORMAT_VERSION
        header.cipher_algorithm = self.CIPHER_ALGORITHM
        header.header_mac_algorithm = self.HEADER_MAC_ALGORITHM
        header.kdf_algorithm = self.KDF_ALGORITHM
        header.kdf_policy_version = self.KDF_POLICY_VERSION
        header.key_wrap_algorithm = self.KEY_WRAP_ALGORITHM
        header.access_scheme_version = self.ACCESS_SCHEME_VERSION
        if self.BACKUP_HEADER_FLAG not in header.flags:
            header.flags.append(self.BACKUP_HEADER_FLAG)
        self._validate_header(header)

    def _validate_header(self, header: ContainerHeader) -> None:
        if header.header_format_version != self.HEADER_FORMAT_VERSION:
            raise ContainerFormatError(f"Unsupported SAF2 header format version: {header.header_format_version}")
        if header.cipher_algorithm != self.CIPHER_ALGORITHM:
            raise ContainerFormatError(f"Unsupported SAF2 cipher algorithm: {header.cipher_algorithm}")
        if header.header_mac_algorithm != self.HEADER_MAC_ALGORITHM:
            raise ContainerFormatError(f"Unsupported SAF2 header MAC algorithm: {header.header_mac_algorithm}")
        if header.kdf_algorithm != self.KDF_ALGORITHM:
            raise ContainerFormatError(f"Unsupported SAF2 KDF algorithm: {header.kdf_algorithm}")
        if header.kdf_policy_version != self.KDF_POLICY_VERSION:
            raise ContainerFormatError(f"Unsupported SAF2 KDF policy version: {header.kdf_policy_version}")
        if header.key_wrap_algorithm != self.KEY_WRAP_ALGORITHM:
            raise ContainerFormatError(f"Unsupported SAF2 key wrap algorithm: {header.key_wrap_algorithm}")
        if header.access_mode not in {self.ACCESS_MODE_WHOLE_FILE, self.ACCESS_MODE_BLOCK}:
            raise ContainerFormatError(f"Unsupported SAF2 access mode: {header.access_mode}")
        if header.access_scheme_version != self.ACCESS_SCHEME_VERSION:
            raise ContainerFormatError(f"Unsupported SAF2 access scheme version: {header.access_scheme_version}")
        if header.access_mode != self.ACCESS_MODE_BLOCK or self.ON_THE_FLY_FLAG not in header.flags:
            raise ContainerFormatError("Legacy whole-file SAF2 containers are not supported.")
        if self.BACKUP_HEADER_FLAG not in header.flags:
            raise ContainerFormatError("SAF2 backup header flag is required.")
        if header.payload_len <= 0 or header.payload_len % 16 != 0:
            raise ContainerFormatError("Invalid SAF2 payload length.")
        if header.data_unit_size < 16 or header.data_unit_size % 16 != 0:
            raise ContainerFormatError("Invalid SAF2 data unit size.")
        if self._is_on_the_fly_header(header):
            if header.access_mode != self.ACCESS_MODE_BLOCK:
                raise ContainerFormatError("SAF2 on-the-fly containers must use block access mode.")
            if header.logical_size is None or header.logical_size <= 0:
                raise ContainerFormatError("SAF2 on-the-fly containers require a positive logical size.")
            if header.logical_size > header.payload_len:
                raise ContainerFormatError("SAF2 logical size cannot exceed physical payload length.")
            if header.payload_len % header.data_unit_size != 0:
                raise ContainerFormatError("SAF2 block payload length must be a multiple of data unit size.")
            if header.payload_offset is None or header.payload_offset <= 0:
                raise ContainerFormatError("SAF2 on-the-fly containers require payload offset metadata.")
            if not header.allocation_map_b64:
                raise ContainerFormatError("SAF2 on-the-fly containers require an allocation map.")
            try:
                allocation_map = base64.b64decode(header.allocation_map_b64, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise ContainerFormatError("SAF2 allocation map is not valid Base64.") from exc
            unit_count = header.payload_len // header.data_unit_size
            if len(allocation_map) != self._allocation_map_size(unit_count):
                raise ContainerFormatError("SAF2 allocation map has an unexpected size.")
        elif header.access_mode != self.ACCESS_MODE_WHOLE_FILE:
            raise ContainerFormatError("SAF2 non-block containers must use whole-file access mode.")
        if not header.keyslots:
            raise ContainerFormatError("SAF2 header does not contain any keyslots.")

        try:
            hkdf_salt = base64.b64decode(header.hkdf_salt_b64, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ContainerFormatError("SAF2 header contains an invalid HKDF salt.") from exc
        if len(hkdf_salt) != self.HKDF_SALT_SIZE:
            raise ContainerFormatError("SAF2 HKDF salt has an unexpected size.")

        for slot in header.keyslots:
            if slot.algorithm != self.KDF_ALGORITHM:
                raise ContainerFormatError(f"Unsupported SAF2 keyslot KDF algorithm: {slot.algorithm}")
            if slot.wrap_algorithm != self.KEY_WRAP_ALGORITHM:
                raise ContainerFormatError(f"Unsupported SAF2 keyslot wrap algorithm: {slot.wrap_algorithm}")
            if slot.memory_cost_kib <= 0 or slot.time_cost <= 0 or slot.parallelism <= 0:
                raise ContainerFormatError("SAF2 keyslot contains invalid Argon2id parameters.")

    def _validate_trailing_header_copy(
        self,
        trailing_bytes: bytes,
        header_bytes: bytes,
        header_mac: bytes,
        header: ContainerHeader,
    ) -> None:
        if not trailing_bytes:
            raise ContainerFormatError("SAF2 backup header is missing.")

        expected_backup_len = self.PREHEADER_STRUCT.size + len(header_bytes) + self.HEADER_MAC_SIZE
        expected_trailing_len = expected_backup_len + self.BACKUP_FOOTER_STRUCT.size
        if len(trailing_bytes) != expected_trailing_len:
            raise ContainerFormatError("Unexpected trailing data after SAF2 payload.")

        backup_record = self._read_backup_header_record(trailing_bytes)
        if backup_record is None:
            raise ContainerFormatError("SAF2 backup header footer is missing or invalid.")

        _, backup_header_bytes, _, backup_header_mac, _ = self._parse_header_record(
            backup_record,
            "SAF2 backup header",
        )
        if len(backup_header_bytes) != len(header_bytes):
            raise ContainerFormatError("SAF2 backup header length does not match the primary header.")

        if not hmac.compare_digest(backup_header_bytes, header_bytes):
            raise ContainerFormatError("SAF2 backup header does not match the primary header.")
        if not hmac.compare_digest(backup_header_mac, header_mac):
            raise ContainerFormatError("SAF2 backup header MAC does not match the primary header MAC.")

    def _validate_trailing_header_copy_from_file(
        self,
        source,
        file_size: int,
        payload_offset: int,
        header: ContainerHeader,
        header_bytes: bytes,
        header_mac: bytes,
    ) -> None:
        payload_end = payload_offset + header.payload_len
        if file_size < payload_end:
            raise ContainerFormatError("Корисне навантаження SAF2 скорочено.")
        if file_size == payload_end:
            raise ContainerFormatError("Резервний заголовок SAF2 відсутній.")

        expected_backup_len = self.PREHEADER_STRUCT.size + len(header_bytes) + self.HEADER_MAC_SIZE
        expected_file_size = payload_end + expected_backup_len + self.BACKUP_FOOTER_STRUCT.size
        if file_size != expected_file_size:
            raise ContainerFormatError("Несподівані залишкові дані після корисного навантаження SAF2.")

        backup_record = self._read_backup_header_record_from_file(source, file_size)
        if backup_record is None:
            raise ContainerFormatError("Резервний заголовок SAF2 відсутній або недійсний.")

        _, backup_header_bytes, _, backup_header_mac, _ = self._parse_header_record(
            backup_record,
            "SAF2 backup header",
        )
        if len(backup_header_bytes) != len(header_bytes):
            raise ContainerFormatError("Довжина резервного заголовка SAF2 не збігається з основним заголовком.")
        if not hmac.compare_digest(backup_header_bytes, header_bytes):
            raise ContainerFormatError("Резервний заголовок SAF2 не збігається з основним заголовком.")
        if not hmac.compare_digest(backup_header_mac, header_mac):
            raise ContainerFormatError("Резервний MAC для SAF2 не збігається з основним MAC.")

    def _read_backup_header_record(self, source_bytes: bytes) -> bytes | None:
        if len(source_bytes) < self.BACKUP_FOOTER_STRUCT.size:
            return None

        footer_start = len(source_bytes) - self.BACKUP_FOOTER_STRUCT.size
        footer_magic, backup_len = self.BACKUP_FOOTER_STRUCT.unpack(source_bytes[footer_start:])
        if footer_magic != self.BACKUP_FOOTER_MAGIC:
            return None

        minimum_backup_len = self.PREHEADER_STRUCT.size + self.HEADER_MAC_SIZE
        if backup_len < minimum_backup_len or backup_len > footer_start:
            raise ContainerFormatError("Резервна копія SAF2 містить недійсну довжину.")

        backup_start = footer_start - backup_len
        return source_bytes[backup_start:footer_start]

    def _read_backup_header_record_from_file(self, source, file_size: int) -> bytes | None:
        if file_size < self.BACKUP_FOOTER_STRUCT.size:
            return None

        footer_start = file_size - self.BACKUP_FOOTER_STRUCT.size
        source.seek(footer_start)
        footer = source.read(self.BACKUP_FOOTER_STRUCT.size)
        if len(footer) != self.BACKUP_FOOTER_STRUCT.size:
            return None

        footer_magic, backup_len = self.BACKUP_FOOTER_STRUCT.unpack(footer)
        if footer_magic != self.BACKUP_FOOTER_MAGIC:
            return None

        minimum_backup_len = self.PREHEADER_STRUCT.size + self.HEADER_MAC_SIZE
        if backup_len < minimum_backup_len or backup_len > footer_start:
            raise ContainerFormatError("Резервна копія SAF2 містить недійсну довжину.")

        backup_start = footer_start - backup_len
        source.seek(backup_start)
        backup_record = source.read(backup_len)
        if len(backup_record) != backup_len:
            raise ContainerFormatError("Резервний заголовок SAF2 обрізано.")
        return backup_record

    def _validate_payload_offset(self, header: ContainerHeader, payload_offset: int) -> None:
        if header.payload_offset is not None and header.payload_offset != payload_offset:
            raise ContainerFormatError("Метадані зміщення корисного навантаження SAF2 не збігаються з заголовком.")

    def _peek_magic(self, container_path: Path) -> bytes:
        try:
            with container_path.open("rb") as source:
                return source.read(4)
        except OSError as exc:
            raise ContainerFormatError(f"Не зміг прочитати magic контейнера з {container_path}") from exc
