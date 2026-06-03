from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from block_store_service import OnTheFlyContainerSession


class SafileFilesystemError(RuntimeError):
    """Виникає коли модель користувацької файлової системи SAFILE не може завершити операцію."""


FILE_ATTRIBUTE_READONLY = 0x00000001
FILE_ATTRIBUTE_HIDDEN = 0x00000002
FILE_ATTRIBUTE_SYSTEM = 0x00000004
FILE_ATTRIBUTE_DIRECTORY = 0x00000010
FILE_ATTRIBUTE_ARCHIVE = 0x00000020
FILE_ATTRIBUTE_NORMAL = 0x00000080
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF


@dataclass
class SafileExtent:
    logical_offset: int
    physical_offset: int
    length: int
    sequence: int


@dataclass
class SafileNode:
    path: str
    kind: str
    file_attributes: int
    creation_time: int
    last_access_time: int
    last_write_time: int
    change_time: int
    index_number: int
    file_size: int = 0
    allocation_size: int = 0
    extents: list[SafileExtent] = field(default_factory=list)

    @property
    def is_directory(self) -> bool:
        return self.kind == "dir"

    def to_file_info(self) -> dict[str, int]:
        attributes = self.file_attributes
        if self.is_directory:
            attributes |= FILE_ATTRIBUTE_DIRECTORY
        elif not attributes:
            attributes = FILE_ATTRIBUTE_ARCHIVE
        return {
            "file_attributes": attributes,
            "allocation_size": 0 if self.is_directory else self.allocation_size,
            "file_size": 0 if self.is_directory else self.file_size,
            "creation_time": self.creation_time,
            "last_access_time": self.last_access_time,
            "last_write_time": self.last_write_time,
            "change_time": self.change_time,
            "index_number": self.index_number,
        }


class SafileFilesystem:
    """
    A small persistent filesystem model stored inside the encrypted block store.

    The first fixed-size region contains a JSON catalog. File contents are written to
    encrypted block-store offsets after that region. Writes are extent-based, so random
    overwrites never require materializing the whole container or whole file.
    """

    MAGIC = b"SAFILE-FS2\n"
    CATALOG_REGION_SIZE = 4 * 1024 * 1024
    VERSION = 2

    def __init__(self, session: OnTheFlyContainerSession) -> None:
        self.session = session
        if session.logical_size <= self.CATALOG_REGION_SIZE + session.data_unit_size:
            raise SafileFilesystemError("Container is too small for the encrypted filesystem catalog.")

        self._lock = threading.RLock()
        self._nodes: dict[str, SafileNode] = {}
        self._next_index_number = 1
        self._next_sequence = 1
        self._next_physical_offset = self._round_up(self.CATALOG_REGION_SIZE, session.data_unit_size)
        self._dirty = False
        self._load_or_initialize()

    def get_volume_info(self, volume_label: str = "SAFILE") -> dict[str, int | str]:
        with self._lock:
            total_size = self.session.logical_size - self.CATALOG_REGION_SIZE
            free_size = max(0, self.session.logical_size - self._next_physical_offset)
            return {
                "total_size": total_size,
                "free_size": free_size,
                "volume_label": volume_label,
            }

    def get_file_info(self, path: str) -> dict[str, int]:
        with self._lock:
            return self._get_node(path).to_file_info()

    def list_directory(self, path: str, marker: str | None = None) -> list[dict[str, object]]:
        with self._lock:
            directory = self._get_node(path)
            if not directory.is_directory:
                raise SafileFilesystemError("Path is not a directory.")

            marker_key = marker.casefold() if marker else None
            rows: list[dict[str, object]] = []
            for node in sorted(self._children_of(directory.path), key=lambda item: self._basename(item.path).casefold()):
                name = self._basename(node.path)
                if marker_key is not None and name.casefold() <= marker_key:
                    continue
                row = {"file_name": name}
                row.update(node.to_file_info())
                rows.append(row)
            return rows

    def get_dir_info_by_name(self, directory_path: str, file_name: str) -> dict[str, object]:
        with self._lock:
            child_path = self._join(directory_path, file_name)
            node = self._get_node(child_path)
            info: dict[str, object] = {"file_name": self._basename(node.path)}
            info.update(node.to_file_info())
            return info

    def create(
        self,
        path: str,
        is_directory: bool,
        file_attributes: int = 0,
        allocation_size: int = 0,
    ) -> dict[str, int]:
        with self._lock:
            normalized = self._normalize_new_path(path)
            if self._find_path(normalized) is not None:
                raise SafileFilesystemError("File already exists.")
            parent = self._get_node(self._parent_path(normalized))
            if not parent.is_directory:
                raise SafileFilesystemError("Parent path is not a directory.")

            now = self._filetime_now()
            attributes = int(file_attributes or 0)
            if is_directory:
                attributes |= FILE_ATTRIBUTE_DIRECTORY
            else:
                attributes = self._normalize_file_attributes(attributes)

            node = SafileNode(
                path=normalized,
                kind="dir" if is_directory else "file",
                file_attributes=attributes,
                creation_time=now,
                last_access_time=now,
                last_write_time=now,
                change_time=now,
                index_number=self._allocate_index_number(),
                allocation_size=0 if is_directory else self._round_up(max(0, allocation_size), self.session.data_unit_size),
            )
            self._nodes[self._key(node.path)] = node
            self._touch(parent, write=False)
            self._mark_dirty()
            self._save_catalog()
            return node.to_file_info()

    def read_file(self, path: str, offset: int, length: int) -> bytes:
        with self._lock:
            node = self._get_node(path)
            if node.is_directory:
                raise SafileFilesystemError("Cannot read from a directory.")
            if offset < 0 or length < 0:
                raise ValueError("Offset and length must be non-negative.")
            if length == 0 or offset >= node.file_size:
                return b""

            end = min(node.file_size, offset + length)
            result = bytearray()
            position = offset
            while position < end:
                extent = self._latest_extent_covering(node, position)
                if extent is None:
                    next_extent_start = self._next_extent_start_after(node, position, end)
                    take = next_extent_start - position
                    result.extend(b"\x00" * take)
                else:
                    take = min(end - position, extent.logical_offset + extent.length - position)
                    physical = extent.physical_offset + (position - extent.logical_offset)
                    result.extend(self.session.read(physical, take))
                position += take

            node.last_access_time = self._filetime_now()
            self._mark_dirty()
            return bytes(result)

    def write_file(
        self,
        path: str,
        data: bytes,
        offset: int,
        write_to_end: bool = False,
        constrained_io: bool = False,
    ) -> int:
        with self._lock:
            node = self._get_node(path)
            if node.is_directory:
                raise SafileFilesystemError("Cannot write to a directory.")
            if offset < 0:
                raise ValueError("Offset must be non-negative.")
            if write_to_end:
                offset = node.file_size
            if constrained_io:
                if offset >= node.file_size:
                    return 0
                data = data[: max(0, node.file_size - offset)]
            if not data:
                return 0

            physical = self._allocate_physical_range(len(data))
            self.session.write(physical, data)

            node.extents.append(
                SafileExtent(
                    logical_offset=offset,
                    physical_offset=physical,
                    length=len(data),
                    sequence=self._allocate_sequence(),
                )
            )
            node.file_size = max(node.file_size, offset + len(data))
            node.allocation_size = max(
                node.allocation_size,
                self._round_up(node.file_size, self.session.data_unit_size),
            )
            self._touch(node, write=True)
            self._mark_dirty()
            self._save_catalog()
            return len(data)

    def overwrite_file(self, path: str, file_attributes: int = 0, allocation_size: int = 0) -> dict[str, int]:
        with self._lock:
            node = self._get_node(path)
            if node.is_directory:
                raise SafileFilesystemError("Cannot overwrite a directory.")
            node.extents.clear()
            node.file_size = 0
            node.allocation_size = self._round_up(max(0, allocation_size), self.session.data_unit_size)
            if file_attributes != INVALID_FILE_ATTRIBUTES:
                node.file_attributes = self._normalize_file_attributes(file_attributes)
            self._touch(node, write=True)
            self._mark_dirty()
            self._save_catalog()
            return node.to_file_info()

    def set_file_size(self, path: str, new_size: int, set_allocation_size: bool = False) -> dict[str, int]:
        with self._lock:
            node = self._get_node(path)
            if node.is_directory:
                raise SafileFilesystemError("Cannot resize a directory.")
            if new_size < 0:
                raise ValueError("File size must be non-negative.")
            if set_allocation_size:
                node.allocation_size = self._round_up(new_size, self.session.data_unit_size)
            else:
                node.file_size = new_size
                node.allocation_size = max(node.allocation_size, self._round_up(new_size, self.session.data_unit_size))
                self._trim_extents(node, new_size)
            self._touch(node, write=True)
            self._mark_dirty()
            self._save_catalog()
            return node.to_file_info()

    def set_basic_info(
        self,
        path: str,
        file_attributes: int = INVALID_FILE_ATTRIBUTES,
        creation_time: int = 0,
        last_access_time: int = 0,
        last_write_time: int = 0,
        change_time: int = 0,
    ) -> dict[str, int]:
        with self._lock:
            node = self._get_node(path)
            if file_attributes != INVALID_FILE_ATTRIBUTES:
                attributes = int(file_attributes)
                if node.is_directory:
                    attributes |= FILE_ATTRIBUTE_DIRECTORY
                else:
                    attributes = self._normalize_file_attributes(attributes)
                node.file_attributes = attributes
            if creation_time:
                node.creation_time = int(creation_time)
            if last_access_time:
                node.last_access_time = int(last_access_time)
            if last_write_time:
                node.last_write_time = int(last_write_time)
            if change_time:
                node.change_time = int(change_time)
            else:
                node.change_time = self._filetime_now()
            self._mark_dirty()
            self._save_catalog()
            return node.to_file_info()

    def can_delete(self, path: str) -> None:
        with self._lock:
            node = self._get_node(path)
            if node.path == "/":
                raise SafileFilesystemError("Root directory cannot be deleted.")
            if node.is_directory and list(self._children_of(node.path)):
                raise SafileFilesystemError("Directory is not empty.")

    def delete(self, path: str) -> None:
        with self._lock:
            node = self._get_node(path)
            self.can_delete(node.path)
            parent = self._get_node(self._parent_path(node.path))
            self._nodes.pop(self._key(node.path), None)
            self._touch(parent, write=False)
            self._mark_dirty()
            self._save_catalog()

    def rename(self, old_path: str, new_path: str, replace_if_exists: bool = False) -> dict[str, int]:
        with self._lock:
            old_node = self._get_node(old_path)
            normalized_new = self._normalize_new_path(new_path)
            if old_node.path == "/":
                raise SafileFilesystemError("Root directory cannot be renamed.")
            if old_node.is_directory and self._is_descendant(normalized_new, old_node.path):
                raise SafileFilesystemError("Directory cannot be moved into itself.")

            new_parent = self._get_node(self._parent_path(normalized_new))
            if not new_parent.is_directory:
                raise SafileFilesystemError("Destination parent is not a directory.")

            existing_path = self._find_path(normalized_new)
            if existing_path is not None:
                existing = self._get_node(existing_path)
                if not replace_if_exists:
                    raise SafileFilesystemError("Destination already exists.")
                if existing.is_directory or old_node.is_directory:
                    raise SafileFilesystemError("Replacing directories is not supported.")
                self._nodes.pop(self._key(existing.path), None)

            old_prefix = old_node.path.rstrip("/") + "/"
            moved_nodes = [node for node in self._nodes.values() if node.path == old_node.path or node.path.startswith(old_prefix)]
            for node in sorted(moved_nodes, key=lambda item: len(item.path)):
                suffix = "" if node.path == old_node.path else node.path[len(old_node.path) :]
                self._nodes.pop(self._key(node.path), None)
                node.path = normalized_new + suffix
                self._touch(node, write=False)
                self._nodes[self._key(node.path)] = node

            self._touch(new_parent, write=False)
            self._mark_dirty()
            self._save_catalog()
            return self._get_node(normalized_new).to_file_info()

    def flush(self) -> None:
        with self._lock:
            if self._dirty:
                self._save_catalog()
            self.session.flush()

    def _load_or_initialize(self) -> None:
        raw_region = self.session.read(0, self.CATALOG_REGION_SIZE)
        if raw_region == b"\x00" * self.CATALOG_REGION_SIZE:
            now = self._filetime_now()
            root = SafileNode(
                path="/",
                kind="dir",
                file_attributes=FILE_ATTRIBUTE_DIRECTORY,
                creation_time=now,
                last_access_time=now,
                last_write_time=now,
                change_time=now,
                index_number=self._allocate_index_number(),
            )
            self._nodes = {self._key(root.path): root}
            self._mark_dirty()
            self._save_catalog()
            return

        if not raw_region.startswith(self.MAGIC):
            raise SafileFilesystemError("Encrypted filesystem catalog is missing or corrupted.")

        length_start = len(self.MAGIC)
        length_end = length_start + 8
        payload_len = int.from_bytes(raw_region[length_start:length_end], "big")
        if payload_len <= 0 or payload_len > self.CATALOG_REGION_SIZE - length_end:
            raise SafileFilesystemError("Encrypted filesystem catalog length is invalid.")

        try:
            payload = json.loads(raw_region[length_end : length_end + payload_len].decode("utf-8"))
            if int(payload["version"]) != self.VERSION:
                raise SafileFilesystemError("Unsupported encrypted filesystem catalog version.")
            self._next_index_number = int(payload["next_index_number"])
            self._next_sequence = int(payload.get("next_sequence", 1))
            self._next_physical_offset = int(payload["next_physical_offset"])
            nodes: dict[str, SafileNode] = {}
            for item in payload["nodes"]:
                node = SafileNode(
                    path=str(item["path"]),
                    kind=str(item["kind"]),
                    file_attributes=int(item["file_attributes"]),
                    creation_time=int(item["creation_time"]),
                    last_access_time=int(item["last_access_time"]),
                    last_write_time=int(item["last_write_time"]),
                    change_time=int(item["change_time"]),
                    index_number=int(item["index_number"]),
                    file_size=int(item.get("file_size", 0)),
                    allocation_size=int(item.get("allocation_size", 0)),
                    extents=[
                        SafileExtent(
                            logical_offset=int(extent["logical_offset"]),
                            physical_offset=int(extent["physical_offset"]),
                            length=int(extent["length"]),
                            sequence=int(extent["sequence"]),
                        )
                        for extent in item.get("extents", [])
                    ],
                )
                nodes[self._key(node.path)] = node
        except (KeyError, TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SafileFilesystemError("Encrypted filesystem catalog JSON is invalid.") from exc

        if self._key("/") not in nodes or not nodes[self._key("/")].is_directory:
            raise SafileFilesystemError("Encrypted filesystem catalog does not contain a root directory.")
        self._nodes = nodes
        self._dirty = False

    def _save_catalog(self) -> None:
        payload = {
            "version": self.VERSION,
            "next_index_number": self._next_index_number,
            "next_sequence": self._next_sequence,
            "next_physical_offset": self._next_physical_offset,
            "nodes": [
                {
                    "path": node.path,
                    "kind": node.kind,
                    "file_attributes": node.file_attributes,
                    "creation_time": node.creation_time,
                    "last_access_time": node.last_access_time,
                    "last_write_time": node.last_write_time,
                    "change_time": node.change_time,
                    "index_number": node.index_number,
                    "file_size": node.file_size,
                    "allocation_size": node.allocation_size,
                    "extents": [
                        {
                            "logical_offset": extent.logical_offset,
                            "physical_offset": extent.physical_offset,
                            "length": extent.length,
                            "sequence": extent.sequence,
                        }
                        for extent in node.extents
                    ],
                }
                for node in sorted(self._nodes.values(), key=lambda item: item.path.casefold())
            ],
        }
        payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        length_start = len(self.MAGIC)
        length_end = length_start + 8
        if len(payload_bytes) > self.CATALOG_REGION_SIZE - length_end:
            raise SafileFilesystemError("Encrypted filesystem catalog region is full.")

        region = bytearray(self.CATALOG_REGION_SIZE)
        region[: len(self.MAGIC)] = self.MAGIC
        region[length_start:length_end] = len(payload_bytes).to_bytes(8, "big")
        region[length_end : length_end + len(payload_bytes)] = payload_bytes
        self.session.write(0, bytes(region))
        self._dirty = False

    def _allocate_physical_range(self, length: int) -> int:
        physical = self._next_physical_offset
        allocated = self._round_up(length, self.session.data_unit_size)
        next_offset = physical + allocated
        if next_offset > self.session.logical_size:
            raise SafileFilesystemError("Not enough free space in the encrypted volume.")
        self._next_physical_offset = next_offset
        return physical

    def _allocate_index_number(self) -> int:
        value = self._next_index_number
        self._next_index_number += 1
        return value

    def _allocate_sequence(self) -> int:
        value = self._next_sequence
        self._next_sequence += 1
        return value

    def _latest_extent_covering(self, node: SafileNode, logical_offset: int) -> SafileExtent | None:
        matches = [
            extent
            for extent in node.extents
            if extent.logical_offset <= logical_offset < extent.logical_offset + extent.length
        ]
        if not matches:
            return None
        return max(matches, key=lambda extent: extent.sequence)

    def _next_extent_start_after(self, node: SafileNode, logical_offset: int, end: int) -> int:
        starts = [extent.logical_offset for extent in node.extents if logical_offset < extent.logical_offset < end]
        return min(starts) if starts else end

    def _trim_extents(self, node: SafileNode, new_size: int) -> None:
        trimmed: list[SafileExtent] = []
        for extent in node.extents:
            if extent.logical_offset >= new_size:
                continue
            max_len = new_size - extent.logical_offset
            if extent.length > max_len:
                extent.length = max_len
            trimmed.append(extent)
        node.extents = trimmed

    def _children_of(self, path: str) -> list[SafileNode]:
        normalized = self._normalize_existing_or_new(path)
        return [
            node
            for node in self._nodes.values()
            if node.path != normalized and self._parent_path(node.path) == normalized
        ]

    def _get_node(self, path: str) -> SafileNode:
        existing = self._find_path(path)
        if existing is None:
            raise SafileFilesystemError("File or directory does not exist.")
        return self._nodes[self._key(existing)]

    def _find_path(self, path: str) -> str | None:
        normalized = self._normalize_existing_or_new(path)
        node = self._nodes.get(self._key(normalized))
        return node.path if node is not None else None

    def _normalize_new_path(self, path: str) -> str:
        normalized = self._normalize_existing_or_new(path)
        if normalized == "/":
            raise SafileFilesystemError("Root directory already exists.")
        return normalized

    def _normalize_existing_or_new(self, path: str) -> str:
        raw = str(path or "/").replace("\\", "/").strip()
        if raw in {"", ".", "/"}:
            return "/"
        parts = [part for part in raw.split("/") if part]
        if any(part in {".", ".."} for part in parts):
            raise ValueError("Path must not contain relative components.")
        return "/" + "/".join(parts)

    def _parent_path(self, path: str) -> str:
        normalized = self._normalize_existing_or_new(path)
        if normalized == "/":
            return "/"
        parent = str(PurePosixPath(normalized).parent)
        return "/" if parent == "." else parent

    def _basename(self, path: str) -> str:
        if path == "/":
            return ""
        return PurePosixPath(path).name

    def _join(self, directory_path: str, child_name: str) -> str:
        directory = self._normalize_existing_or_new(directory_path)
        child = child_name.replace("\\", "/").strip("/")
        if "/" in child or child in {"", ".", ".."}:
            raise ValueError("Directory child name is invalid.")
        return f"/{child}" if directory == "/" else f"{directory}/{child}"

    def _key(self, path: str) -> str:
        return self._normalize_existing_or_new(path).casefold()

    def _is_descendant(self, path: str, parent_path: str) -> bool:
        parent = parent_path.rstrip("/") + "/"
        return path.startswith(parent)

    def _touch(self, node: SafileNode, write: bool) -> None:
        now = self._filetime_now()
        node.change_time = now
        if write:
            node.last_write_time = now
        else:
            node.last_access_time = now

    def _mark_dirty(self) -> None:
        self._dirty = True

    def _normalize_file_attributes(self, attributes: int) -> int:
        attributes &= ~FILE_ATTRIBUTE_DIRECTORY
        if not attributes or attributes == FILE_ATTRIBUTE_NORMAL:
            return FILE_ATTRIBUTE_ARCHIVE
        return attributes

    def _round_up(self, value: int, unit: int) -> int:
        if value <= 0:
            return 0
        return ((value + unit - 1) // unit) * unit

    def _filetime_now(self) -> int:
        return int((time.time() + 11644473600) * 10_000_000)
