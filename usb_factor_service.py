from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from auth_metadata import UsbFactorBinding
from crypto_wrapper import CryptoError, CryptoWrapper
from powershell_utils import PowerShellExecutionError, run_powershell_json


class UsbFactorError(RuntimeError):
    """Виникає при невдалій роботі USB-флеш-фактора."""


@dataclass
class UsbDevice:
    drive_letter: str
    root_path: str
    volume_label: str
    disk_model: str
    serial_number: str
    pnp_device_id: str
    hardware_id: str
    size: int
    free_space: int


class UsbFactorService:
    """Реєструє та перевіряє USB-фактор, прив'язаний до знімного апаратного ID пристрою."""

    KEYFILE_DIRECTORY = ".safile"
    WRAP_ITERATIONS = 200_000

    def __init__(self) -> None:
        self.crypto = CryptoWrapper()

    def list_usb_devices(self) -> list[UsbDevice]:
        if os.name != "nt":
            raise UsbFactorError("USB-фактор реалізовано лише для Windows.")

        script = """
$logicalDisks = Get-CimInstance Win32_LogicalDisk | Where-Object { $_.DriveType -eq 2 }
$result = @()
foreach ($drive in $logicalDisks) {
    $partition = Get-CimAssociatedInstance -InputObject $drive -Association Win32_LogicalDiskToPartition | Select-Object -First 1
    if ($null -eq $partition) { continue }

    $disk = Get-CimAssociatedInstance -InputObject $partition -Association Win32_DiskDriveToDiskPartition | Select-Object -First 1
    if ($null -eq $disk) { continue }

    $serial = (($disk.SerialNumber | Out-String).Trim())
    $hardwareId = if ([string]::IsNullOrWhiteSpace($serial)) { $disk.PNPDeviceID } else { $serial }

    $result += [pscustomobject]@{
        drive_letter = $drive.DeviceID.TrimEnd(':')
        root_path = "$($drive.DeviceID)\\"
        volume_label = $drive.VolumeName
        disk_model = $disk.Model
        serial_number = $serial
        pnp_device_id = $disk.PNPDeviceID
        hardware_id = $hardwareId
        size = [string]$drive.Size
        free_space = [string]$drive.FreeSpace
    }
}

if ($result.Count -eq 0) {
    '[]'
} else {
    $result | ConvertTo-Json -Depth 4 -Compress
}
"""
        try:
            raw_data = run_powershell_json(script)
        except PowerShellExecutionError as exc:
            raise UsbFactorError(f"Не вдалося зчитати USB-пристрої: {exc}") from exc

        if raw_data is None:
            return []

        records = raw_data if isinstance(raw_data, list) else [raw_data]
        devices: list[UsbDevice] = []
        for record in records:
            try:
                devices.append(
                    UsbDevice(
                        drive_letter=str(record["drive_letter"]).upper(),
                        root_path=str(record["root_path"]),
                        volume_label=str(record.get("volume_label") or ""),
                        disk_model=str(record.get("disk_model") or ""),
                        serial_number=str(record.get("serial_number") or ""),
                        pnp_device_id=str(record.get("pnp_device_id") or ""),
                        hardware_id=str(record.get("hardware_id") or ""),
                        size=int(record.get("size") or 0),
                        free_space=int(record.get("free_space") or 0),
                    )
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise UsbFactorError(f"Неможливо інтерпретувати дані USB-пристрою: {record}") from exc

        return devices

    def register_factor(self, container_id: str, password: str, device: UsbDevice) -> tuple[UsbFactorBinding, bytes]:
        if not password:
            raise ValueError("Пароль не може бути порожнім.")

        usb_secret = os.urandom(32)
        wrap_salt = os.urandom(16)
        wrap_nonce = os.urandom(12)
        wrap_key = self._derive_wrap_key(password, device.hardware_id, wrap_salt)
        ciphertext = self.crypto.encrypt(usb_secret, wrap_key, wrap_nonce)

        keyfile_payload = {
            "version": 1,
            "container_id": container_id,
            "wrap_salt": base64.b64encode(wrap_salt).decode("ascii"),
            "nonce": base64.b64encode(wrap_nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }

        keyfile_relative_path = f"{self.KEYFILE_DIRECTORY}\\{container_id}.usbkey"
        keyfile_path = Path(device.root_path) / self.KEYFILE_DIRECTORY / f"{container_id}.usbkey"
        keyfile_path.parent.mkdir(parents=True, exist_ok=True)
        keyfile_path.write_text(json.dumps(keyfile_payload, indent=2), encoding="utf-8")
        self._mark_hidden(keyfile_path.parent)
        self._mark_hidden(keyfile_path)

        binding = UsbFactorBinding(
            hardware_id_hash=self._hardware_id_hash(device.hardware_id),
            keyfile_relative_path=keyfile_relative_path,
            volume_label_hint=device.volume_label,
            device_model=device.disk_model,
            secret_digest=hashlib.sha256(usb_secret).hexdigest(),
        )
        return binding, usb_secret

    def load_registered_secret(self, password: str, binding: UsbFactorBinding) -> bytes:
        if not password:
            raise ValueError("Пароль не може бути порожнім.")

        devices = self.list_usb_devices()
        if not devices:
            raise UsbFactorError("Не знайдено жодної підключеної USB-флешки.")

        matching_device = None
        keyfile_path = None
        for device in devices:
            if self._hardware_id_hash(device.hardware_id) != binding.hardware_id_hash:
                continue

            matching_device = device
            candidate_path = Path(device.root_path) / Path(binding.keyfile_relative_path)
            if candidate_path.exists():
                keyfile_path = candidate_path
                break

        if matching_device is None:
            raise UsbFactorError(
                "Підключено USB-носії, але серед них немає флешки, зареєстрованої для цього контейнера."
            )
        if keyfile_path is None:
            raise UsbFactorError(
                "Зареєстровану USB-флешку знайдено, але keyfile для цього контейнера відсутній. "
                f"Очікуваний шлях на флешці: {binding.keyfile_relative_path}"
            )

        try:
            payload = json.loads(keyfile_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise UsbFactorError(f"USB-keyfile пошкоджений і не є коректним JSON: {keyfile_path}") from exc

        try:
            wrap_salt = base64.b64decode(payload["wrap_salt"], validate=True)
            wrap_nonce = base64.b64decode(payload["nonce"], validate=True)
            ciphertext = base64.b64decode(payload["ciphertext"], validate=True)
        except (KeyError, TypeError, ValueError, binascii.Error) as exc:
            raise UsbFactorError(f"USB-keyfile має неповний або некоректний формат: {keyfile_path}") from exc

        wrap_key = self._derive_wrap_key(password, matching_device.hardware_id, wrap_salt)
        try:
            usb_secret = self.crypto.decrypt(ciphertext, wrap_key, wrap_nonce)
        except CryptoError as exc:
            raise UsbFactorError(
                "Не вдалося розшифрувати USB-keyfile. Перевірте пароль і переконайтеся, "
                "що підключено саме зареєстровану флешку."
            ) from exc

        if hashlib.sha256(usb_secret).hexdigest() != binding.secret_digest:
            raise UsbFactorError("USB-keyfile не пройшов перевірку цілісності.")

        return usb_secret

    def is_registered_device_present(self, binding: UsbFactorBinding) -> bool:
        try:
            devices = self.list_usb_devices()
        except UsbFactorError:
            return False

        for device in devices:
            if self._hardware_id_hash(device.hardware_id) != binding.hardware_id_hash:
                continue

            candidate_path = Path(device.root_path) / Path(binding.keyfile_relative_path)
            if candidate_path.exists():
                return True

        return False

    def _derive_wrap_key(self, password: str, hardware_id: str, wrap_salt: bytes) -> bytes:
        combined_password = password.encode("utf-8") + self._normalize_hardware_id(hardware_id).encode("utf-8")
        return hashlib.pbkdf2_hmac("sha256", combined_password, wrap_salt, self.WRAP_ITERATIONS, dklen=32)

    def _hardware_id_hash(self, hardware_id: str) -> str:
        return hashlib.sha256(self._normalize_hardware_id(hardware_id).encode("utf-8")).hexdigest()

    def _normalize_hardware_id(self, hardware_id: str) -> str:
        normalized = hardware_id.strip().upper()
        if not normalized:
            raise UsbFactorError("Не вдалося визначити hardware ID USB-пристрою.")
        return normalized

    def _mark_hidden(self, path: Path) -> None:
        try:
            subprocess.run(["attrib", "+h", "+s", str(path)], capture_output=True, text=True, check=False)
        except OSError:
            pass
