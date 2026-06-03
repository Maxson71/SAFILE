from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path


class MetadataError(RuntimeError):
    """Виникає коли метадані MFA не можна завантажити або зберегти."""


@dataclass
class UsbFactorBinding:
    hardware_id_hash: str
    keyfile_relative_path: str
    volume_label_hint: str
    device_model: str
    secret_digest: str


@dataclass
class TokenFactorBinding:
    provider: str
    device_id: str
    device_label: str
    public_key_b64: str
    derived_secret_digest: str
    emulator_hint_path: str
    credential_id_b64: str = ""
    credential_data_b64: str = ""
    rp_id: str = ""
    origin: str = ""
    hmac_salt_b64: str = ""
    hmac_secret_mode: str = ""
    presence_secret_b64: str = ""
    aaguid: str = ""
    user_handle_b64: str = ""


@dataclass
class ContainerSecurityProfile:
    version: int
    container_id: str
    created_at: str
    factor_mode: str
    usb_factor: UsbFactorBinding | None
    token_factor: TokenFactorBinding | None

    @classmethod
    def new(
        cls,
        container_id: str,
        factor_mode: str,
        usb_factor: UsbFactorBinding | None = None,
        token_factor: TokenFactorBinding | None = None,
    ) -> "ContainerSecurityProfile":
        return cls(
            version=1,
            container_id=container_id,
            created_at=datetime.now(timezone.utc).isoformat(),
            factor_mode=factor_mode,
            usb_factor=usb_factor,
            token_factor=token_factor,
        )


class MetadataStore:
    """Stores and loads container sidecar MFA metadata."""

    def metadata_path_for(self, container_path: Path) -> Path:
        return container_path.with_suffix(container_path.suffix + ".mfa.json")

    def save_profile(self, container_path: Path, profile: ContainerSecurityProfile) -> Path:
        metadata_path = self.metadata_path_for(container_path)
        payload = {
            "version": profile.version,
            "container_id": profile.container_id,
            "created_at": profile.created_at,
            "factor_mode": profile.factor_mode,
            "usb_factor": asdict(profile.usb_factor) if profile.usb_factor else None,
            "token_factor": asdict(profile.token_factor) if profile.token_factor else None,
        }
        metadata_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return metadata_path

    def load_profile(self, container_path: Path) -> ContainerSecurityProfile:
        metadata_path = self.metadata_path_for(container_path)
        if not metadata_path.exists():
            raise MetadataError(f"Файл MFA-метаданих не знайдено: {metadata_path}")

        try:
            payload = json.loads(metadata_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise MetadataError(f"Пошкоджений файл MFA-метаданих: {metadata_path}") from exc

        try:
            return ContainerSecurityProfile(
                version=int(payload["version"]),
                container_id=str(payload["container_id"]),
                created_at=str(payload["created_at"]),
                factor_mode=str(payload["factor_mode"]),
                usb_factor=UsbFactorBinding(**payload["usb_factor"]) if payload.get("usb_factor") else None,
                token_factor=TokenFactorBinding(**payload["token_factor"]) if payload.get("token_factor") else None,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise MetadataError(f"Неповний або некоректний формат MFA-метаданих: {metadata_path}") from exc
