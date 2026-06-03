from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


class TokenEmulatorError(RuntimeError):
    """Виникає коли емульований апаратний токен виходить з ладу."""


def _require_text_field(payload: dict[str, object], field_name: str, context: str) -> str:
    value = payload.get(field_name)
    if not isinstance(value, str) or not value.strip():
        raise TokenEmulatorError(
            f"{context}: відсутнє або порожнє поле '{field_name}'. "
            "Створіть новий файл емулятора через пункт меню '4'."
        )
    return value


def _generate_keypair() -> dict[str, str]:
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_key_raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_key_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    return {
        "private_key_b64": base64.b64encode(private_key_raw).decode("ascii"),
        "public_key_b64": base64.b64encode(public_key_raw).decode("ascii"),
    }


def _load_private_key(private_key_b64: str) -> Ed25519PrivateKey:
    try:
        private_key_raw = base64.b64decode(private_key_b64, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise TokenEmulatorError("Файл токена містить пошкоджений private_key_b64.") from exc

    try:
        return Ed25519PrivateKey.from_private_bytes(private_key_raw)
    except ValueError as exc:
        raise TokenEmulatorError("Не вдалося відновити приватний ключ токена.") from exc


def _sign_challenge(private_key_b64: str, challenge: bytes) -> str:
    private_key = _load_private_key(private_key_b64)
    signature = private_key.sign(challenge)
    return base64.b64encode(signature).decode("ascii")


def _load_store(path: Path) -> dict[str, object]:
    if not path.exists():
        raise TokenEmulatorError(f"Файл емулятора токена не знайдено: {path}")

    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise TokenEmulatorError(f"Файл емулятора токена пошкоджений: {path}") from exc


def _validated_store(path: Path) -> dict[str, str]:
    payload = _load_store(path)
    return {
        "device_id": _require_text_field(payload, "device_id", "Файл токена"),
        "label": _require_text_field(payload, "label", "Файл токена"),
        "private_key_b64": _require_text_field(payload, "private_key_b64", "Файл токена"),
        "public_key_b64": _require_text_field(payload, "public_key_b64", "Файл токена"),
        "factor_secret_b64": _require_text_field(payload, "factor_secret_b64", "Файл токена"),
    }


def _save_store(path: Path, payload: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def create_token(path: Path, label: str) -> dict[str, str]:
    if path.exists():
        raise TokenEmulatorError(f"Файл емулятора вже існує: {path}")

    keypair = _generate_keypair()
    payload = {
        "version": "1",
        "algorithm": "Ed25519",
        "device_id": uuid.uuid4().hex,
        "label": label,
        "private_key_b64": keypair["private_key_b64"],
        "public_key_b64": keypair["public_key_b64"],
        "factor_secret_b64": base64.b64encode(os.urandom(32)).decode("ascii"),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    _save_store(path, payload)
    return {
        "device_id": payload["device_id"],
        "label": payload["label"],
        "public_key_b64": payload["public_key_b64"],
        "algorithm": payload["algorithm"],
        "store_path": str(path),
    }


def token_info(path: Path) -> dict[str, str]:
    payload = _validated_store(path)
    return {
        "device_id": payload["device_id"],
        "label": payload["label"],
        "public_key_b64": payload["public_key_b64"],
        "algorithm": "Ed25519",
        "store_path": str(path),
    }


def authenticate(path: Path, challenge_b64: str, container_id: str) -> dict[str, str]:
    payload = _validated_store(path)

    try:
        challenge = base64.b64decode(challenge_b64, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise TokenEmulatorError("Емулятор токена отримав некоректний challenge у Base64.") from exc

    signature_b64 = _sign_challenge(payload["private_key_b64"], challenge)

    try:
        factor_secret = base64.b64decode(payload["factor_secret_b64"], validate=True)
    except (ValueError, binascii.Error) as exc:
        raise TokenEmulatorError(
            "Файл токена містить пошкоджений factor_secret_b64. Створіть новий файл токена."
        ) from exc

    derived_secret = hmac.new(factor_secret, container_id.encode("utf-8"), hashlib.sha256).digest()

    return {
        "device_id": payload["device_id"],
        "label": payload["label"],
        "algorithm": "Ed25519",
        "signature_b64": signature_b64,
        "derived_secret_b64": base64.b64encode(derived_secret).decode("ascii"),
    }


def verify_signature(public_key_b64: str, challenge: bytes, signature_b64: str) -> None:
    try:
        public_key_raw = base64.b64decode(public_key_b64, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise TokenEmulatorError("Некоректний public_key_b64 токена.") from exc

    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise TokenEmulatorError("Некоректний signature_b64 токена.") from exc

    try:
        public_key = Ed25519PublicKey.from_public_bytes(public_key_raw)
        public_key.verify(signature, challenge)
    except ValueError as exc:
        raise TokenEmulatorError("Не вдалося відновити публічний ключ токена.") from exc
    except InvalidSignature as exc:
        raise TokenEmulatorError("Підпис challenge не пройшов перевірку.") from exc


def main() -> None:
    parser = argparse.ArgumentParser(description="Емулятор апаратного ключа для тестування MFA.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_parser = subparsers.add_parser("create", help="Створити новий файл емулятора токена.")
    create_parser.add_argument("--store", required=True, help="Шлях до файлу емулятора.")
    create_parser.add_argument("--label", default="DemoToken", help="Назва токена.")

    info_parser = subparsers.add_parser("info", help="Показати публічну інформацію про токен.")
    info_parser.add_argument("--store", required=True, help="Шлях до файлу емулятора.")

    auth_parser = subparsers.add_parser("authenticate", help="Підписати challenge та видати похідний секрет.")
    auth_parser.add_argument("--store", required=True, help="Шлях до файлу емулятора.")
    auth_parser.add_argument("--challenge", required=True, help="Challenge у Base64.")
    auth_parser.add_argument("--container-id", required=True, help="Ідентифікатор контейнера.")

    args = parser.parse_args()

    try:
        if args.command == "create":
            result = create_token(Path(args.store), args.label)
        elif args.command == "info":
            result = token_info(Path(args.store))
        else:
            result = authenticate(Path(args.store), args.challenge, args.container_id)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        raise SystemExit(1) from exc

    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
