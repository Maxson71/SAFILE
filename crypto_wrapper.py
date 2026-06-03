from __future__ import annotations

import ctypes
from pathlib import Path


class CryptoError(RuntimeError):
    """Виникає, коли нативна криптобібліотека повертає помилку."""


class CryptoWrapper:
    """ctypes обгортає нативну криптобібліотеку."""

    ERROR_BUFFER_SIZE = 512
    GCM_TAG_SIZE = 16

    def __init__(self, library_path: str | Path | None = None) -> None:
        self.library_path = Path(library_path) if library_path else self._find_library()
        self._lib = ctypes.CDLL(str(self.library_path))
        self._configure_signatures()

    def encrypt(self, plaintext: bytes, key: bytes, nonce: bytes) -> bytes:
        return self.encrypt_gcm(plaintext, key, nonce)

    def decrypt(self, ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
        return self.decrypt_gcm(ciphertext, key, nonce)

    def encrypt_gcm(self, plaintext: bytes, key: bytes, nonce: bytes) -> bytes:
        return self._call_gcm_function("encrypt_data", plaintext, key, nonce, len(plaintext) + self.GCM_TAG_SIZE)

    def decrypt_gcm(self, ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
        if len(ciphertext) < self.GCM_TAG_SIZE:
            raise CryptoError("Шифротекст занадто короткий, щоб містити тег автентифікації GCM.")
        return self._call_gcm_function("decrypt_data", ciphertext, key, nonce, len(ciphertext) - self.GCM_TAG_SIZE)

    def encrypt_xts(
        self,
        plaintext: bytes,
        key: bytes,
        data_unit_number: int = 0,
        data_unit_size: int = 4096,
    ) -> bytes:
        del plaintext, key, data_unit_number, data_unit_size
        raise CryptoError("Цілий буфер XTS вимкнено. Використовуйте encrypt_xts_unit() для доступу на рівні блоків.")

    def decrypt_xts(
        self,
        ciphertext: bytes,
        key: bytes,
        data_unit_number: int = 0,
        data_unit_size: int = 4096,
    ) -> bytes:
        del ciphertext, key, data_unit_number, data_unit_size
        raise CryptoError("Цілий буфер XTS вимкнено. Використовуйте decrypt_xts_unit() для доступу на рівні блоків.")

    def encrypt_xts_unit(
        self,
        plaintext: bytes,
        key: bytes,
        data_unit_number: int,
        data_unit_size: int = 4096,
    ) -> bytes:
        return self._call_xts_unit_function(
            "encrypt_xts_unit",
            plaintext,
            key,
            data_unit_number,
            data_unit_size,
        )

    def decrypt_xts_unit(
        self,
        ciphertext: bytes,
        key: bytes,
        data_unit_number: int,
        data_unit_size: int = 4096,
    ) -> bytes:
        return self._call_xts_unit_function(
            "decrypt_xts_unit",
            ciphertext,
            key,
            data_unit_number,
            data_unit_size,
        )

    def _call_gcm_function(
        self,
        function_name: str,
        input_bytes: bytes,
        key: bytes,
        nonce: bytes,
        output_buffer_size: int,
    ) -> bytes:
        input_buffer = (ctypes.c_ubyte * len(input_bytes)).from_buffer_copy(input_bytes)
        key_buffer = (ctypes.c_ubyte * len(key)).from_buffer_copy(key)
        nonce_buffer = (ctypes.c_ubyte * len(nonce)).from_buffer_copy(nonce)
        output_buffer = (ctypes.c_ubyte * max(output_buffer_size, 1))()
        written = ctypes.c_int(0)
        error_buffer = ctypes.create_string_buffer(self.ERROR_BUFFER_SIZE)

        native_function = getattr(self._lib, function_name)
        result = native_function(
            input_buffer,
            len(input_bytes),
            key_buffer,
            len(key),
            nonce_buffer,
            len(nonce),
            output_buffer,
            ctypes.byref(written),
            error_buffer,
            self.ERROR_BUFFER_SIZE,
        )

        if result != 1:
            message = error_buffer.value.decode("utf-8", errors="replace") or "Native cryptographic operation failed."
            raise CryptoError(message)

        return bytes(output_buffer[: written.value])

    def _call_xts_unit_function(
        self,
        function_name: str,
        input_bytes: bytes,
        key: bytes,
        data_unit_number: int,
        data_unit_size: int,
    ) -> bytes:
        input_buffer = (ctypes.c_ubyte * len(input_bytes)).from_buffer_copy(input_bytes)
        key_buffer = (ctypes.c_ubyte * len(key)).from_buffer_copy(key)
        output_buffer = (ctypes.c_ubyte * max(len(input_bytes), 1))()
        written = ctypes.c_uint64(0)
        error_buffer = ctypes.create_string_buffer(self.ERROR_BUFFER_SIZE)

        native_function = getattr(self._lib, function_name)
        result = native_function(
            input_buffer,
            ctypes.c_uint64(len(input_bytes)),
            key_buffer,
            ctypes.c_uint64(len(key)),
            ctypes.c_uint64(data_unit_number),
            ctypes.c_uint64(data_unit_size),
            output_buffer,
            ctypes.byref(written),
            error_buffer,
            ctypes.c_uint64(self.ERROR_BUFFER_SIZE),
        )

        if result != 1:
            message = error_buffer.value.decode("utf-8", errors="replace") or "Native XTS unit operation failed."
            raise CryptoError(message)

        return bytes(output_buffer[: written.value])

    def _configure_signatures(self) -> None:
        byte_ptr = ctypes.POINTER(ctypes.c_ubyte)
        char_ptr = ctypes.POINTER(ctypes.c_char)

        for function_name in ("encrypt_data", "decrypt_data"):
            function = getattr(self._lib, function_name)
            function.argtypes = [
                byte_ptr,
                ctypes.c_int,
                byte_ptr,
                ctypes.c_int,
                byte_ptr,
                ctypes.c_int,
                byte_ptr,
                ctypes.POINTER(ctypes.c_int),
                char_ptr,
                ctypes.c_int,
            ]
            function.restype = ctypes.c_int

        for function_name in ("encrypt_xts_unit", "decrypt_xts_unit"):
            function = getattr(self._lib, function_name)
            function.argtypes = [
                byte_ptr,
                ctypes.c_uint64,
                byte_ptr,
                ctypes.c_uint64,
                ctypes.c_uint64,
                ctypes.c_uint64,
                byte_ptr,
                ctypes.POINTER(ctypes.c_uint64),
                char_ptr,
                ctypes.c_uint64,
            ]
            function.restype = ctypes.c_int

    def _find_library(self) -> Path:
        project_root = Path(__file__).resolve().parent
        candidates = [
            project_root / "build" / "secure_crypto.dll",
            project_root / "build" / "Release" / "secure_crypto.dll",
            project_root / "build" / "Debug" / "secure_crypto.dll",
            project_root / "build" / "secure_crypto.so",
            project_root / "build" / "libsecure_crypto.so",
            project_root / "build" / "Release" / "secure_crypto.so",
            project_root / "build" / "Release" / "libsecure_crypto.so",
            project_root / "build" / "secure_crypto.dylib",
            project_root / "build" / "libsecure_crypto.dylib",
        ]

        for candidate in candidates:
            if candidate.exists():
                return candidate

        searched_paths = "\n".join(str(path) for path in candidates)
        raise FileNotFoundError(f"Unable to locate the compiled crypto library. Checked:\n{searched_paths}")
