from __future__ import annotations

import unittest

from crypto_wrapper import CryptoError
from gui_support import safe_error_message, sanitize_error_text


class GuiSupportTests(unittest.TestCase):
    def test_error_sanitizer_hides_paths_and_long_identifiers(self) -> None:
        message = (
            r"Failed at C:\Users\Alice\Documents\vaults\work.sfc "
            "with id 0123456789abcdef0123456789abcdef"
        )

        sanitized = sanitize_error_text(message)

        self.assertNotIn("Alice", sanitized)
        self.assertNotIn("0123456789abcdef0123456789abcdef", sanitized)
        self.assertIn("[шлях]", sanitized)
        self.assertIn("[id]", sanitized)

    def test_crypto_errors_do_not_include_raw_details(self) -> None:
        message = safe_error_message(CryptoError("bad tag for secret material 0123456789abcdef0123456789abcdef"))

        self.assertIn("Криптографічна перевірка не пройшла", message)
        self.assertNotIn("secret material", message)
        self.assertNotIn("0123456789abcdef0123456789abcdef", message)


if __name__ == "__main__":
    unittest.main()
