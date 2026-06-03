from __future__ import annotations

import unittest
from pathlib import Path

from ui import _resolve_managed_path


RUNTIME_DIR = Path(__file__).resolve().parent / ".runtime"


class UiPathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        RUNTIME_DIR.mkdir(exist_ok=True)

    def test_bare_container_name_goes_to_managed_directory(self) -> None:
        directory = RUNTIME_DIR / "containers"

        path = _resolve_managed_path("work_disk", directory, ".sfc")

        self.assertEqual(path, directory / "work_disk.sfc")

    def test_bare_token_name_with_extension_goes_to_managed_directory(self) -> None:
        directory = RUNTIME_DIR / "tokens"

        path = _resolve_managed_path("demo_token.json", directory, ".json")

        self.assertEqual(path, directory / "demo_token.json")

    def test_manual_path_keeps_directory_and_adds_extension(self) -> None:
        directory = RUNTIME_DIR / "tokens"
        manual_path = RUNTIME_DIR / "manual" / "token_a"

        path = _resolve_managed_path(str(manual_path), directory, ".json")

        self.assertEqual(path, manual_path.with_name("token_a.json"))


if __name__ == "__main__":
    unittest.main()
