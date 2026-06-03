from __future__ import annotations

import json
import subprocess


class PowerShellExecutionError(RuntimeError):
    """Виникає коли команда PowerShell не спрацьовує."""


def ps_quote(value: str | None) -> str:
    if value is None:
        raise PowerShellExecutionError(
            "Внутрішня помилка: для PowerShell очікувався рядок, але отримано порожнє значення."
        )
    return "'" + str(value).replace("'", "''") + "'"


def run_powershell(script: str) -> str:
    completed = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    if completed.returncode != 0:
        details = (completed.stdout or "") + (completed.stderr or "")
        details = details.strip() or "Невдала команда PowerShell."
        raise PowerShellExecutionError(details)

    return (completed.stdout or "").strip()


def run_powershell_json(script: str) -> object:
    output = run_powershell(script)
    if not output:
        return None

    try:
        return json.loads(output)
    except json.JSONDecodeError as exc:
        raise PowerShellExecutionError(f"PowerShell повернув некоректний JSON: {output}") from exc
