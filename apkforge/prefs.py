"""Tiny JSON-backed preference store shared by all Qt GUI pages.

Keeps last-used directories and field values across runs. Secrets (keystore
passwords, stage keys) are deliberately never stored here -- pages filter
them out before calling set().
"""

from __future__ import annotations

import json
import threading
from typing import Any

from . import config

_LOCK = threading.Lock()


class Preferences:
    def __init__(self, path: Any = None) -> None:
        self.path = path or (config.APKFORGE_DIR / "gui-prefs.json")
        self._data: dict[str, Any] = {}
        self._load()

    # ---------------------------------------------------------------- io
    def _load(self) -> None:
        try:
            self._data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._data = {}

    def save(self) -> None:
        with _LOCK:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.path.write_text(
                    json.dumps(self._data, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
            except OSError:
                pass  # preferences are a convenience, never fatal

    # ------------------------------------------------------------ access
    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        self._data[key] = value
        self.save()

    def update(self, values: dict[str, Any]) -> None:
        for key, value in values.items():
            self._data[key] = value
        self.save()
