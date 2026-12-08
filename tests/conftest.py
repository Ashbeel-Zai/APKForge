"""Test configuration: make the package importable without an install."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def pytest_configure(config):
    """Register custom markers used across the suite."""
    config.addinivalue_line(
        "markers", "integration: needs external tools / a test APK (opt-in)"
    )
