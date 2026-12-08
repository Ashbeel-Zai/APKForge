"""Toolchain availability gate used by the Qt GUI at startup."""

from __future__ import annotations


class BackendNotAvailable(Exception):
    """Raised when a required external tool is missing."""


def ensure_backend():
    """Return the doctor checks, raising when required tools are missing."""
    from . import doctor

    checks = doctor.run_doctor()
    missing = [c.name for c in checks if c.required and not c.ok]
    if missing:
        raise BackendNotAvailable(
            "required tools missing: " + ", ".join(missing)
        )
    return checks
