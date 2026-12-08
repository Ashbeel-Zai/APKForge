"""Typed exceptions mapped to stable CLI exit codes."""

from __future__ import annotations


class ApkforgeError(Exception):
    """Base error. Every subclass carries a documented exit code."""

    exit_code = 1

    def __init__(self, message: str, hint: str | None = None) -> None:
        super().__init__(message)
        self.hint = hint


class AuthorizationError(ApkforgeError):
    """Raised when the operator has not confirmed authorization."""

    exit_code = 2


class DependencyError(ApkforgeError):
    """Raised when a required external tool is missing."""

    exit_code = 3


class InputError(ApkforgeError):
    """Raised when user-supplied input is invalid."""

    exit_code = 4


class PayloadError(ApkforgeError):
    """Raised when msfvenom fails or produces no APK."""

    exit_code = 5


class BuildError(ApkforgeError):
    """Raised when apktool decode/rebuild fails."""

    exit_code = 6


class SigningError(ApkforgeError):
    """Raised when signing or post-build verification fails."""

    exit_code = 7


class CommandError(ApkforgeError):
    """A subprocess returned a non-zero exit code."""

    exit_code = 1

    def __init__(
        self,
        argv: list[str],
        returncode: int,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        self.argv = argv
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        output = (stderr or stdout).strip()
        tail = "\n".join(output.splitlines()[-8:]) if output else "(no output)"
        super().__init__(
            f"command failed (exit {returncode}): {' '.join(argv)}\n{tail}"
        )
