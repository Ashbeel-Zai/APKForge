"""Subprocess, filesystem, hashing, and console helpers."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Sequence

from .errors import CommandError, DependencyError

_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _paint(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


def info(message: str) -> None:
    print(message)


def step(message: str) -> None:
    print(_paint("1;36", f"[*] {message}"))


def success(message: str) -> None:
    print(_paint("1;32", f"[+] {message}"))


def warn(message: str) -> None:
    print(_paint("1;33", f"[!] {message}"), file=sys.stderr)


def error(message: str) -> None:
    print(_paint("1;31", f"[-] {message}"), file=sys.stderr)


def hint(message: str) -> None:
    """Print an actionable hint to stderr, next to the error it belongs to."""
    print(f"hint: {message}", file=sys.stderr)


@dataclass
class CommandResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration: float

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def output(self) -> str:
        return (self.stdout + "\n" + self.stderr).strip()


def which(name: str) -> str | None:
    return shutil.which(name)


def interactive_allowed() -> bool:
    """True only when a human can actually answer a prompt.

    The GUI drives the same code path as the CLI from a worker thread, where
    `input()` and `getpass()` would block a thread that nothing is watching.
    It sets APKFORGE_NO_PROMPT=1 so every prompt degrades to a typed error
    the GUI can display instead of a hang.
    """
    if os.environ.get("APKFORGE_NO_PROMPT") == "1":
        return False
    try:
        return sys.stdin is not None and sys.stdin.isatty()
    except (ValueError, OSError):
        return False


def run(
    argv: Sequence[str],
    *,
    check: bool = True,
    cwd: str | Path | None = None,
    timeout: float | None = None,
    env: dict[str, str] | None = None,
) -> CommandResult:
    """Run a command, capturing output. Raises CommandError when check=True."""
    cmd = [str(part) for part in argv]
    started = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=str(cwd) if cwd else None,
            timeout=timeout,
            env=env,
        )
    except FileNotFoundError as exc:
        raise DependencyError(
            f"executable not found: {cmd[0]}",
            hint=f"install '{cmd[0]}' or run `apkforge doctor`",
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise CommandError(cmd, -1, "", f"timed out after {timeout}s") from exc

    result = CommandResult(
        argv=cmd,
        returncode=proc.returncode,
        stdout=proc.stdout or "",
        stderr=proc.stderr or "",
        duration=time.monotonic() - started,
    )
    if check and not result.ok:
        raise CommandError(cmd, result.returncode, result.stdout, result.stderr)
    return result


def sha256_file(path: str | Path, chunk_size: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def human_size(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{num_bytes} B"


def work_root() -> Path:
    override = os.environ.get("APKFORGE_WORKDIR")
    if override:
        return Path(override).expanduser()
    # Snap-confined msfvenom can only write inside $HOME, and snap's home
    # interface excludes hidden paths (so not ~/.apkforge). Use a plain,
    # non-hidden directory it can reach; the payload APK is written there.
    msfvenom = shutil.which("msfvenom")
    if msfvenom and Path(msfvenom).as_posix().startswith("/snap/"):
        return Path.home() / "apkforge-work"
    preferred = Path("/tmp/opencode")
    if preferred.is_dir():
        return preferred
    return Path(tempfile.gettempdir())


@contextmanager
def workdir(
    *, keep: bool = False, base: str | Path | None = None, prefix: str = "apkforge-"
) -> Iterator[Path]:
    root = Path(base) if base else work_root()
    root.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix=prefix, dir=str(root)))
    try:
        yield directory
    finally:
        if keep:
            info(f"workdir kept: {directory}")
        else:
            shutil.rmtree(directory, ignore_errors=True)
