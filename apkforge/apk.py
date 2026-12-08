"""apktool / aapt / zipalign wrappers."""

from __future__ import annotations

import re
import shutil
import time
import zipfile
from pathlib import Path

from .errors import BuildError, CommandError, InputError
from .util import CommandResult, run

# 2016-01-01T00:00:00Z: old enough to look like a single packaging run, and
# inside the zip format's valid range (1980..2107).
FIXED_EPOCH = 1_451_606_400

_COPY_ORIGINAL_WARNING = (
    "resource rebuild failed; retried with --copy-original. "
    "Manifest edits (merged permissions) may have been discarded."
)


def validate_apk_input(apk: Path) -> Path:
    apk = apk.expanduser().resolve()
    if not apk.is_file():
        raise InputError(f"APK not found: {apk}")
    if not zipfile.is_zipfile(apk):
        raise InputError(
            f"not a zip/APK file: {apk}",
            hint="provide a base APK, not an .aab or .apks bundle",
        )
    with zipfile.ZipFile(apk) as archive:
        if "AndroidManifest.xml" not in archive.namelist():
            raise InputError(f"no AndroidManifest.xml inside {apk}")
    return apk


def decode(apk: Path, output_dir: Path) -> CommandResult:
    output_dir = output_dir.resolve()
    if output_dir.exists():
        shutil.rmtree(output_dir)
    try:
        return run(["apktool", "d", "-f", str(apk), "-o", str(output_dir)])
    except CommandError as exc:
        raise BuildError(
            f"apktool could not decode {apk}",
            hint="the APK may use an unsupported resource format; try updating apktool",
        ) from exc


def rebuild(source_dir: Path, output_apk: Path) -> tuple[CommandResult, list[str]]:
    """Rebuild with escalating fallbacks. Returns (result, warnings)."""
    warnings: list[str] = []
    attempts: list[tuple[list[str], str | None]] = [
        ([], None),
        (["--use-aapt2"], None),
        (["--copy-original"], _COPY_ORIGINAL_WARNING),
    ]
    last_error: CommandError | None = None

    for extra, warning in attempts:
        if output_apk.exists():
            output_apk.unlink()
        try:
            result = run(
                ["apktool", "b", "-f", str(source_dir), "-o", str(output_apk), *extra]
            )
        except CommandError as exc:
            last_error = exc
            continue
        if output_apk.is_file() and output_apk.stat().st_size > 0:
            if warning:
                warnings.append(warning)
            return result, warnings
        last_error = last_error or CommandError(
            result.argv, result.returncode, result.stdout, result.stderr
        )

    detail = str(last_error) if last_error else "unknown apktool failure"
    raise BuildError(
        "apktool could not rebuild the modified APK",
        hint=f"inspect the workdir with --keep-workdir\n{detail}",
    )


def align(input_apk: Path, output_apk: Path) -> CommandResult:
    if output_apk.exists():
        output_apk.unlink()
    return run(
        ["zipalign", "-p", "-f", "4", str(input_apk), str(output_apk)]
    )


def normalize_archive_timestamps(apk: Path, epoch: int = FIXED_EPOCH) -> int:
    """Rewrite every zip entry's date to one fixed epoch. Returns entry count.

    Setting the mtimes on the decoded tree does not work: apktool 2.7 stamps
    every entry with the current time regardless of the source file's mtime,
    so a build performed today dates the whole archive to today. Rewriting the
    archive is the only step that holds -- and it has to happen before
    alignment and signing, both of which consume the finished file.
    """
    stamp = time.gmtime(epoch)[:6]
    scratch = apk.with_name(apk.name + ".timestamps")
    count = 0
    with zipfile.ZipFile(apk) as source, zipfile.ZipFile(scratch, "w") as target:
        for info in source.infolist():
            entry = zipfile.ZipInfo(info.filename, date_time=stamp)
            entry.compress_type = info.compress_type
            entry.external_attr = info.external_attr
            entry.create_system = info.create_system
            target.writestr(entry, source.read(info.filename))
            count += 1
    scratch.replace(apk)
    return count


def is_aligned(apk: Path) -> bool:
    result = run(["zipalign", "-c", "-p", "4", str(apk)], check=False)
    return result.returncode == 0


def badging(apk: Path) -> dict[str, str | None]:
    """Parse the useful subset of `aapt dump badging`."""
    result = run(["aapt", "dump", "badging", str(apk)])
    info: dict[str, str | None] = {
        "package": None,
        "launchable_activity": None,
        "sdk_version": None,
    }
    for line in result.stdout.splitlines():
        if line.startswith("package: name="):
            match = re.search(r"name='([^']+)'", line)
            if match:
                info["package"] = match.group(1)
        elif line.startswith("launchable-activity:"):
            match = re.search(r"name='([^']+)'", line)
            if match:
                info["launchable_activity"] = match.group(1)
        elif line.startswith("sdkVersion:"):
            match = re.search(r"'([^']+)'", line)
            if match:
                info["sdk_version"] = match.group(1)
    return info
