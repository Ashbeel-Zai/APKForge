"""Locate the Java/Android build tools the loader compiler needs.

The rest of the pipeline only needs apktool, zipalign and apksigner on PATH.
Compiling the loader additionally needs javac, an android.jar and d8/R8, which
live in the Android SDK rather than in PATH. This module finds them.
"""

from __future__ import annotations

import glob
import os
import re
from dataclasses import dataclass
from pathlib import Path

from .errors import DependencyError
from .util import which

_SDK_HINTS = (
    "$ANDROID_HOME",
    "$ANDROID_SDK_ROOT",
    "~/Android/Sdk",
    "~/Library/Android/sdk",
    "/opt/android-tools",
    "/opt/android-sdk",
    "/usr/lib/android-sdk",
    "/usr/local/lib/android/sdk",
)


def _expand(pattern: str) -> list[Path]:
    raw = os.path.expandvars(os.path.expanduser(pattern))
    return [Path(p) for p in glob.glob(raw)]


def _sdk_roots() -> list[Path]:
    roots: list[Path] = []
    for hint in _SDK_HINTS:
        roots.extend(_expand(hint))
    # A build-tools directory placed straight on PATH implies its parent.
    for name in ("apksigner", "zipalign", "d8"):
        found = which(name)
        if found:
            resolved = Path(found).resolve()
            if resolved.parent.parent.is_dir():
                roots.append(resolved.parent.parent)
    seen: set[Path] = set()
    unique: list[Path] = []
    for root in roots:
        if root.is_dir() and root not in seen:
            seen.add(root)
            unique.append(root)
    return unique


def _version_key(path: Path) -> tuple[int, ...]:
    numbers = re.findall(r"\d+", path.name)
    return tuple(int(n) for n in numbers) or (0,)


def _newest(paths: list[Path]) -> Path | None:
    candidates = [p for p in paths if p.is_file()]
    if not candidates:
        return None
    return sorted(candidates, key=_version_key)[-1]


def _search_roots(patterns: tuple[str, ...]) -> Path | None:
    """Try each layout in turn, newest version first within a layout.

    SDK layouts differ enough between a Google SDK install, a distro package
    and a hand-unpacked build-tools zip that one glob is never enough.
    """
    for pattern in patterns:
        for root in _sdk_roots():
            found = _newest(list(root.glob(pattern)))
            if found:
                return found
    return None


def find_android_jar() -> Path | None:
    override = os.environ.get("APKFORGE_ANDROID_JAR")
    if override and Path(override).is_file():
        return Path(override)
    return _search_roots(
        (
            "platforms/*/android.jar",
            "plat/*/android.jar",
            "*/android.jar",
            "*/*/android.jar",
            "android.jar",
        )
    )


def find_d8_jar() -> Path | None:
    override = os.environ.get("APKFORGE_D8_JAR")
    if override and Path(override).is_file():
        return Path(override)
    return _search_roots(
        (
            "build-tools/*/lib/d8.jar",
            "*/lib/d8.jar",
            "*/*/lib/d8.jar",
            "lib/d8.jar",
        )
    )


@dataclass(frozen=True)
class JavaTools:
    java: Path
    javac: Path
    android_jar: Path
    d8_jar: Path

    def r8_command(self, args: list[str]) -> list[str]:
        return [str(self.java), "-cp", str(self.d8_jar), "com.android.tools.r8.R8", *args]

    def d8_command(self, args: list[str]) -> list[str]:
        return [str(self.java), "-cp", str(self.d8_jar), "com.android.tools.r8.D8", *args]

    def describe(self) -> str:
        return (
            f"javac={self.javac} android.jar={self.android_jar} "
            f"d8.jar={self.d8_jar}"
        )


def require_java_tools() -> JavaTools:
    """Resolve the compiler toolchain or fail with an actionable message."""
    missing: list[str] = []
    java = which("java")
    javac = which("javac")
    if java is None:
        missing.append("java (install a JDK)")
    if javac is None:
        missing.append("javac (install a JDK, not just a JRE)")
    android_jar = find_android_jar()
    if android_jar is None:
        missing.append(
            "android.jar (set APKFORGE_ANDROID_JAR, or install an Android SDK platform)"
        )
    d8_jar = find_d8_jar()
    if d8_jar is None:
        missing.append("d8.jar (install Android build-tools, or set APKFORGE_D8_JAR)")
    if missing:
        raise DependencyError(
            "cannot compile the loader: " + ", ".join(missing),
            hint="run `apkforge doctor` for the full dependency report",
        )
    return JavaTools(
        java=Path(java),
        javac=Path(javac),
        android_jar=android_jar,
        d8_jar=d8_jar,
    )


def probe_java_tools() -> dict[str, str | None]:
    """Best-effort report for `apkforge doctor`, without raising."""
    return {
        "java": which("java"),
        "javac": which("javac"),
        "android.jar": str(find_android_jar()) if find_android_jar() else None,
        "d8.jar": str(find_d8_jar()) if find_d8_jar() else None,
    }
