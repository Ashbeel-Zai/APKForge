"""External dependency detection and version reporting."""

from __future__ import annotations

import json
import platform
import sys
from dataclasses import asdict, dataclass

from . import __version__, config
from .errors import ApkforgeError, DependencyError
from .toolchain import probe_java_tools
from .util import run, success, warn, which


@dataclass
class ToolCheck:
    name: str
    path: str | None
    version: str | None
    required: bool
    hint: str

    @property
    def ok(self) -> bool:
        return self.path is not None


def _probe(
    name: str,
    args: list[str],
    *,
    required: bool,
    hint: str,
) -> ToolCheck:
    path = which(name)
    if path is None:
        return ToolCheck(name, None, None, required, hint)
    version: str | None = None
    try:
        result = run([path, *args], check=False, timeout=30)
        lines = result.output().splitlines()
        if lines:
            version = lines[0].strip() or None
    except ApkforgeError:
        pass
    return ToolCheck(name, path, version, required, hint)


def run_doctor() -> list[ToolCheck]:
    checks = [
        ToolCheck(
            "python",
            sys.executable,
            platform.python_version(),
            True,
            "install Python 3.9+",
        ),
        _probe(
            "java",
            ["-version"],
            required=True,
            hint="sudo apt install openjdk-17-jdk",
        ),
        _probe(
            "apktool",
            ["--version"],
            required=True,
            hint="sudo apt install apktool",
        ),
        _probe(
            "aapt",
            ["version"],
            required=True,
            hint="sudo apt install aapt",
        ),
        _probe(
            "zipalign",
            [],
            required=True,
            hint="sudo apt install zipalign",
        ),
        _probe(
            "msfvenom",
            ["--version"],
            required=True,
            hint="install Metasploit Framework (msfvenom)",
        ),
        _probe(
            "apksigner",
            ["version"],
            required=False,
            hint="sudo apt install apksigner (recommended: v1+v2+v3 signing)",
        ),
        _probe(
            "jarsigner",
            ["-help"],
            required=False,
            hint="part of the JDK (v1-only fallback)",
        ),
        _probe(
            "keytool",
            ["-help"],
            required=False,
            hint="part of the JDK (needed to auto-generate a keystore)",
        ),
        _probe(
            "msfconsole",
            ["-v"],
            required=False,
            hint="install Metasploit Framework",
        ),
        _probe(
            "adb",
            ["version"],
            required=False,
            hint="sudo apt install adb",
        ),
    ]

    if not any(c.name == "apksigner" and c.ok for c in checks) and not any(
        c.name == "jarsigner" and c.ok for c in checks
    ):
        checks.append(
            ToolCheck(
                "apksigner|jarsigner",
                None,
                None,
                True,
                "sudo apt install apksigner (or install a JDK for jarsigner)",
            )
        )

    # The encrypted pipeline compiles a Java loader, which needs more than a
    # PATH lookup: javac, an android.jar to compile against, and d8/R8 to dex
    # the result. These are optional because the inline pipeline never
    # touches them.
    java_tools = probe_java_tools()
    checks.extend(
        [
            ToolCheck(
                "javac",
                java_tools["javac"],
                "present" if java_tools["javac"] else None,
                False,
                "install a JDK, not just a JRE (encrypted pipeline)",
            ),
            ToolCheck(
                "android.jar",
                java_tools["android.jar"],
                "present" if java_tools["android.jar"] else None,
                False,
                "set APKFORGE_ANDROID_JAR, or install an Android SDK platform",
            ),
            ToolCheck(
                "d8.jar",
                java_tools["d8.jar"],
                "present" if java_tools["d8.jar"] else None,
                False,
                "install Android build-tools, or set APKFORGE_D8_JAR",
            ),
        ]
    )

    checks.append(
        ToolCheck(
            "keystore",
            str(config.DEFAULT_KEYSTORE)
            if config.DEFAULT_KEYSTORE.is_file()
            else None,
            "present" if config.DEFAULT_KEYSTORE.is_file() else None,
            False,
            "auto-generated on first `apkforge inject`",
        )
    )
    return checks


# Tools `inject` always needs. Kept as (name, install hint) pairs so the
# presence-only preflight can fail fast without executing anything.
_INJECT_TOOLS: tuple[tuple[str, str], ...] = (
    ("java", "sudo apt install openjdk-17-jdk"),
    ("apktool", "sudo apt install apktool"),
    ("aapt", "sudo apt install aapt"),
    ("zipalign", "sudo apt install zipalign"),
    ("msfvenom", "install Metasploit Framework (msfvenom)"),
)


def preflight(
    *,
    need_keytool: bool = False,
    need_msfconsole: bool = False,
) -> None:
    """Fast, presence-only dependency check for `inject`.

    Unlike run_doctor(), this never executes the tools. Version probes are
    skipped on purpose: snap-packaged msfvenom/msfconsole can take ~30s each
    to start, which would add a minute to every build. `apkforge doctor`
    still reports full versions on demand.
    """
    missing: list[ToolCheck] = []

    for name, hint in _INJECT_TOOLS:
        if which(name) is None:
            missing.append(ToolCheck(name, None, None, True, hint))

    if which("apksigner") is None and which("jarsigner") is None:
        missing.append(
            ToolCheck(
                "apksigner|jarsigner",
                None,
                None,
                True,
                "sudo apt install apksigner (or install a JDK for jarsigner)",
            )
        )

    if need_keytool and which("keytool") is None:
        missing.append(
            ToolCheck(
                "keytool",
                None,
                None,
                True,
                "part of the JDK (needed to auto-generate a keystore)",
            )
        )

    if need_msfconsole and which("msfconsole") is None:
        missing.append(
            ToolCheck(
                "msfconsole",
                None,
                None,
                True,
                "install Metasploit Framework (msfconsole)",
            )
        )

    if missing:
        names = ", ".join(check.name for check in missing)
        raise DependencyError(
            f"missing required tools: {names}",
            hint="run `apkforge doctor` for install hints",
        )


def missing_required(checks: list[ToolCheck]) -> list[ToolCheck]:
    return [check for check in checks if check.required and not check.ok]


def assert_ready(checks: list[ToolCheck]) -> None:
    missing = missing_required(checks)
    if missing:
        names = ", ".join(check.name for check in missing)
        raise DependencyError(
            f"missing required tools: {names}",
            hint="run `apkforge doctor` for install hints",
        )


def print_doctor(checks: list[ToolCheck], *, as_json: bool = False) -> int:
    if as_json:
        payload = {
            "tool": "apkforge",
            "version": __version__,
            "checks": [asdict(check) | {"ok": check.ok} for check in checks],
            "ready": not missing_required(checks),
        }
        print(json.dumps(payload, indent=2))
        # Keep stdout machine-readable: no banner, no success line.
        return 0 if not missing_required(checks) else 3

    print(f"apkforge {__version__} - dependency check\n")
    for check in checks:
        if check.ok:
            detail = check.version or check.path or ""
            success(f"{check.name:<22} {detail}")
        else:
            marker = "MISSING" if check.required else "optional"
            line = f"{check.name:<22} {marker}"
            if check.required:
                warn(f"{line}  -> {check.hint}")
            else:
                print(f"[ ] {line}  -> {check.hint}")

    missing = missing_required(checks)
    if missing:
        warn(f"{len(missing)} required tool(s) missing")
        return 3
    success("all required tools present")
    return 0
