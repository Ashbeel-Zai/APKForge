"""CLI-argument mapping shared by the GUI and the test suite.

This is a plain dataclass with a pure ``to_argv()`` and ``validate()`` so the
flag mapping stays auditable and testable without a display. It has no UI
dependencies — the PyQt6 front end in ``tabs/forge.py`` collects values into
it, and both the GUI and tests call the same methods.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import config

SANDBOX_CHECKS = (
    ("emulator", "Emulator"),
    ("debugger", "Debugger"),
    ("hooks", "Hooks (frida/xposed)"),
    ("root", "Root"),
)


@dataclass
class BuildOptions:
    """Everything the Inject tab can set, and its exact CLI equivalent.

    Keeping this a plain dataclass with a pure `to_argv()` is what makes the
    GUI testable without a display and keeps the flag mapping auditable.
    """

    apk: str = ""
    output: str = ""
    lhost: str = ""
    lport: str = str(config.DEFAULT_LPORT)
    payload: str = config.DEFAULT_PAYLOAD
    permissions: str = "minimal"
    extra_permissions: str = ""
    msfvenom_args: str = ""
    activity: str = ""
    dex_dir: str = ""

    stage_mode: str = config.DEFAULT_STAGE_MODE
    stealth: bool = False
    no_obfuscate: bool = False
    persist: bool = False
    anti_sandbox: str = config.DEFAULT_ANTI_SANDBOX
    sandbox_delay: str = str(config.DEFAULT_SANDBOX_DELAY)
    sandbox_jitter: str = str(config.DEFAULT_SANDBOX_JITTER)
    sandbox_checks: list[str] = field(default_factory=list)
    stage_urls: list[str] = field(default_factory=list)
    stage_pins: list[str] = field(default_factory=list)
    stage_embed: bool = False
    stage_key: str = ""
    stage_pass: str = ""
    stage_out: str = ""
    loader_package: str = ""
    process_name: str = ""
    payload_class: str = "com.metasploit.stage.Payload"
    payload_method: str = "start"
    min_api: str = str(config.DEFAULT_MIN_API)
    no_native_libs: bool = False
    strict_ioc: bool = False

    keystore: str = ""
    alias: str = config.DEFAULT_KEY_ALIAS
    ks_pass: str = ""
    cert_cn: str = ""
    cert_o: str = ""
    no_align: bool = False
    keep_workdir: bool = False
    workdir: str = ""
    handler_out: str = ""
    report_out: str = ""

    dry_run: bool = False
    print_json: bool = False
    authorized: bool = False

    @property
    def effective_mode(self) -> str:
        """--stealth forces the encrypted pipeline, same as the CLI."""
        return "encrypted" if self.stealth else self.stage_mode

    def to_argv(self) -> list[str]:
        argv = [
            "inject",
            "-a",
            self.apk,
            "--lhost",
            self.lhost,
            "--lport",
            self.lport,
            "--payload",
            self.payload,
            "--permissions",
            self.permissions or "minimal",
        ]
        if self.output:
            argv += ["-o", self.output]
        if self.extra_permissions:
            argv += ["--extra-permissions", self.extra_permissions]
        if self.activity:
            argv += ["--activity", self.activity]
        if self.dex_dir:
            argv += ["--dex-dir", self.dex_dir]
        if self.msfvenom_args:
            argv += ["--msfvenom-args", self.msfvenom_args]

        if self.effective_mode == "encrypted":
            argv += ["--stage-mode", "encrypted"]
            if self.stealth:
                argv += ["--stealth"]
            if self.no_obfuscate:
                argv += ["--no-obfuscate"]
            if self.persist:
                argv += ["--persist"]
            argv += [
                "--anti-sandbox",
                self.anti_sandbox,
                "--sandbox-delay",
                self.sandbox_delay,
                "--sandbox-jitter",
                self.sandbox_jitter,
            ]
            if self.sandbox_checks:
                argv += ["--sandbox-checks", ",".join(self.sandbox_checks)]
            for url in self.stage_urls:
                argv += ["--stage-url", url]
            for pin in self.stage_pins:
                argv += ["--stage-pin", pin]
            if self.stage_embed:
                argv += ["--stage-embed"]
            if self.stage_key:
                argv += ["--stage-key", self.stage_key]
            if self.stage_pass:
                argv += ["--stage-pass", self.stage_pass]
            if self.stage_out:
                argv += ["--stage-out", self.stage_out]
            if self.loader_package:
                argv += ["--loader-package", self.loader_package]
            if self.process_name:
                argv += ["--process-name", self.process_name]
            if self.payload_class:
                argv += ["--payload-class", self.payload_class]
            if self.payload_method:
                argv += ["--payload-method", self.payload_method]
            if self.min_api:
                argv += ["--min-api", self.min_api]
            if self.no_native_libs:
                argv += ["--no-native-libs"]
            if self.strict_ioc:
                argv += ["--strict-ioc"]
            if self.cert_cn:
                argv += ["--cert-cn", self.cert_cn]
            if self.cert_o:
                argv += ["--cert-o", self.cert_o]
        else:
            argv += ["--stage-mode", "inline"]

        if self.keystore:
            argv += ["--keystore", self.keystore]
        if self.alias:
            argv += ["--alias", self.alias]
        if self.ks_pass:
            argv += ["--ks-pass", self.ks_pass]
        if self.no_align:
            argv += ["--no-align"]
        if self.keep_workdir:
            argv += ["--keep-workdir"]
        if self.workdir:
            argv += ["--workdir", self.workdir]
        if self.handler_out:
            argv += ["--handler-out", self.handler_out]
        if self.report_out:
            argv += ["--report-out", self.report_out]
        if self.dry_run:
            argv += ["--dry-run"]
        if self.print_json:
            argv += ["--json"]
        if self.authorized:
            argv += ["--authorized"]
        return argv

    def validate(self, *, require_authorized: bool = True) -> list[str]:
        """Return human-readable problems, empty when the build may start."""
        errors: list[str] = []

        apk = Path(self.apk).expanduser() if self.apk.strip() else None
        if apk is None:
            errors.append("Target APK is required.")
        elif not apk.is_file():
            errors.append(f"Target APK not found: {apk}")
        elif apk.suffix.lower() != ".apk":
            errors.append("Target must be an .apk file (not .aab or .apks).")

        if not self.lhost.strip():
            errors.append("LHOST is required (listener IP or hostname).")

        lport = _as_int(self.lport)
        if lport is None or not 1 <= lport <= 65535:
            errors.append("LPORT must be a number between 1 and 65535.")

        if self.output.strip():
            out = Path(self.output).expanduser()
            if out.suffix.lower() != ".apk":
                errors.append("Output file must end with .apk.")
            elif apk is not None and apk.is_file() and out.resolve() == apk.resolve():
                errors.append("Output must differ from the input APK.")

        if self.effective_mode == "encrypted":
            if _as_int(self.min_api) is None:
                errors.append("minSdk must be an integer.")
            if _as_int(self.sandbox_delay) is None:
                errors.append("Sandbox delay must be an integer (seconds).")
            if _as_int(self.sandbox_jitter) is None:
                errors.append("Sandbox jitter must be an integer (seconds).")
            if self.stage_key.strip() and self.stage_pass.strip():
                errors.append("Use a stage key or a passphrase, not both.")
            if self.stage_key.strip():
                key = self.stage_key.strip()
                if len(key) != 64 or any(c not in "0123456789abcdefABCDEF" for c in key):
                    errors.append("Stage key must be 64 hex characters (32 bytes).")
            for url in self.stage_urls:
                if not url.lower().startswith(("http://", "https://")):
                    errors.append(f"Stage URL must be http(s): {url}")
            for pin in self.stage_pins:
                if len(pin) != 64 or any(c not in "0123456789abcdefABCDEF" for c in pin):
                    errors.append("Certificate pin must be 64 hex characters.")

        if require_authorized and not self.authorized:
            errors.append(
                "Tick the authorization box: apkforge only builds against "
                "systems you own or have written permission to test."
            )
        return errors


def _as_int(value: str) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None
