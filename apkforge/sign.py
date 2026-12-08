"""Keystore management and APK signing (apksigner preferred, jarsigner fallback)."""

from __future__ import annotations

import getpass
import os
import re
import secrets
import shutil
from dataclasses import dataclass
from pathlib import Path

from . import config
from .errors import InputError
from .util import CommandResult, interactive_allowed, run, which

DEFAULT_COMMON_NAME = "apkforge"
DEFAULT_ORGANISATION = "apkforge"
DEFAULT_ORG_UNIT = "Mobile"
DEFAULT_COUNTRY = "US"


@dataclass
class Keystore:
    path: Path
    alias: str
    storepass: str
    keypass: str


def resolve_keystore(
    path: str | Path | None = None,
    alias: str = config.DEFAULT_KEY_ALIAS,
    password: str | None = None,
    *,
    common_name: str | None = None,
    organisation: str | None = None,
) -> Keystore:
    """Return a usable keystore, generating one on first use.

    `common_name` / `organisation` only apply to a keystore that has to be
    created. A generated `CN=apkforge` in the signer DN is a one-line
    detection for anyone who looks at the certificate, so the encrypted
    pipeline passes the app's own name instead.
    """
    if path is not None:
        return _existing_keystore(Path(path).expanduser(), alias, password)
    return _default_keystore(alias, password, common_name, organisation)


def _password_for(path: Path, password: str | None) -> str:
    candidate = password or os.environ.get(config.KS_PASS_ENV)
    if candidate:
        return candidate
    if interactive_allowed():
        entered = getpass.getpass(f"Keystore password for {path}: ")
        if entered:
            return entered
    raise InputError(
        "keystore password required",
        hint=f"pass --ks-pass or set {config.KS_PASS_ENV}",
    )


def _existing_keystore(path: Path, alias: str, password: str | None) -> Keystore:
    if not path.is_file():
        raise InputError(f"keystore not found: {path}")
    password = _password_for(path, password)
    return Keystore(path, alias, password, password)


def _dname(common_name: str | None, organisation: str | None) -> str:
    cn = (common_name or DEFAULT_COMMON_NAME).strip() or DEFAULT_COMMON_NAME
    org = (organisation or common_name or DEFAULT_ORGANISATION).strip()
    org = org or DEFAULT_ORGANISATION
    # keytool's DN parser treats , + " \ < > ; as separators, so a CN carrying
    # an app name like "Bank, Inc." would silently produce a broken DN.
    cn = cn.replace(",", " ").replace("+", " ").replace('"', "")
    org = org.replace(",", " ").replace("+", " ").replace('"', "")
    return f"CN={cn}, OU={DEFAULT_ORG_UNIT}, O={org}, C={DEFAULT_COUNTRY}"


def _keystore_paths(common_name: str | None) -> tuple[Path, Path]:
    """Where a generated keystore lives, and where its password is stored.

    A named build gets its own keystore, because the certificate DN cannot be
    changed after generation: reusing one keystore for every app would leave
    `CN=apkforge` on every certificate, which is exactly the one-line
    detection the DN scrubbing exists to avoid. Re-forging the same app reuses
    the same file, so the signature stays stable across builds.
    """
    if not common_name:
        return config.DEFAULT_KEYSTORE, config.APKFORGE_DIR / "keystore.pass"
    slug = re.sub(r"[^a-z0-9]+", "-", common_name.strip().lower()).strip("-")
    if not slug or slug == DEFAULT_COMMON_NAME:
        return config.DEFAULT_KEYSTORE, config.APKFORGE_DIR / "keystore.pass"
    path = config.APKFORGE_DIR / f"{slug}.jks"
    return path, path.with_suffix(".pass")


def _default_keystore(
    alias: str,
    password: str | None,
    common_name: str | None = None,
    organisation: str | None = None,
) -> Keystore:
    config.APKFORGE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(config.APKFORGE_DIR, 0o700)
    except OSError:
        pass

    keystore, passfile = _keystore_paths(common_name)

    if keystore.is_file():
        stored = password
        if not stored and passfile.is_file():
            stored = passfile.read_text(encoding="utf-8").strip()
        stored = _password_for(keystore, stored)
        return Keystore(keystore, alias, stored, stored)

    if which("keytool") is None:
        raise InputError(
            "no keystore at "
            f"{keystore} and keytool is not installed",
            hint="install a JDK (keytool), or pass --keystore with an existing one",
        )

    secret = password or secrets.token_urlsafe(24)
    run(
        [
            "keytool",
            "-genkeypair",
            "-v",
            "-keystore",
            str(keystore),
            "-alias",
            alias,
            "-keyalg",
            "RSA",
            "-keysize",
            "2048",
            "-validity",
            "10000",
            "-storepass",
            secret,
            "-keypass",
            secret,
            "-dname",
            _dname(common_name, organisation),
            "-noprompt",
        ]
    )
    passfile.write_text(secret + "\n", encoding="utf-8")
    for target in (keystore, passfile):
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    return Keystore(keystore, alias, secret, secret)


def sign_apk(
    input_apk: Path, output_apk: Path, keystore: Keystore
) -> tuple[str, list[str]]:
    """Sign input_apk -> output_apk. Returns (signer, warnings)."""
    warnings: list[str] = []
    if output_apk.exists():
        output_apk.unlink()

    if which("apksigner"):
        run(
            [
                "apksigner",
                "sign",
                "--ks",
                str(keystore.path),
                "--ks-key-alias",
                keystore.alias,
                "--ks-pass",
                f"pass:{keystore.storepass}",
                "--key-pass",
                f"pass:{keystore.keypass}",
                "--v1-signing-enabled",
                "true",
                "--v2-signing-enabled",
                "true",
                "--v3-signing-enabled",
                "true",
                "--out",
                str(output_apk),
                str(input_apk),
            ]
        )
        return "apksigner", warnings

    warnings.append(
        "apksigner not found; fell back to jarsigner (v1-only). "
        "Android 11+ may reject this APK when targetSdk >= 30."
    )
    shutil.copyfile(input_apk, output_apk)
    run(
        [
            "jarsigner",
            "-sigalg",
            "SHA256withRSA",
            "-digestalg",
            "SHA-256",
            "-keystore",
            str(keystore.path),
            "-storepass",
            keystore.storepass,
            str(output_apk),
            keystore.alias,
        ]
    )
    return "jarsigner", warnings


def verify_signature(apk: Path) -> CommandResult:
    if which("apksigner"):
        return run(
            ["apksigner", "verify", "--verbose", "--print-certs", str(apk)],
            check=False,
        )
    return run(["jarsigner", "-verify", str(apk)], check=False)
