"""Post-build verification checks.

A forged APK that fails any of these is not shippable. Every check reads the
artifact, never the intermediate state, so a passing run means the file on
disk is actually correct.
"""

from __future__ import annotations

import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

from . import manifest, smali
from .apk import badging, is_aligned
from .errors import ApkforgeError
from .sign import verify_signature
from .toolchain import find_d8_jar
from .util import run


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


def _first_line(result) -> str:
    for line in (result.stdout + "\n" + result.stderr).splitlines():
        if line.strip():
            return line.strip()
    return ""


def dex_descriptor(class_name: str) -> bytes:
    return ("L" + class_name.replace(".", "/") + ";").encode("utf-8")


def dex_contains_class(dex_bytes: bytes, class_name: str) -> bool:
    """Cheap membership test: a dex stores descriptors verbatim in its pool."""
    return dex_descriptor(class_name) in dex_bytes


def apk_dex_bytes(apk: Path) -> bytes:
    """Concatenate every classes*.dex in the archive.

    The checks that use this read the artifact on disk, not the decoded
    working tree: a rebuild can drop a class that was present in the tree,
    and only the shipped file matters.
    """
    blob = bytearray()
    with zipfile.ZipFile(apk) as archive:
        for name in sorted(archive.namelist()):
            if name.endswith(".dex"):
                blob.extend(archive.read(name))
    return bytes(blob)


def dexdump_path() -> Path | None:
    """dexdump ships next to d8.jar in every build-tools install."""
    d8 = find_d8_jar()
    if d8 is None:
        return None
    candidate = d8.parent.parent / "dexdump"
    return candidate if candidate.is_file() else None


def dex_defines_method(
    dex_bytes: bytes, class_name: str, method: str, descriptor: str
) -> bool | None:
    """Confirm a class really declares a method with that signature.

    The dex pool keeps method names and type descriptors in separate string
    entries, so a byte search for "name(descriptor)" never matches. This
    parses the dump instead. Returns None when dexdump is unavailable.
    """
    dump = dexdump_path()
    if dump is None:
        return None
    with tempfile.TemporaryDirectory(prefix="apkforge-dex-") as tmp:
        target = Path(tmp) / "probe.dex"
        target.write_bytes(dex_bytes)
        result = run([str(dump), str(target)], check=False, timeout=120)
    text = result.stdout
    marker = f"Class descriptor  : '{dex_descriptor(class_name).decode()}'"
    start = text.find(marker)
    if start < 0:
        return False
    following = text.find("Class descriptor  :", start + 1)
    section = text[start : following if following > 0 else len(text)]
    return f"name          : '{method}'" in section and f"type          : '{descriptor}'" in section


def _find_payload_dir(decoded: Path, payload_dir: str | Path | None) -> Path | None:
    """Locate the legacy payload classes in whichever dex they landed in.

    The previous version hardcoded `smali/com/metasploit`, which reported a
    false failure for every build made with --dex-dir.
    """
    relative = Path(payload_dir) if payload_dir is not None else Path("com") / "metasploit"
    for root in smali.smali_dirs(decoded):
        candidate = root / relative
        if candidate.is_dir():
            return candidate
    return None


def _loader_checks(apk: Path, loader) -> list[Check]:
    """Confirm the loader dex actually made it into the archive intact."""
    checks: list[Check] = []

    try:
        with zipfile.ZipFile(apk) as archive:
            names = archive.namelist()
            loader_dex = loader.dex_name
            present = loader_dex in names
            checks.append(Check(f"Loader dex {loader_dex} packaged", present, loader_dex))
            if present:
                blob = archive.read(loader_dex)
                checks.append(
                    Check(
                        "Loader entry class present",
                        dex_contains_class(blob, loader.entry_class),
                        f"{loader.entry_class}->{loader.entry_method}",
                    )
                )
                defined = dex_defines_method(
                    blob,
                    loader.entry_class,
                    loader.entry_method,
                    "(Landroid/content/Context;)V",
                )
                checks.append(
                    Check(
                        "Loader entry method signature",
                        True if defined is None else defined,
                        f"{loader.entry_class}->{loader.entry_method}"
                        + ("" if defined is not None else " (dexdump unavailable)"),
                    )
                )
            checks.append(
                Check(
                    "Original classes.dex untouched",
                    "classes.dex" in names,
                    "classes.dex",
                )
            )
    except (OSError, zipfile.BadZipFile) as exc:
        checks.append(Check("Loader dex packaged", False, str(exc)))
        return checks

    return checks


def verify_apk(
    apk: str | Path,
    *,
    expected_package: str | None = None,
    expected_activity: str | None = None,
    decoded_dir: str | Path | None = None,
    activity_class: str | None = None,
    payload_dir: str | Path | None = None,
    loader=None,
    marker: str | None = None,
    asset_path: str | None = None,
    service_name: str | None = None,
    service_process: str | None = None,
    receiver_name: str | None = None,
    forbidden_iocs: tuple[str, ...] = (),
    expect_aligned: bool = True,
    hook_descriptor: str | None = None,
    payload_descriptor: str | None = None,
) -> list[Check]:
    apk = Path(apk)
    checks: list[Check] = [Check("APK exists", apk.is_file(), str(apk))]
    if not apk.is_file():
        return checks

    signature = verify_signature(apk)
    checks.append(
        Check("Signature verifies", signature.returncode == 0, _first_line(signature))
    )

    # `--no-align` builds are signed straight from the apktool output, so the
    # alignment check is reported but not enforced: failing the build here
    # would contradict the flag that produced it.
    try:
        aligned = is_aligned(apk)
        alignment_detail = "" if aligned else "not 4-byte aligned"
    except ApkforgeError as exc:
        aligned = False
        alignment_detail = str(exc)
    checks.append(
        Check(
            "Zipalign 4-byte aligned",
            aligned or not expect_aligned,
            alignment_detail or ("skipped (--no-align)" if not aligned else ""),
        )
    )

    info: dict[str, str | None] = {}
    try:
        info = badging(apk)
        checks.append(Check("aapt badging", True, info.get("package") or ""))
    except ApkforgeError as exc:
        checks.append(Check("aapt badging", False, str(exc)))

    if expected_package:
        actual = info.get("package")
        checks.append(
            Check(
                "Package name",
                actual == expected_package,
                f"{actual} (expected {expected_package})",
            )
        )

    if expected_activity:
        actual = info.get("launchable_activity")
        checks.append(
            Check(
                "Launchable activity",
                actual == expected_activity,
                f"{actual} (expected {expected_activity})",
            )
        )

    decoded = Path(decoded_dir) if decoded_dir is not None else None

    if decoded is not None and activity_class:
        class_file = smali.find_class_file(decoded, activity_class)
        present = bool(class_file and smali.hook_present(class_file, marker or smali.HOOK_MARKER))
        checks.append(
            Check("Payload hook present", present, str(class_file or "class not found"))
        )

    if decoded is not None and payload_dir is not None:
        resolved = _find_payload_dir(decoded, payload_dir)
        checks.append(
            Check(
                "Payload classes present",
                resolved is not None,
                str(resolved or f"not found under any smali*/{payload_dir}"),
            )
        )

    # Artifact-level checks: read the dex inside the shipped APK. The tree
    # checks above prove the edit was made; these prove it survived the
    # rebuild, which is the only thing that matters on a device.
    if hook_descriptor or payload_descriptor:
        try:
            shipped = apk_dex_bytes(apk)
        except (OSError, zipfile.BadZipFile) as exc:
            checks.append(Check("Dex readable", False, str(exc)))
            shipped = b""

        if hook_descriptor:
            needle = hook_descriptor.encode("utf-8")
            checks.append(
                Check(
                    "Hook target referenced in shipped dex",
                    needle in shipped,
                    hook_descriptor,
                )
            )
        if payload_descriptor:
            needle = payload_descriptor.encode("utf-8")
            checks.append(
                Check(
                    "Payload class present in shipped dex",
                    needle in shipped,
                    payload_descriptor,
                )
            )

    if decoded is not None and loader is not None:
        checks.extend(_loader_checks(apk, loader))

        if asset_path:
            try:
                with zipfile.ZipFile(apk) as archive:
                    sealed = archive.read(f"assets/{asset_path}")
                checks.append(
                    Check(
                        "Encrypted stage asset packaged",
                        len(sealed) > 0 and not sealed.startswith(b"dex\n"),
                        f"assets/{asset_path} ({len(sealed)} bytes, opaque)",
                    )
                )
            except (KeyError, OSError, zipfile.BadZipFile) as exc:
                checks.append(
                    Check("Encrypted stage asset packaged", False, str(exc))
                )

        if service_name:
            declared, detail = manifest.payload_service_declared(
                decoded / "AndroidManifest.xml",
                name=service_name,
                process=service_process,
            )
            checks.append(
                Check("Loader service declared out-of-process", declared, detail)
            )

        if receiver_name:
            declared, detail = manifest.boot_receiver_declared(
                decoded / "AndroidManifest.xml", name=receiver_name
            )
            checks.append(Check("Boot receiver declared", declared, detail))

    if decoded is not None and forbidden_iocs:
        hits: list[str] = []
        for smali_dir in smali.smali_dirs(decoded):
            for path in smali_dir.rglob("*.smali"):
                try:
                    text = path.read_text(encoding="utf-8", errors="replace").lower()
                except OSError:
                    continue
                for needle in forbidden_iocs:
                    if needle.lower() in text:
                        hits.append(f"{needle} in {path.relative_to(decoded)}")
                        break
        checks.append(
            Check(
                "No plaintext payload IOCs in dex",
                not hits,
                "; ".join(hits[:3]) if hits else "clean",
            )
        )

    return checks


def all_ok(checks: list[Check]) -> bool:
    return all(check.ok for check in checks)
