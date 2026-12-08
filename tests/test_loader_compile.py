"""The generated loader must actually compile.

`test_stealth.py` proves the crypto halves agree by running generated Java.
This module proves the *rest* of the loader is real Java: every template is
rendered and handed to javac against a stub `android.*` tree, so a broken
template fails here instead of on an operator's engagement.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from apkforge import crypto, evasion, loader, stage
from apkforge import java_templates as jt

STUB_ROOT = Path(__file__).resolve().parent / "stub_android"

# A missing fixture must fail loudly: rglob on a non-existent directory
# silently yields nothing, javac then fails with 54 confusing
# "package android.content does not exist" errors, and the real signal
# (fixture not shipped) is lost.
if not STUB_ROOT.is_dir() or not list(STUB_ROOT.rglob("*.java")):
    raise ImportError(
        f"tests/stub_android fixture tree missing or empty at {STUB_ROOT}; "
        "the loader-compile tests cannot run without it"
    )


def _javac() -> str:
    found = shutil.which("javac")
    if found is None:
        pytest.skip("javac not available")
    return found


def _stub_sources() -> list[str]:
    return [str(p) for p in sorted(STUB_ROOT.rglob("*.java"))]


def _sources(tmp_path: Path, *, obfuscate: bool, stage_source: stage.StageSource,
             anti: evasion.AntiSandbox) -> list[str]:
    identity = evasion.make_identity(loader_package="com.compile.loader")
    key = crypto.StageKey.random()
    written, rules = loader.write_sources(
        tmp_path / "src",
        identity,
        key,
        loader.PayloadEntry(),
        anti,
        stage_source,
        obfuscate,
        tmp_path / "mapping.txt",
        "com.example.vault",
    )
    assert rules.is_file()
    return [str(p) for p in written]


def test_every_template_renders_without_placeholders(tmp_path: Path) -> None:
    """A leftover $name in generated Java is a broken build, not a warning."""
    for obfuscate in (True, False):
        for staged in (False, True):
            case = tmp_path / f"{obfuscate}-{staged}"
            case.mkdir()
            sources = _sources(
                case,
                obfuscate=obfuscate,
                stage_source=stage.StageSource(
                    urls=("https://cdn.example.net/u.bin",),
                    pins=("a" * 64,),
                )
                if staged
                else stage.StageSource(),
                anti=evasion.AntiSandbox(mode="delay"),
            )
            # entry + Core/Streams/Local/Crypt/S/Guard/Net + service + receiver
            assert len(sources) == 10
            for path in sources:
                text = Path(path).read_text(encoding="utf-8")
                assert "$" not in text, f"unrendered placeholder in {path.name}"
                assert "class " in text


def test_generated_loader_compiles_against_android_stubs(tmp_path: Path) -> None:
    sources = _sources(
        tmp_path,
        obfuscate=True,
        stage_source=stage.StageSource(urls=("https://cdn.example.net/u.bin",)),
        anti=evasion.AntiSandbox(mode="delay", delay_seconds=60, jitter_seconds=0),
    )
    classes = tmp_path / "classes"
    classes.mkdir()
    result = subprocess.run(
        [
            _javac(),
            "-source",
            "8",
            "-target",
            "8",
            "-Xlint:-options",
            "-nowarn",
            "-encoding",
            "UTF-8",
            "-d",
            str(classes),
            *_stub_sources(),
            *sources,
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    produced = {p.name for p in classes.rglob("*.class")}
    assert produced, "javac produced no class files"


def test_compiled_loader_carries_no_plaintext_needles(tmp_path: Path) -> None:
    """The string table is ciphertext: no guard needle may survive as a literal."""
    sources = _sources(
        tmp_path,
        obfuscate=True,
        stage_source=stage.StageSource(),
        anti=evasion.AntiSandbox(mode="abort"),
    )
    classes = tmp_path / "classes"
    classes.mkdir()
    result = subprocess.run(
        [
            _javac(),
            "-source",
            "8",
            "-target",
            "8",
            "-Xlint:-options",
            "-nowarn",
            "-d",
            str(classes),
            *_stub_sources(),
            *sources,
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr

    blob = b"".join(p.read_bytes() for p in classes.rglob("*.class"))
    for needle in (b"frida", b"xposed", b"magisk", b"goldfish", b"test-keys"):
        assert needle not in blob, f"plaintext needle survived: {needle!r}"


def test_guard_table_and_java_agree_on_indices() -> None:
    """Guard.java indexes the sealed blob positionally; the order must match.

    Every needle except SUPERUSER_APK is addressed by its own $NAME constant.
    SUPERUSER_APK is addressed positionally: loader.py resolves its index into
    $su_first and Guard.java loops from there to the end of the table, so it
    must be the first of the contiguous su block.
    """
    names = [name for name, _ in jt.GUARD_STRINGS]
    assert len(names) == len(set(names)), "duplicate guard constant"

    first = names.index("SUPERUSER_APK")
    positional = set(names[first:])

    template = jt.GUARD_JAVA.template
    for name in names:
        if name in positional:
            continue
        assert f"${name}" in template, (
            f"{name} is in GUARD_STRINGS but Guard.java never reads it, "
            "so the table and the code disagree on an index"
        )
    assert "$su_first" in template and "$su_last" in template
    assert "$guard_count" in template

    assert names[first:] == [
        "SUPERUSER_APK",
        "SU_SBIN",
        "SU_SYSTEM_BIN",
        "SU_SYSTEM_XBIN",
        "SU_LOCAL_XBIN",
        "SU_LOCAL_BIN",
        "SU_SD_XBIN",
        "SU_FAILSAFE",
        "SU_LOCAL",
        "SU_SUBIN",
        "SU_DAEMONSU",
    ]


def test_string_table_indices_are_unique() -> None:
    indices = [
        jt.S_THREAD,
        jt.S_CACHE_DIR,
        jt.S_DEX_NAME,
        jt.S_PAYLOAD_CLASS,
        jt.S_PAYLOAD_METHOD,
        jt.S_ASSET,
        jt.S_USER_AGENT,
        jt.S_GUARD,
        jt.S_URLS,
        jt.S_PINS,
    ]
    assert sorted(indices) == list(range(jt.STRING_COUNT))


def test_identity_never_reuses_an_internal_class_name() -> None:
    for _ in range(200):
        identity = evasion.make_identity()
        for name in (
            identity.entry_class,
            identity.service_class,
            identity.receiver_class,
        ):
            assert name not in jt.RESERVED_CLASS_NAMES
            assert name not in jt.JAVA_RESERVED_WORDS
