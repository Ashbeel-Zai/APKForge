"""Tests for the encrypted-stage pipeline.

The important one is `test_generated_loader_decrypts_python_blob`: it compiles
the *actual generated* Crypt.java and S.java against a stub Context and runs
them on the JVM against a blob produced by Python. That is the only way to
prove the two halves agree without an Android device.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from apkforge import crypto, evasion, loader, manifest, stage, verify
from apkforge.errors import InputError

CONTEXT_STUB = """\
package android.content;

public class Context {
    private final String pkg;

    public Context(String pkg) {
        this.pkg = pkg;
    }

    public String getPackageName() {
        return pkg;
    }
}
"""

HARNESS = """\
package $package;

import android.content.Context;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;

public final class Harness {

    public static void main(String[] args) throws Exception {
        Context ctx = new Context(args[0]);
        byte[] blob = read(new File(args[1]));
        byte[] plain = Crypt.open(ctx, blob);
        if (plain == null) {
            System.err.println("DECRYPT_FAILED");
            System.exit(2);
        }
        FileOutputStream out = new FileOutputStream(args[2]);
        try {
            out.write(plain);
        } finally {
            out.close();
        }
        for (int i = 3; i < args.length; i++) {
            System.out.println("S:" + S.text(ctx, Integer.parseInt(args[i])));
        }
    }

    private static byte[] read(File file) throws Exception {
        FileInputStream in = new FileInputStream(file);
        try {
            byte[] buffer = new byte[(int) file.length()];
            int offset = 0;
            while (offset < buffer.length) {
                int read = in.read(buffer, offset, buffer.length - offset);
                if (read <= 0) {
                    break;
                }
                offset += read;
            }
            return buffer;
        } finally {
            in.close();
        }
    }
}
"""


def _javac() -> str:
    import shutil

    javac = shutil.which("javac")
    if javac is None:
        pytest.skip("javac not available")
    return javac


def _java() -> str:
    import shutil

    java = shutil.which("java")
    if java is None:
        pytest.skip("java not available")
    return java


# ---------------------------------------------------------------------------
# Crypto primitives
# ---------------------------------------------------------------------------


def test_seal_roundtrips() -> None:
    key = crypto.StageKey.random()
    payload = b"dex\n035\x00" + bytes(range(256)) * 4
    blob = crypto.seal(payload, key)
    assert blob.startswith(b"\x00" * crypto.SALT_LEN)
    assert len(blob) == crypto.HEADER_LEN + len(payload) + crypto.TAG_LEN
    assert crypto.unseal(blob, key) == payload


def test_wrong_key_fails_authentication() -> None:
    blob = crypto.seal(b"secret payload", crypto.StageKey.random())
    with pytest.raises(InputError):
        crypto.unseal(blob, crypto.StageKey.random())


def test_seal_rejects_empty_payload() -> None:
    with pytest.raises(InputError):
        crypto.seal(b"", crypto.StageKey.random())


def test_passphrase_key_is_reproducible() -> None:
    key = crypto.StageKey.from_passphrase("correct horse battery staple")
    blob = crypto.seal(b"payload bytes", key)
    again = crypto.StageKey(
        raw=crypto.derive_key(key.passphrase, key.salt, key.iterations),
        salt=key.salt,
        iterations=key.iterations,
        passphrase=key.passphrase,
    )
    assert crypto.unseal(blob, again) == b"payload bytes"


def test_shards_reassemble_to_key() -> None:
    key = crypto.StageKey.random()
    shards = crypto.shard_key(key.raw, "com.example.vault")
    assert crypto.reassemble(shards, "com.example.vault") == key.raw
    # Bound to the package: the same shards yield the wrong key elsewhere.
    assert crypto.reassemble(shards, "com.other.app") != key.raw


def test_each_build_produces_a_distinct_key() -> None:
    assert crypto.StageKey.random().raw != crypto.StageKey.random().raw


# ---------------------------------------------------------------------------
# The real test: generated Java decrypts a Python-sealed blob
# ---------------------------------------------------------------------------


def test_generated_loader_decrypts_python_blob(tmp_path: Path) -> None:
    package = "com.test.loader"
    app_package = "com.example.vault"
    key = crypto.StageKey.random()
    identity = evasion.make_identity(loader_package=package)
    entry = loader.PayloadEntry()
    anti = evasion.AntiSandbox(mode="delay", delay_seconds=60, jitter_seconds=0)
    stage_source = stage.StageSource()

    sources, _rules = loader.write_sources(
        tmp_path / "src",
        identity,
        key,
        entry,
        anti,
        stage_source,
        True,
        tmp_path / "mapping.txt",
        app_package,
    )

    package_dir = tmp_path / "src" / Path(*package.split("."))
    harness = package_dir / "Harness.java"
    harness.write_text(
        HARNESS.replace("$package", package), encoding="utf-8"
    )
    stub_dir = tmp_path / "src" / "android" / "content"
    stub_dir.mkdir(parents=True)
    (stub_dir / "Context.java").write_text(CONTEXT_STUB, encoding="utf-8")

    classes = tmp_path / "classes"
    classes.mkdir()
    compile_targets = [
        str(package_dir / "Crypt.java"),
        str(package_dir / "S.java"),
        str(harness),
        str(stub_dir / "Context.java"),
    ]
    result = subprocess.run(
        [_javac(), "-nowarn", "-d", str(classes), *compile_targets],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr

    payload = b"dex\n035\x00" + bytes(range(200)) * 8
    blob = crypto.seal(payload, key)
    blob_path = tmp_path / "stage.bin"
    blob_path.write_bytes(blob)
    out_path = tmp_path / "out.dex"

    # Ask the generated string table for the asset name and payload class too.
    asset_index = loader.jt.S_ASSET
    class_index = loader.jt.S_PAYLOAD_CLASS
    run = subprocess.run(
        [
            _java(),
            "-cp",
            str(classes),
            f"{package}.Harness",
            app_package,
            str(blob_path),
            str(out_path),
            str(asset_index),
            str(class_index),
        ],
        capture_output=True,
        text=True,
    )
    assert run.returncode == 0, run.stderr
    assert out_path.read_bytes() == payload

    lines = [line[2:] for line in run.stdout.splitlines() if line.startswith("S:")]
    assert lines[0] == identity.asset_path
    assert lines[1] == entry.class_name


def test_generated_loader_rejects_foreign_blob(tmp_path: Path) -> None:
    """A blob sealed for one build must not open under another build's key."""
    package = "com.test.loader"
    identity = evasion.make_identity(loader_package=package)
    key = crypto.StageKey.random()
    other = crypto.StageKey.random()

    sources, _ = loader.write_sources(
        tmp_path / "src",
        identity,
        key,
        loader.PayloadEntry(),
        evasion.AntiSandbox(mode="off"),
        stage.StageSource(),
        True,
        tmp_path / "mapping.txt",
        "com.example.vault",
    )
    package_dir = tmp_path / "src" / Path(*package.split("."))
    (package_dir / "Harness.java").write_text(
        HARNESS.replace("$package", package), encoding="utf-8"
    )
    stub_dir = tmp_path / "src" / "android" / "content"
    stub_dir.mkdir(parents=True)
    (stub_dir / "Context.java").write_text(CONTEXT_STUB, encoding="utf-8")

    classes = tmp_path / "classes"
    classes.mkdir()
    result = subprocess.run(
        [
            _javac(),
            "-nowarn",
            "-d",
            str(classes),
            str(package_dir / "Crypt.java"),
            str(package_dir / "S.java"),
            str(package_dir / "Harness.java"),
            str(stub_dir / "Context.java"),
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr

    blob_path = tmp_path / "stage.bin"
    blob_path.write_bytes(crypto.seal(b"payload", other))
    run = subprocess.run(
        [
            _java(),
            "-cp",
            str(classes),
            f"{package}.Harness",
            "com.example.vault",
            str(blob_path),
            str(tmp_path / "out.dex"),
        ],
        capture_output=True,
        text=True,
    )
    assert run.returncode == 2
    assert "DECRYPT_FAILED" in run.stderr


# ---------------------------------------------------------------------------
# Identity randomization
# ---------------------------------------------------------------------------


def test_identity_names_never_collide_with_loader_internals() -> None:
    from apkforge.java_templates import RESERVED_CLASS_NAMES

    for _ in range(60):
        identity = evasion.make_identity()
        names = {
            identity.entry_class,
            identity.service_class,
            identity.receiver_class,
        }
        assert len(names) == 3
        assert not (names & RESERVED_CLASS_NAMES)


def test_two_identities_share_no_names() -> None:
    first = evasion.make_identity()
    second = evasion.make_identity()
    assert first.loader_package != second.loader_package
    assert first.asset_path != second.asset_path
    assert first.hook_marker != second.hook_marker
    assert first.process_name != second.process_name


def test_identity_honours_overrides() -> None:
    identity = evasion.make_identity(
        loader_package="com.fixed.pkg", process_name=":fixed"
    )
    assert identity.loader_package == "com.fixed.pkg"
    assert identity.process_name == ":fixed"
    assert identity.entry_fqn.startswith("com.fixed.pkg.")


# ---------------------------------------------------------------------------
# Configuration objects
# ---------------------------------------------------------------------------


def test_anti_sandbox_rejects_unknown_mode() -> None:
    with pytest.raises(InputError):
        evasion.AntiSandbox(mode="panic")


def test_anti_sandbox_describe() -> None:
    described = evasion.AntiSandbox(
        mode="delay", delay_seconds=3600, jitter_seconds=600
    ).describe()
    assert "delay" in described
    assert "emulator" in described and "root" in described
    assert evasion.AntiSandbox(mode="off").describe() == "off"


def test_stage_source_requires_http_scheme() -> None:
    with pytest.raises(InputError):
        stage.StageSource(urls=("ftp://example.com/a.bin",))


def test_stage_source_validates_pin_length() -> None:
    with pytest.raises(InputError):
        stage.StageSource(urls=("https://e.com/a",), pins=("deadbeef",))
    stage.StageSource(urls=("https://e.com/a",), pins=("a" * 64,))


def test_stage_source_describe() -> None:
    assert stage.StageSource().describe() == "embedded asset only"
    described = stage.StageSource(
        urls=("https://a/x", "https://b/x"), pins=("a" * 64,)
    ).describe()
    assert "2 URL" in described and "pinned" in described


# ---------------------------------------------------------------------------
# Hook line shape
# ---------------------------------------------------------------------------


def test_hook_line_is_valid_smali() -> None:
    built = loader.LoaderBuild(
        dex_name="classes2.dex",
        dex_size=1,
        entry_class="org.abc.def",
        entry_method="a",
        service_class="org.abc.ghi",
        receiver_class="org.abc.jkl",
        obfuscated=True,
    )
    assert built.hook_line().strip() == (
        "invoke-static {p0}, Lorg/abc/def;->a(Landroid/content/Context;)V"
    )


def test_next_dex_name_skips_occupied_slots(tmp_path: Path) -> None:
    (tmp_path / "smali").mkdir()
    assert loader.next_dex_name(tmp_path) == "classes2.dex"
    (tmp_path / "smali_classes2").mkdir()
    assert loader.next_dex_name(tmp_path) == "classes3.dex"
    (tmp_path / "classes3.dex").write_bytes(b"x")
    assert loader.next_dex_name(tmp_path) == "classes4.dex"


# ---------------------------------------------------------------------------
# Mapping parser
# ---------------------------------------------------------------------------


def test_parse_mapping_extracts_class_and_method(tmp_path: Path) -> None:
    mapping = tmp_path / "mapping.txt"
    mapping.write_text(
        "# compiler: R8\n"
        "com.test.Entry -> a.b.c:\n"
        "    void start(android.content.Context) -> d\n"
        "com.test.Svc -> a.b.e:\n"
        "    void onStartCommand(android.content.Intent, int, int) -> a\n",
        encoding="utf-8",
    )
    parsed = loader.parse_mapping(mapping)
    assert parsed["com.test.Entry"]["renamed"] == "a.b.c"
    assert parsed["com.test.Entry"]["members"]["start(android.content.Context)"] == "d"
    assert parsed["com.test.Svc"]["renamed"] == "a.b.e"


# ---------------------------------------------------------------------------
# Manifest + verification regressions
# ---------------------------------------------------------------------------


def _target_manifest(tmp_path: Path) -> Path:
    path = tmp_path / "AndroidManifest.xml"
    path.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android"'
        ' package="com.example.app"><application /></manifest>',
        encoding="utf-8",
    )
    return path


def test_boot_receiver_is_idempotent(tmp_path: Path) -> None:
    target = _target_manifest(tmp_path)
    assert manifest.ensure_boot_receiver(target, name="a.b.C") is True
    assert manifest.ensure_boot_receiver(target, name="a.b.C") is False

    declared, detail = manifest.boot_receiver_declared(target, name="a.b.C")
    assert declared is True
    assert "triggers" in detail


def test_boot_receiver_records_all_triggers(tmp_path: Path) -> None:
    target = _target_manifest(tmp_path)
    manifest.ensure_boot_receiver(target, name="a.b.C")
    root = manifest.parse(target).getroot()
    receiver = root.find("application").find("receiver")
    actions = [
        action.get(f"{{{manifest.ANDROID_NS}}}name")
        for action in receiver.find("intent-filter").findall("action")
    ]
    assert "android.intent.action.BOOT_COMPLETED" in actions
    assert "android.intent.action.MY_PACKAGE_REPLACED" in actions


def test_service_and_receiver_use_supplied_names(tmp_path: Path) -> None:
    target = _target_manifest(tmp_path)
    manifest.ensure_payload_service(target, name="x.y.S", process=":p")
    declared, detail = manifest.payload_service_declared(
        target, name="x.y.S", process=":p"
    )
    assert declared is True
    assert "x.y.S" in detail


def test_verify_finds_payload_classes_in_secondary_dex(tmp_path: Path) -> None:
    """Regression: the old check hardcoded smali/, breaking --dex-dir builds."""
    decoded = tmp_path / "decoded"
    (decoded / "smali").mkdir(parents=True)
    secondary = decoded / "smali_classes2" / "com" / "metasploit"
    secondary.mkdir(parents=True)

    assert verify._find_payload_dir(decoded, Path("com") / "metasploit") == secondary


def test_verify_returns_none_when_payload_absent(tmp_path: Path) -> None:
    decoded = tmp_path / "decoded"
    (decoded / "smali").mkdir(parents=True)
    assert verify._find_payload_dir(decoded, Path("com") / "metasploit") is None


def test_dex_contains_class_matches_descriptor() -> None:
    blob = b"junk" + verify.dex_descriptor("org.abc.Def") + b"junk"
    assert verify.dex_contains_class(blob, "org.abc.Def") is True
    assert verify.dex_contains_class(blob, "org.abc.Other") is False


def test_scrub_manifest_disables_debuggable(tmp_path: Path) -> None:
    target = tmp_path / "AndroidManifest.xml"
    target.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android"'
        ' package="com.example.app"><application'
        ' android:debuggable="true" android:testOnly="true" /></manifest>',
        encoding="utf-8",
    )
    changes = evasion.scrub_manifest(target)
    assert any("debuggable" in change for change in changes)
    root = manifest.parse(target).getroot()
    assert root.find("application").get(
        f"{{{manifest.ANDROID_NS}}}debuggable"
    ) == "false"


def test_purge_legacy_payload_removes_plaintext_classes(tmp_path: Path) -> None:
    decoded = tmp_path / "decoded"
    legacy = decoded / "smali" / "com" / "metasploit" / "stage"
    legacy.mkdir(parents=True)
    (legacy / "Payload.smali").write_text(".class public Lx;", encoding="utf-8")

    removed = stage.purge_legacy_payload(decoded)
    assert removed
    assert not (decoded / "smali" / "com" / "metasploit").exists()


def test_scan_iocs_finds_known_strings(tmp_path: Path) -> None:
    decoded = tmp_path / "decoded"
    smali_dir = decoded / "smali" / "com" / "metasploit"
    smali_dir.mkdir(parents=True)
    (smali_dir / "Payload.smali").write_text(
        ".class public Lcom/metasploit/stage/Payload;", encoding="utf-8"
    )
    hits = evasion.scan_iocs(decoded)
    assert hits
    assert hits[0][0].lower().startswith("com/metasploit")


def test_unseal_rejects_a_raw_key_for_a_passphrase_blob() -> None:
    """Regression: this mismatch used to raise a bare AttributeError."""
    import pytest
    from apkforge.errors import InputError

    key = crypto.StageKey.from_passphrase("hunter2")
    blob = crypto.seal(b"payload-bytes", key)
    with pytest.raises(InputError, match="passphrase"):
        crypto.unseal(blob, crypto.StageKey.random())
    # the correct passphrase still works
    assert crypto.unseal(blob, key) == b"payload-bytes"
