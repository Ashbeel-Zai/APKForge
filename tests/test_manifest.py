"""Manifest discovery and patching.

These run against hand-written decoded manifests, the same shape apktool
emits, so no APK is needed.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from apkforge import manifest
from apkforge.errors import InputError

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app">
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:label="App">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <activity android:name="com.example.app.OtherActivity" />
    </application>
</manifest>
"""

ALIAS_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app">
    <application>
        <activity android:name="com.example.app.RealActivity" />
        <activity-alias android:name=".Launcher" android:targetActivity=".RealActivity">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity-alias>
    </application>
</manifest>
"""

PAYLOAD_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.metasploit.stage">
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission android:name="android.permission.RECORD_AUDIO" />
    <application />
</manifest>
"""


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_finds_launcher_and_skips_non_launcher_activity(tmp_path: Path) -> None:
    path = _write(tmp_path, "AndroidManifest.xml", MANIFEST)
    root = manifest.parse(path).getroot()
    found = manifest.find_launchables(root)
    assert [item.name for item in found] == ["com.example.app.MainActivity"]
    assert found[0].kind == "activity"


def test_activity_alias_resolves_to_target_class(tmp_path: Path) -> None:
    path = _write(tmp_path, "AndroidManifest.xml", ALIAS_MANIFEST)
    root = manifest.parse(path).getroot()
    found = manifest.find_launchables(root)
    assert len(found) == 1
    item = found[0]
    assert item.kind == "activity-alias"
    # The smali lives under the target class; the manifest declares the alias.
    assert item.name == "com.example.app.RealActivity"
    assert item.component_name == "com.example.app.Launcher"
    assert item.alias_target == "com.example.app.RealActivity"


def test_package_name_required(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "AndroidManifest.xml",
        '<?xml version="1.0"?><manifest><application /></manifest>',
    )
    with pytest.raises(InputError):
        manifest.package_name(manifest.parse(path).getroot())


def test_resolve_class_forms() -> None:
    assert manifest.resolve_class("a.b", ".Main") == "a.b.Main"
    assert manifest.resolve_class("a.b", "Main") == "a.b.Main"
    assert manifest.resolve_class("a.b", "x.y.Z") == "x.y.Z"
    assert manifest.resolve_class("a.b", None) is None


def test_permission_mode_parsing() -> None:
    assert manifest.parse_permissions_mode("minimal") == (
        "allow",
        {"android.permission.INTERNET"},
    )
    assert manifest.parse_permissions_mode("all")[0] == "all"
    mode, allow = manifest.parse_permissions_mode("camera,mic")
    assert mode == "allow"
    assert "android.permission.CAMERA" in allow
    assert "android.permission.RECORD_AUDIO" in allow
    assert "android.permission.INTERNET" in allow


def test_merge_minimal_adds_only_internet(tmp_path: Path) -> None:
    target = _write(tmp_path, "target.xml", MANIFEST.replace(
        '    <uses-permission android:name="android.permission.INTERNET" />\n', ""
    ))
    payload = _write(tmp_path, "payload.xml", PAYLOAD_MANIFEST)
    added = manifest.merge_permissions(target, payload, permissions="minimal")
    assert added == ["android.permission.INTERNET"]
    root = manifest.parse(target).getroot()
    names = {
        element.get(f"{{{manifest.ANDROID_NS}}}name")
        for element in root.findall("uses-permission")
    }
    assert names == {"android.permission.INTERNET"}


def test_merge_all_copies_payload_permissions(tmp_path: Path) -> None:
    target = _write(tmp_path, "target.xml", MANIFEST)
    payload = _write(tmp_path, "payload.xml", PAYLOAD_MANIFEST)
    added = manifest.merge_permissions(target, payload, permissions="all")
    assert "android.permission.CAMERA" in added
    assert "android.permission.RECORD_AUDIO" in added
    # INTERNET was already present and must not be duplicated.
    assert added.count("android.permission.INTERNET") == 0


def test_merge_is_idempotent(tmp_path: Path) -> None:
    target = _write(tmp_path, "target.xml", MANIFEST)
    payload = _write(tmp_path, "payload.xml", PAYLOAD_MANIFEST)
    manifest.merge_permissions(target, payload, permissions="all")
    first = target.read_text(encoding="utf-8")
    assert manifest.merge_permissions(target, payload, permissions="all") == []
    assert target.read_text(encoding="utf-8") == first


def test_merge_adds_requested_permission_absent_from_payload(tmp_path: Path) -> None:
    target = _write(tmp_path, "target.xml", MANIFEST)
    payload = _write(tmp_path, "payload.xml", PAYLOAD_MANIFEST)
    added = manifest.merge_permissions(target, payload, permissions="sms")
    assert "android.permission.READ_SMS" in added


def test_permissions_are_inserted_before_application(tmp_path: Path) -> None:
    target = _write(tmp_path, "target.xml", MANIFEST.replace(
        '    <uses-permission android:name="android.permission.INTERNET" />\n', ""
    ))
    payload = _write(tmp_path, "payload.xml", PAYLOAD_MANIFEST)
    manifest.merge_permissions(target, payload, permissions="minimal")
    root = manifest.parse(target).getroot()
    tags = [child.tag for child in root]
    assert tags.index("uses-permission") < tags.index("application")


def test_ensure_permission_is_idempotent(tmp_path: Path) -> None:
    target = _write(tmp_path, "target.xml", MANIFEST)
    assert manifest.ensure_permission(target, manifest.RECEIVE_BOOT_COMPLETED) is True
    assert manifest.ensure_permission(target, manifest.RECEIVE_BOOT_COMPLETED) is False


def test_service_defaults_and_overrides(tmp_path: Path) -> None:
    target = _write(tmp_path, "target.xml", MANIFEST)
    assert manifest.ensure_payload_service(target) is True
    declared, detail = manifest.payload_service_declared(target)
    assert declared is True
    assert manifest.PAYLOAD_SERVICE in detail

    # Encrypted pipeline passes R8's names instead.
    other = _write(tmp_path, "other.xml", MANIFEST)
    manifest.ensure_payload_service(other, name="a.b.C", process=":zz")
    declared, detail = manifest.payload_service_declared(
        other, name="a.b.C", process=":zz"
    )
    assert declared is True
    assert "a.b.C" in detail


def test_exported_service_is_reported(tmp_path: Path) -> None:
    target = _write(tmp_path, "target.xml", MANIFEST)
    manifest.ensure_payload_service(target)
    tree = manifest.parse(target)
    service = tree.getroot().find("application").find("service")
    service.set(f"{{{manifest.ANDROID_NS}}}exported", "true")
    tree.write(target, encoding="utf-8", xml_declaration=True)
    declared, detail = manifest.payload_service_declared(target)
    assert declared is False
    assert "exported" in detail


def test_manifest_namespaces_survive_a_patch(tmp_path: Path) -> None:
    """apktool refuses to rebuild a manifest whose prefixes it does not know."""
    target = _write(
        tmp_path,
        "target.xml",
        MANIFEST.replace(
            'xmlns:android="http://schemas.android.com/apk/res/android"',
            'xmlns:android="http://schemas.android.com/apk/res/android"\n'
            '    xmlns:tools="http://schemas.android.com/tools"',
        ).replace(
            '<application android:label="App">',
            '<application android:label="App" tools:ignore="MissingTranslation">',
        ),
    )
    manifest.ensure_payload_service(target)
    text = target.read_text(encoding="utf-8")
    assert "xmlns:tools=" in text
    assert "tools:ignore=" in text
    assert "ns0:" not in text


def test_boot_receiver_process_and_idempotency(tmp_path: Path) -> None:
    target = _write(tmp_path, "target.xml", MANIFEST)
    assert manifest.ensure_boot_receiver(target, name="a.b.R", process=":p") is True
    assert manifest.ensure_boot_receiver(target, name="a.b.R", process=":p") is False
    root = manifest.parse(target).getroot()
    receiver = root.find("application").find("receiver")
    assert receiver.get(f"{{{manifest.ANDROID_NS}}}process") == ":p"


def test_boot_receiver_missing_trigger_is_reported(tmp_path: Path) -> None:
    target = _write(tmp_path, "target.xml", MANIFEST)
    manifest.ensure_boot_receiver(target, name="a.b.R")
    tree = manifest.parse(target)
    receiver = tree.getroot().find("application").find("receiver")
    intent_filter = receiver.find("intent-filter")
    intent_filter.remove(intent_filter.findall("action")[-1])
    tree.write(target, encoding="utf-8", xml_declaration=True)
    declared, detail = manifest.boot_receiver_declared(target, name="a.b.R")
    assert declared is False
    assert "missing triggers" in detail


def test_missing_application_element_is_an_input_error(tmp_path: Path) -> None:
    target = _write(
        tmp_path,
        "target.xml",
        '<?xml version="1.0"?><manifest package="a.b" />',
    )
    with pytest.raises(InputError):
        manifest.ensure_payload_service(target)


def test_unparseable_manifest_is_an_input_error(tmp_path: Path) -> None:
    target = _write(tmp_path, "target.xml", "<manifest><unclosed>")
    with pytest.raises(InputError):
        manifest.parse(target)


def test_namespace_registration_keeps_android_prefix(tmp_path: Path) -> None:
    target = _write(tmp_path, "target.xml", MANIFEST)
    manifest.ensure_payload_service(target)
    text = target.read_text(encoding="utf-8")
    assert "android:name=" in text
    root = ET.parse(target).getroot()
    assert root.get("package") == "com.example.app"
