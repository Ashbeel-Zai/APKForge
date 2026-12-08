"""Tests for the Workspace feature set: beautifier, permission editing,
manifest removal, and the rebuild CLI command."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from apkforge.workspace import beautify, _beautify_smali

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:tools="http://schemas.android.com/tools"
    package="com.example.vault">
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.CAMERA"/>
    <application android:label="@string/app_name" tools:replace="android:label">
        <activity android:name=".MainActivity" android:exported="true"/>
    </application>
</manifest>
"""


@pytest.fixture
def decoded(tmp_path: Path) -> Path:
    ws = tmp_path / "ws"
    (ws / "smali" / "com" / "example").mkdir(parents=True)
    (ws / "AndroidManifest.xml").write_text(MANIFEST, encoding="utf-8")
    (ws / "smali" / "com" / "example" / "Main.smali").write_text(
        ".class public Lcom/example/Main;\n.super Ljava/lang/Object;\n\n"
        ".method public onCreate(Landroid/os/Bundle;)V\n"
        "    .registers 2\n\n"
        "  invoke-super {p0, p1}, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V\n"
        "        :goto_0\n   return-void\n.end method\n",
        encoding="utf-8",
    )
    return ws


# -- beautifier ---------------------------------------------------------------


def test_beautify_xml_keeps_namespaces() -> None:
    pretty = beautify(MANIFEST, Path("AndroidManifest.xml"))
    assert 'xmlns:tools="http://schemas.android.com/tools"' in pretty
    assert "android.permission.CAMERA" in pretty


def test_beautify_xml_rejects_garbage() -> None:
    with pytest.raises(ValueError):
        beautify("not xml <", Path("a.xml"))


def test_beautify_smali_normalises_indentation() -> None:
    ugly = (
        ".class public Lcom/example/Main;\n"
        ".method public onCreate(Landroid/os/Bundle;)V\n"
        "        .registers 2\n"
        "   invoke-super {p0, p1}, Lsome;->x()V\n"
        "     :label_0\n"
        "              return-void\n"
        ".end method\n"
    )
    out = _beautify_smali(ugly)
    lines = out.splitlines()
    assert lines[0] == ".class public Lcom/example/Main;"
    assert lines[2] == "    .registers 2"
    assert lines[3] == "    invoke-super {p0, p1}, Lsome;->x()V"
    assert lines[4] == "    :label_0"
    assert lines[5] == "    return-void"
    assert lines[6] == ".end method"


def test_beautify_json() -> None:
    out = beautify('{"a":1}', Path("x.json"))
    assert json.loads(out) == {"a": 1}


# -- manifest permission editing ----------------------------------------------


def test_remove_permissions_writes_back(decoded: Path) -> None:
    from apkforge import manifest

    path = decoded / "AndroidManifest.xml"
    removed = manifest.remove_permissions(path, ("android.permission.CAMERA",))
    assert removed == ["android.permission.CAMERA"]
    text = path.read_text(encoding="utf-8")
    assert "CAMERA" not in text
    assert "INTERNET" in text  # untouched entry survives
    assert 'xmlns:tools="http://schemas.android.com/tools"' in text  # prefix kept


def test_remove_missing_permission_is_noop(decoded: Path) -> None:
    from apkforge import manifest

    path = decoded / "AndroidManifest.xml"
    before = path.read_text(encoding="utf-8")
    assert manifest.remove_permissions(path, ("android.permission.NOPE",)) == []
    assert path.read_text(encoding="utf-8") == before


def test_add_and_remove_roundtrip(decoded: Path) -> None:
    from apkforge import manifest

    path = decoded / "AndroidManifest.xml"
    assert manifest.ensure_permission(path, "android.permission.RECORD_AUDIO")
    assert not manifest.ensure_permission(path, "android.permission.RECORD_AUDIO")
    assert manifest.remove_permissions(path, ("android.permission.RECORD_AUDIO",))


# -- rebuild CLI --------------------------------------------------------------


def test_rebuild_rejects_a_non_decoded_dir(tmp_path: Path) -> None:
    from apkforge import cli
    from apkforge.errors import ApkforgeError

    args = cli.build_parser().parse_args(
        ["rebuild", "-s", str(tmp_path), "-o", str(tmp_path / "out.apk"), "--authorized"]
    )
    with pytest.raises(ApkforgeError):
        cli.cmd_rebuild(args)


def test_extra_permissions_flag_is_parsed() -> None:
    from apkforge import cli

    args = cli.build_parser().parse_args(
        [
            "inject", "-a", "x.apk", "--lhost", "1.2.3.4",
            "--extra-permissions", "android.permission.CAMERA, record_audio",
        ]
    )
    assert cli._extra_permissions(args) == [
        "android.permission.CAMERA",
        "record_audio",
    ]
