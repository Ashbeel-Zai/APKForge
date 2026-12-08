"""Smali syntax pre-check: the guard that keeps broken edits out of rebuild.

Regression for the field failure where a .super descriptor missing its ';'
crashed apktool during rebuild with only a cryptic baksmali error.
"""

from __future__ import annotations

from pathlib import Path

from apkforge.smali import scan_smali_tree, syntax_issues

GOOD = """.class public Lcom/example/app/Main;
.super Landroid/app/Activity;
.source "Main.java"

.field private final ctx:Landroid/content/Context;
.field private count:I

.method public constructor <init>()V
    .locals 0
    invoke-super {p0}, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V
    return-void
.end method

.method public process([ILjava/lang/String;[[Lcom/A;)V
    .locals 1
    return-void
.end method
"""


def test_clean_file_has_no_issues() -> None:
    assert syntax_issues(GOOD) == []


def test_missing_semicolon_on_super_is_flagged() -> None:
    broken = GOOD.replace(
        ".super Landroid/app/Activity;", ".super Landroid/app/Activity"
    )
    issues = syntax_issues(broken)
    assert issues and "line 2" in issues[0] and "bad descriptor" in issues[0]


def test_missing_semicolon_on_class_and_field_is_flagged() -> None:
    assert syntax_issues(GOOD.replace("Lcom/example/app/Main;", "Lcom/example/app/Main"))
    assert any(
        "field" in i for i in syntax_issues(GOOD.replace("ctx:Landroid/content/Context;", "ctx:Landroid/content/Context"))
    )


def test_bad_method_signature_is_flagged() -> None:
    issues = syntax_issues(GOOD.replace("<init>()V", "<init>(Landroid/os/Bundle"))
    assert any("signature" in i or "descriptor" in i for i in issues)


def test_unbalanced_method_block_is_flagged() -> None:
    issues = syntax_issues(GOOD.replace(".end method", "", 1))
    assert any("never closed" in i or "without a matching" in i for i in issues)


def test_return_type_v_is_valid() -> None:
    assert syntax_issues(GOOD.replace("process([ILjava/lang/String;[[Lcom/A;)V", "go()V")) == []


def test_bodies_are_not_checked() -> None:
    # opcode lines with arbitrary text must not produce false positives
    body = GOOD.replace(
        "    return-void\n.end method",
        '    const-string v0, "Lanything/goes/here;"\n    sget-object v0, Lx/y;->Z:Ljava/lang/String;\n    return-void\n.end method',
    )
    assert syntax_issues(body) == []


def test_scan_smali_tree_reports_relative_paths(tmp_path: Path) -> None:
    root = tmp_path / "decoded"
    (root / "smali").mkdir(parents=True)
    (root / "smali" / "Broken.smali").write_text(
        ".class public Lcom/B;\n.super Lcom/A\n", encoding="utf-8"
    )
    issues = scan_smali_tree(root)
    assert issues and issues[0].startswith("smali/Broken.smali:")
