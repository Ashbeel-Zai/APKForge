"""Standalone Forge subtabs: Manifest, Inspector (verify) and Signing."""

from __future__ import annotations

import shlex
from pathlib import Path

from PyQt6.QtCore import pyqtSignal
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QCheckBox,
    QLabel,
    QFileDialog,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from . import config, manifest, verify as verify_mod
from .prefs import Preferences
from .simple_app import PERMISSION_GROUPS, _group_permissions
from .workers import bus, run_cli, run_task

_PERM_RE = __import__("re").compile(r"<uses-permission[^>]*android:name=\"([^\"]+)\"")

# Android "dangerous" permissions worth flagging in the UI.  Purely advisory —
# the tab never blocks adding them, it just makes the operator aware.
_DANGEROUS_PERMS = {
    "android.permission.READ_SMS", "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS", "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA", "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS",
    "android.permission.READ_PHONE_STATE", "android.permission.CALL_PHONE",
}


def _pick_file(parent, title: str, *, save: bool = False, apk: bool = False) -> str:
    home = str(Path.home())
    if save:
        pattern = "Android package (*.apk)" if apk else "All files (*)"
        chosen, _ = QFileDialog.getSaveFileName(parent, title, home, pattern)
    else:
        pattern = "Android package (*.apk);;All files (*)" if apk else "All files (*)"
        chosen, _ = QFileDialog.getOpenFileName(parent, title, home, pattern)
    return chosen


def _path_button_row(parent, label: str, *, apk: bool = False, save: bool = False):
    """A [Choose …] button plus a label; returns (button, label, getter)."""
    btn = QPushButton(label)
    text = QLabel("(not selected)")
    text.setProperty("role", "muted")

    def pick() -> None:
        chosen = _pick_file(parent, label, apk=apk, save=save)
        if chosen:
            text.setText(chosen)
            text.setProperty("role", "")
            text.setStyleSheet("")

    btn.clicked.connect(pick)
    return btn, text, (lambda: "" if text.text() == "(not selected)" else text.text())


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------


class SimpleManifest(QWidget):
    """Edit permissions of a decoded APK without opening the editor."""

    open_requested = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.decoded_dir: Path | None = None
        self._groups = _group_permissions()
        self._updating_perms = False

        layout = QVBoxLayout(self)
        top = QHBoxLayout()
        btn, self.dir_label, self._dir_getter = _path_button_row(
            self, "Choose decoded APK folder…"
        )
        btn.clicked.connect(self._choose_dir)
        top.addWidget(btn)
        top.addWidget(self.dir_label, 1)
        open_btn = QPushButton("Open manifest in editor")
        open_btn.clicked.connect(self._open_in_editor)
        top.addWidget(open_btn)
        layout.addLayout(top)

        # Summary + danger warning strip (informational; no behaviour change).
        self.perm_summary = QLabel("no folder loaded")
        self.perm_summary.setProperty("role", "muted")
        layout.addWidget(self.perm_summary)
        self.danger_label = QLabel("")
        self.danger_label.setWordWrap(True)
        self.danger_label.setStyleSheet("color:#ffb454; background:#1a1208; "
                                        "padding:5px; border:1px solid #ffffff;")
        self.danger_label.hide()
        layout.addWidget(self.danger_label)

        # Filter row for the declared-permission list.
        filter_row = QHBoxLayout()
        self.perm_filter = QLineEdit()
        self.perm_filter.setPlaceholderText("Filter declared permissions…")
        self.perm_filter.textChanged.connect(self._apply_perm_filter)
        filter_row.addWidget(self.perm_filter)
        layout.addLayout(filter_row)

        body = QHBoxLayout()
        self.perm_list = QListWidget()
        self.perm_list.setSelectionMode(QListWidget.SelectionMode.ExtendedSelection)
        body.addWidget(self.perm_list, 2)

        side = QWidget()
        side_layout = QVBoxLayout(side)
        grid_widget = QWidget()
        grid = QGridLayout(grid_widget)
        grid.setContentsMargins(0, 0, 0, 0)
        self.quick_buttons: dict[str, QPushButton] = {}
        for index, (label, _perms) in enumerate(PERMISSION_GROUPS):
            qbtn = QPushButton(label)
            qbtn.setCheckable(True)
            qbtn.setToolTip(", ".join(self._groups[label]))
            qbtn.toggled.connect(lambda checked, name=label: self._toggle_quick(name, checked))
            self.quick_buttons[label] = qbtn
            grid.addWidget(qbtn, index // 4, index % 4)
        side_layout.addWidget(grid_widget)

        custom_row = QHBoxLayout()
        self.custom_edit = QLineEdit()
        self.custom_edit.setPlaceholderText("android.permission.* or short name")
        add_btn = QPushButton("Add")
        add_btn.clicked.connect(self._add_custom)
        custom_row.addWidget(self.custom_edit, 1)
        custom_row.addWidget(add_btn)
        side_layout.addLayout(custom_row)

        remove_btn = QPushButton("Remove selected")
        remove_btn.clicked.connect(self._remove_selected)
        side_layout.addWidget(remove_btn)
        body.addWidget(side, 3)
        layout.addLayout(body)

    # ------------------------------------------------------------ data

    def set_decoded_dir(self, path: Path | None) -> None:
        self.decoded_dir = path
        if path is not None:
            self.dir_label.setText(str(path))
        self.refresh_permissions()

    def _choose_dir(self) -> None:
        chosen = QFileDialog.getExistingDirectory(
            self, "Select a decoded APK folder", str(Path.home())
        )
        if chosen:
            path = Path(chosen)
            if not (path / "AndroidManifest.xml").is_file():
                QMessageBox.critical(
                    self, "Not a decoded APK", f"{path} has no AndroidManifest.xml."
                )
                return
            self.set_decoded_dir(path)

    def _manifest_path(self) -> Path | None:
        if self.decoded_dir and (self.decoded_dir / "AndroidManifest.xml").is_file():
            return self.decoded_dir / "AndroidManifest.xml"
        return None

    def refresh_permissions(self) -> None:
        self._updating_perms = True
        try:
            self._refresh_permissions_unlocked()
        finally:
            self._updating_perms = False

    def _refresh_permissions_unlocked(self) -> None:
        path = self._manifest_path()
        if not path:
            self.perm_list.clear()
            self.perm_summary.setText("no folder loaded")
            self.danger_label.hide()
            for btn in self.quick_buttons.values():
                btn.setChecked(False)
            return
        text = path.read_text(encoding="utf-8", errors="replace")
        declared = set(_PERM_RE.findall(text))
        self._declared = sorted(declared)
        self.perm_list.clear()
        for name in self._declared:
            self.perm_list.addItem(name)
        self._apply_perm_filter()
        self.perm_summary.setText(f"{len(declared)} permission(s) declared")
        dangerous = sorted(declared & _DANGEROUS_PERMS)
        if dangerous:
            self.danger_label.setText(
                "⚠ Dangerous permissions declared: " + ", ".join(d.split(".")[-1] for d in dangerous)
            )
            self.danger_label.show()
        else:
            self.danger_label.hide()
        for label, perms in self._groups.items():
            self.quick_buttons[label].setChecked(all(p in declared for p in perms))

    def _apply_perm_filter(self, *_args) -> None:
        """Show only permissions matching the filter text."""
        needle = self.perm_filter.text().strip().lower()
        for i in range(self.perm_list.count()):
            item = self.perm_list.item(i)
            item.setHidden(bool(needle) and needle not in item.text().lower())

    def _toggle_quick(self, label: str, checked: bool) -> None:
        if self._updating_perms:
            return  # programmatic state sync, not a user click
        path = self._manifest_path()
        if not path:
            for btn in self.quick_buttons.values():
                btn.setChecked(False)
            QMessageBox.information(self, "No folder", "Choose a decoded APK folder first.")
            return
        perms = self._groups[label]
        if checked:
            changed = [p for p in perms if manifest.ensure_permission(path, p)]
            if changed:
                bus.message.emit("plain", f"[+] permission added: {', '.join(changed)}")
        else:
            removed = manifest.remove_permissions(path, perms)
            if removed:
                bus.message.emit("plain", f"[-] permission removed: {', '.join(removed)}")
        self.refresh_permissions()

    def _add_custom(self) -> None:
        path = self._manifest_path()
        if not path:
            return
        name = self.custom_edit.text().strip()
        if not name:
            return
        try:
            expanded = manifest.normalize_permission(name)
            changed = [p for p in expanded if manifest.ensure_permission(path, p)]
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Cannot edit manifest", str(exc))
            return
        self.custom_edit.clear()
        self.refresh_permissions()
        bus.message.emit(
            "plain",
            f"[+] permission added: {', '.join(changed)}"
            if changed
            else f"[=] already declared: {', '.join(expanded)}",
        )

    def _remove_selected(self) -> None:
        path = self._manifest_path()
        if not path:
            return
        selected = [item.text() for item in self.perm_list.selectedItems()]
        if not selected:
            return
        removed = manifest.remove_permissions(path, selected)
        self.refresh_permissions()
        bus.message.emit(
            "plain", f"[-] removed: {', '.join(removed)}" if removed else "[=] nothing removed"
        )

    def _open_in_editor(self) -> None:
        path = self._manifest_path()
        if not path:
            QMessageBox.information(self, "No folder", "Choose a decoded APK folder first.")
            return
        self.open_requested.emit(str(path))


# ---------------------------------------------------------------------------
# Inspector (verify)
# ---------------------------------------------------------------------------


class SimpleInspector(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.run_buttons: list[QPushButton] = []

        form = QGroupBox("Post-build checks")
        grid = QGridLayout(form)
        btn, self.apk_label, self._apk_getter = _path_button_row(self, "APK…", apk=True)
        btn.clicked.connect(self.run)
        grid.addWidget(btn, 0, 0)
        grid.addWidget(self.apk_label, 0, 1)

        self.package = QLineEdit()
        self.package.setPlaceholderText("expected package (optional)")
        self.activity = QLineEdit()
        self.activity.setPlaceholderText("expected activity (optional)")
        self.iocs = QLineEdit("metasploit, frida, xposed")
        grid.addWidget(QLabel("Package"), 1, 0)
        grid.addWidget(self.package, 1, 1)
        grid.addWidget(QLabel("Activity"), 2, 0)
        grid.addWidget(self.activity, 2, 1)
        grid.addWidget(QLabel("Forbidden strings"), 3, 0)
        grid.addWidget(self.iocs, 3, 1)
        layout = QVBoxLayout(self)
        layout.addWidget(form)

        action_row = QHBoxLayout()
        run_btn = QPushButton("Run checks")
        run_btn.clicked.connect(self.run)
        self.run_buttons.append(run_btn)
        action_row.addWidget(run_btn)
        self.failures_only = QCheckBox("Show failures only")
        self.failures_only.toggled.connect(self._apply_result_filter)
        action_row.addWidget(self.failures_only)
        export_btn = QPushButton("Export results…")
        export_btn.clicked.connect(self.export_results)
        action_row.addWidget(export_btn)
        action_row.addStretch(1)
        layout.addLayout(action_row)

        self.result_summary = QLabel("run checks to see results")
        self.result_summary.setProperty("role", "muted")
        layout.addWidget(self.result_summary)

        self.results = QTreeWidget()
        self.results.setColumnCount(3)
        self.results.setHeaderLabels(["Check", "Result", "Detail"])
        self.results.setAlternatingRowColors(True)
        layout.addWidget(self.results, 1)

    def run(self) -> None:
        raw = self._apk_getter()
        if not raw:
            QMessageBox.critical(self, "Missing APK", "Select the APK to verify.")
            return
        path = Path(raw).expanduser()
        if not path.is_file():
            QMessageBox.critical(self, "Not found", f"No such file: {path}")
            return
        iocs = tuple(p.strip() for p in self.iocs.text().split(",") if p.strip())
        expected_package = self.package.text().strip() or None
        expected_activity = self.activity.text().strip() or None
        self.results.clear()

        def work():
            return verify_mod.verify_apk(
                path,
                expected_package=expected_package,
                expected_activity=expected_activity,
                forbidden_iocs=iocs,
            )

        def render(checks) -> None:
            failed = 0
            for check in checks:
                ok = bool(check.ok)
                failed += 0 if ok else 1
                item = QTreeWidgetItem(
                    [check.name, "ok" if ok else "FAIL", check.detail or ""]
                )
                item.setForeground(1, QColor("#8fd18f" if ok else "#e07a7a"))
                item.setData(0, 0x0100, not ok)  # mark failure for the filter
                self.results.addTopLevelItem(item)
            self._last_checks = list(checks)
            passed = len(checks) - failed
            color = "#8fd18f" if failed == 0 else "#e07a7a"
            self.result_summary.setText(f"{passed}/{len(checks)} checks passed")
            self.result_summary.setStyleSheet(f"color:{color}; font-weight:bold;")
            self._apply_result_filter()
            bus.status.emit(f"Verify: {passed}/{len(checks)} checks passed")

        run_task("Verify", work, render, redirects_output=False)

    def _apply_result_filter(self, *_args) -> None:
        only_failures = self.failures_only.isChecked()
        for i in range(self.results.topLevelItemCount()):
            item = self.results.topLevelItem(i)
            is_failure = bool(item.data(0, 0x0100))
            item.setHidden(only_failures and not is_failure)

    def export_results(self) -> None:
        """Save the last verification results to a text file."""
        checks = getattr(self, "_last_checks", None)
        if not checks:
            QMessageBox.information(self, "Nothing to export", "Run the checks first.")
            return
        chosen, _ = QFileDialog.getSaveFileName(
            self, "Export verification results", str(Path.home() / "verify-results.txt"),
            "Text files (*.txt);;All files (*)",
        )
        if not chosen:
            return
        lines = ["apkforge verification results", "=" * 32, ""]
        for check in checks:
            lines.append(f"[{'OK' if check.ok else 'FAIL'}] {check.name}: {check.detail or ''}")
        try:
            Path(chosen).write_text("\n".join(lines) + "\n", encoding="utf-8")
        except OSError as exc:
            QMessageBox.critical(self, "Cannot export", str(exc))
            return
        bus.status.emit(f"Verification results exported to {chosen}")


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------


class SimpleSigning(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.run_buttons: list[QPushButton] = []
        prefs = Preferences()

        box = QGroupBox("Sign an existing APK")
        grid = QGridLayout(box)
        apk_btn, self.apk_label, self._apk_getter = _path_button_row(self, "Input APK…", apk=True)
        out_btn, self.out_label, self._out_getter = _path_button_row(
            self, "Output APK…", apk=True, save=True
        )
        ks_btn, self.ks_label, self._ks_getter = _path_button_row(self, "Keystore…")
        grid.addWidget(apk_btn, 0, 0)
        grid.addWidget(self.apk_label, 0, 1)
        grid.addWidget(out_btn, 1, 0)
        grid.addWidget(self.out_label, 1, 1)
        grid.addWidget(ks_btn, 2, 0)
        grid.addWidget(self.ks_label, 2, 1)

        self.alias = QLineEdit(prefs.get("sign_alias", config.DEFAULT_KEY_ALIAS))
        self.ks_pass = QLineEdit()
        self.ks_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.ks_pass.setPlaceholderText("only for a keystore you supply")
        self.cert_cn = QLineEdit()
        self.cert_cn.setPlaceholderText("CN used when generating a keystore")
        grid.addWidget(QLabel("Alias"), 3, 0)
        grid.addWidget(self.alias, 3, 1)
        grid.addWidget(QLabel("Keystore password"), 4, 0)
        grid.addWidget(self.ks_pass, 4, 1)
        grid.addWidget(QLabel("Certificate CN"), 5, 0)
        grid.addWidget(self.cert_cn, 5, 1)

        layout = QVBoxLayout(self)
        layout.addWidget(box)
        sign_btn = QPushButton("Sign APK")
        sign_btn.clicked.connect(self.sign)
        self.run_buttons.append(sign_btn)
        layout.addWidget(sign_btn)
        layout.addStretch(1)

    def sign(self) -> None:
        apk = self._apk_getter().strip()
        if not apk or not Path(apk).expanduser().is_file():
            QMessageBox.critical(self, "Missing APK", "Select the APK to sign.")
            return
        out = self._out_getter().strip()
        if not out:
            QMessageBox.critical(self, "Missing output", "Choose where to write the signed APK.")
            return
        if Path(out).resolve() == Path(apk).resolve():
            QMessageBox.critical(self, "Bad output", "Output must differ from the input APK.")
            return
        argv = [
            "sign",
            "-a", apk,
            "-o", out,
            "--authorized",
        ]
        alias = self.alias.text().strip()
        if alias:
            argv += ["--alias", alias]
        if self.ks_pass.text():
            argv += ["--ks-pass", self.ks_pass.text()]
        if self.cert_cn.text().strip():
            argv += ["--cert-cn", self.cert_cn.text().strip()]
        ks = self._ks_getter().strip()
        if ks:
            argv += ["--keystore", ks]
        run_cli(argv, "Sign")


def copy_handler_command(path: str) -> str:
    return f"msfconsole -r {shlex.quote(path)}"
