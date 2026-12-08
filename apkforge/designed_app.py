"""Clean redesign — minimal dark grey/black, Workshop + Forge.

**Workshop** (decompiled-APK editing) + **Forge** (forging + offensive
security). All subtabs live under Forge. CLI + authorized-use-only gate
preserved. Files are picked with the OS default file dialog / file manager.
"""

from __future__ import annotations

import sys
from pathlib import Path

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QApplication,
    QMainWindow,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from . import APP_NAME, ORG_NAME, __version__, backend
from .prefs import Preferences
from .simple_app import CLASSIC_QSS, WorkspaceTab, _decompiled_root
from .simple_pages import SimpleInspector, SimpleManifest, SimpleSigning
from .tabs.doctor import DoctorPage
from .tabs.forge import ForgePage
from .tabs.handler_tab import HandlerPage
from .tabs.workspace import SmaliPage
from .workers import bus, shutdown_workers

DESIGNED_QSS = (
    CLASSIC_QSS
    + """
* { font-size: 13pt; }
QTabWidget::pane { border:1px solid #ffffff; padding:8px; }
QTabBar { min-height: 42px; }
QTabBar::tab { padding:10px 26px; min-height:34px; font-size:13pt; margin-right:-1px; }
QTabBar::tab:first { border-left:1px solid #2e2e2e; }
QPushButton { padding:9px 22px; min-height:30px; }
QLineEdit, QComboBox { padding:7px; min-height:30px; }
QHeaderView::section { padding:7px; }
QTreeView::item { padding:4px; }
QStatusBar { min-height:28px; }
QLabel { font-size:13pt; }
QCheckBox { spacing:8px; font-size:13pt; }
QMainWindow { background:#000000; }
"""
)


def _simplify_texts(root: QWidget) -> None:
    """Hide only explicitly decorative labels; never hide by word count.

    A verbose label is often an important warning or hint.  The old heuristic
    hid any label over seven words and stripped long tooltips, which could
    silently remove safety-relevant text.  Now only labels tagged with a
    decorative role are hidden, and tooltips are left intact.
    """
    try:
        from PyQt6.QtWidgets import QLabel

        decorative = {"faint", "overline", "subtitle"}
        for lab in root.findChildren(QLabel):
            role = (lab.property("role") or "").strip().lower()
            if role in decorative:
                lab.hide()
    except Exception:  # noqa: BLE001
        pass


class ProcessLogTab(QWidget):
    """Read-only monochrome log of every line emitted on the global LogBus."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)
        root.setSpacing(5)
        self.view = QPlainTextEdit()
        self.view.setReadOnly(True)
        self.view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.view.setMaximumBlockCount(10000)
        font = QFont("DejaVu Sans Mono", 12)
        font.setStyleHint(QFont.StyleHint.Monospace)
        self.view.setFont(font)
        root.addWidget(self.view, 1)
        clear = QPushButton("Clear")
        clear.clicked.connect(self.view.clear)
        row = QVBoxLayout()
        row.addWidget(clear)
        root.addLayout(row)
        bus.message.connect(self._append)

    def _append(self, level: str, text: str) -> None:
        self.view.appendPlainText(f"[{level}] {text}" if level not in ("", "plain") else text)


class DesignedMainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.prefs = Preferences()
        self.setWindowTitle(f"{APP_NAME} — Workshop + Forge")
        self.resize(1400, 900)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)

        # ---------------- WORKSHOP ----------------
        self.workspace = WorkspaceTab()

        # ---------------- FORGE ----------------
        self.forge_tabs = QTabWidget()
        self.forge_tabs.setDocumentMode(True)
        self.forge = ForgePage(self.prefs)
        self.handler = HandlerPage(self.prefs)
        self.manifest_page = SimpleManifest()
        self.smali_page = SmaliPage()
        self.inspector = SimpleInspector()
        self.signing = SimpleSigning()
        self.doctor = DoctorPage()

        self.manifest_page.open_requested.connect(self.workspace.editor_tab.open_file)
        self.smali_page.open_requested.connect(self.workspace.editor_tab.open_file)

        self.forge_tabs.addTab(self.forge, "Build")
        self.forge_tabs.addTab(self.handler, "Handler")
        self.forge_tabs.addTab(self.manifest_page, "Manifest")
        self.forge_tabs.addTab(self.smali_page, "Smali")
        self.forge_tabs.addTab(self.inspector, "Inspector")
        self.forge_tabs.addTab(self.signing, "Signing")
        self.forge_tabs.addTab(self.doctor, "Doctor")

        self.process_log = ProcessLogTab()
        self.tabs.addTab(self.workspace, "Workshop")
        self.tabs.addTab(self.forge_tabs, "Forge")
        self.tabs.addTab(self.process_log, "Process Log")
        self.setCentralWidget(self.tabs)

        # Global busy state: every tab exposes ``run_buttons``; disable them
        # all while any job runs so a second job cannot start mid-build.
        self._all_run_buttons = []
        for page in (
            self.forge, self.handler, self.manifest_page, self.smali_page,
            self.inspector, self.signing, self.doctor,
        ):
            self._all_run_buttons.extend(getattr(page, "run_buttons", ()))
        self._all_run_buttons.extend(getattr(self.workspace, "run_buttons", ()))
        bus.busy.connect(self._on_global_busy)

        self._build_menu_bar()

        self.workspace.on_root_changed = self._sync_root
        self.forge.workspace_ready.connect(self._on_workspace_ready)

        self.statusBar().showMessage(
            f"{APP_NAME} {__version__} · Workshop + Forge · authorized-use-only", 4000
        )
        bus.status.connect(self.statusBar().showMessage)

    # ------------------------------------------------------------- menu
    def _build_menu_bar(self) -> None:
        """File / View / Help menu — gives ``Save settings`` a real home."""
        from PyQt6.QtGui import QAction
        from PyQt6.QtWidgets import QMenuBar

        menubar = QMenuBar(self)
        self.setMenuBar(menubar)

        file_menu = menubar.addMenu("File")
        save_action = QAction("Save settings", self)
        save_action.setShortcut("Ctrl+S")
        save_action.triggered.connect(self._save_settings)
        file_menu.addAction(save_action)
        quit_action = QAction("Quit", self)
        quit_action.setShortcut("Ctrl+Q")
        quit_action.triggered.connect(self.close)
        file_menu.addAction(quit_action)

        view_menu = menubar.addMenu("View")
        for title, index in (("Workshop", 0), ("Forge", 1), ("Process Log", 2)):
            action = QAction(title, self)
            action.triggered.connect(
                lambda _checked=False, i=index: self.tabs.setCurrentIndex(i)
            )
            view_menu.addAction(action)

        help_menu = menubar.addMenu("Help")
        about_action = QAction("About / authorization", self)
        about_action.triggered.connect(self._show_about)
        help_menu.addAction(about_action)

    def _save_settings(self) -> None:
        self.prefs.save()
        self.statusBar().showMessage("Settings saved", 3000)
        bus.message.emit("plain", "[+] GUI settings saved")

    def _show_about(self) -> None:
        from PyQt6.QtWidgets import QMessageBox
        from . import config

        QMessageBox.information(
            self,
            "About apkforge",
            f"apkforge {__version__} — Workshop + Forge\n\n"
            f"{config.AUTHORIZATION_BANNER}\n\n"
            "GUI: python3 -m apkforge.designed_app",
        )

    def _show_backend_warning(self, message: str) -> None:
        """Surface toolchain problems inside the window, not just stderr."""
        from PyQt6.QtWidgets import QMessageBox

        QMessageBox.warning(
            self,
            "Toolchain not ready",
            f"{message}\n\nOpen the Doctor tab (Forge ▸ Doctor) to see what is "
            "missing and how to install it. Builds will fail until the required "
            "tools are available.",
        )
        self.forge_tabs.setCurrentWidget(self.doctor)
        self.tabs.setCurrentIndex(1)

    def _on_global_busy(self, busy: bool) -> None:
        for button in self._all_run_buttons:
            button.setEnabled(not busy)

    # ------------------------------------------------------------- sync
    def _sync_root(self, root: Path | None) -> None:
        decoded = _decompiled_root(root)
        self.manifest_page.set_decoded_dir(decoded)
        self.smali_page.set_decoded_dir(decoded)

    def _on_workspace_ready(self, path: str) -> None:
        if not path:
            return
        root = Path(path).expanduser()
        target = root / "target"
        if (target / "AndroidManifest.xml").is_file():
            root = target
        self.workspace.editor_tab.set_root(root)
        self.workspace._sync_scope()  # noqa: SLF001
        self.tabs.setCurrentIndex(0)

    def closeEvent(self, event) -> None:  # noqa: N802
        shutdown_workers()
        super().closeEvent(event)


def main(argv: list[str] | None = None) -> int:
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    app = QApplication(list(sys.argv if argv is None else argv))
    app.setApplicationName(APP_NAME)
    app.setOrganizationName(ORG_NAME)
    app.setApplicationVersion(__version__)
    font = QFont("DejaVu Sans Mono", 13)
    font.setStyleHint(QFont.StyleHint.Monospace)
    app.setFont(font)
    app.setStyleSheet(DESIGNED_QSS)
    app.aboutToQuit.connect(shutdown_workers)

    window = DesignedMainWindow()
    _simplify_texts(window)
    window.show()

    try:
        backend.ensure_backend()
    except backend.BackendNotAvailable as exc:
        # Show the problem where the operator can see it — a GUI launched from
        # a file manager has no terminal to receive a stderr warning.
        print(f"warning: {exc}", file=sys.stderr)
        window._show_backend_warning(str(exc))  # noqa: SLF001

    return app.exec()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
