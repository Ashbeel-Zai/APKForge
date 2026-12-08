"""Workshop tab + shared Qt front-end pieces.

CLASSIC_QSS is the base dark-grey stylesheet (black borders, light text).
DESIGNED_QSS in designed_app.py layers the two-tab layout tweaks on top of it.

The Workshop page is a single surface:

    [Decompile APK] [Open Decompiled APK folder] [Open in file manager]
    +--------------------------------------------------------------+
    | file tree                |  editor (line numbers, Ctrl+S)     |
    |                          |  Save / Undo / Redo / Compare /     |
    |                          |  Beautify                           |
    +--------------------------------------------------------------+
    | PERMISSIONS  quick buttons + custom add + remove             |
    +--------------------------------------------------------------+
    | [authorized] [Rebuild & Sign APK]  output: ...                |

Paths are picked with the OS default file dialog (QFileDialog), never typed
into entry fields.
"""

from __future__ import annotations

import difflib
from pathlib import Path

from PyQt6.QtCore import QRect, QSize, Qt, QUrl
from PyQt6.QtGui import (
    QColor,
    QFont,
    QPainter,
    QDesktopServices,
    QFileSystemModel,
)
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFileDialog,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QPlainTextEdit,
    QSplitter,
    QTreeView,
    QVBoxLayout,
    QWidget,
)

from . import manifest
from .smali import scan_smali_tree, syntax_issues
from .apk import decode as apktool_decode
from .prefs import Preferences
from .util import human_size
from .workers import bus, run_cli, run_task

# ---------------------------------------------------------------------------
# Permissions the forged app asks the victim to grant, grouped by what the
# user sees in the Android dialog. Shared by the Workshop panel and the
# Build tab quick buttons.
# ---------------------------------------------------------------------------

PERMISSION_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Internet", ("INTERNET", "ACCESS_NETWORK_STATE")),
    ("Camera", ("CAMERA",)),
    ("Location", ("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION")),
    ("Microphone", ("RECORD_AUDIO",)),
    ("Contacts", ("READ_CONTACTS", "WRITE_CONTACTS")),
    ("SMS", ("READ_SMS", "SEND_SMS", "RECEIVE_SMS")),
    ("Storage", ("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE")),
    ("Phone", ("READ_PHONE_STATE", "CALL_PHONE")),
    ("Notifications", ("POST_NOTIFICATIONS",)),
    ("Overlay", ("SYSTEM_ALERT_WINDOW",)),
    ("Boot persist", ("RECEIVE_BOOT_COMPLETED",)),
)

_MAX_TEXT_BYTES = 8 * 1024 * 1024


def _group_permissions() -> dict[str, list[str]]:
    """Short name -> full android.permission.* names."""
    out: dict[str, list[str]] = {}
    for label, shorts in PERMISSION_GROUPS:
        full: list[str] = []
        for short in shorts:
            full.extend(manifest.normalize_permission(short))
        out[label] = full
    return out


def _looks_binary(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return b"\x00" in handle.read(8192)
    except OSError:
        return True


def _decompiled_root(root: Path | None) -> Path | None:
    """Normalise a workspace path: use it, or its ``target`` subdirectory."""
    if root is None:
        return None
    root = Path(root)
    if (root / "AndroidManifest.xml").is_file():
        return root
    target = root / "target"
    if (target / "AndroidManifest.xml").is_file():
        return target
    return root


# ---------------------------------------------------------------------------
# Stylesheet
# ---------------------------------------------------------------------------

CLASSIC_QSS = """
* { font-size: 12pt; }
/* Border hierarchy: #2e2e2e is the quiet hairline for ordinary surfaces.
   #ffffff is reserved for the active tab, focused/checked widgets and the
   one important container (the tab pane), so those elements stand out. */
QMainWindow, QDialog { background: #000000; color: #ffffff; }
QWidget { background: #000000; color: #ffffff; }
QTabWidget::pane { border: 1px solid #ffffff; background: #000000; }
QTabBar { min-height: 34px; }
QTabBar::tab {
    background: #080808; color: #cccccc; border: 1px solid #2e2e2e;
    padding: 8px 20px; margin-right: 2px;
}
QTabBar::tab:selected { background: #141414; color: #ffffff; border: 1px solid #ffffff; font-weight: bold; }
QTabBar::tab:hover { background: #121212; border: 1px solid #6a6a6a; }
QPushButton {
    background: #080808; color: #ffffff; border: 1px solid #2e2e2e;
    padding: 7px 16px; min-height: 26px;
}
QPushButton:hover { background: #1a1a1a; border: 1px solid #ffffff; }
QPushButton:pressed { background: #2a2a2a; }
QPushButton:checked { background: #ffffff; color: #000000; border: 1px solid #ffffff; }
QPushButton:disabled { color: #6f6f6f; background: #050505; border: 1px solid #2e2e2e; }
QLineEdit, QComboBox, QSpinBox {
    background: #000000; color: #ffffff; border: 1px solid #2e2e2e;
    padding: 5px; min-height: 24px; selection-background-color: #3a3a3a;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border: 1px solid #ffffff; }
QComboBox QAbstractItemView {
    background: #050505; color: #ffffff;
    selection-background-color: #3a3a3a; border: 1px solid #ffffff;
}
QPlainTextEdit, QTextEdit {
    background: #000000; color: #ffffff; border: 1px solid #2e2e2e;
    selection-background-color: #3a3a3a;
}
QPlainTextEdit:focus, QTextEdit:focus { border: 1px solid #ffffff; }
QTreeView, QTreeWidget, QListWidget {
    background: #000000; color: #ffffff; border: 1px solid #2e2e2e;
    alternate-background-color: #0d0d0d;
    selection-background-color: #333333;
}
QTreeView:focus, QTreeWidget:focus, QListWidget:focus { border: 1px solid #ffffff; }
QHeaderView::section {
    background: #080808; color: #ffffff; border: 1px solid #2e2e2e; padding: 5px;
}
QLabel { color: #ffffff; background: transparent; }
QCheckBox, QRadioButton { color: #ffffff; background: transparent; spacing: 7px; }
QGroupBox {
    border: 1px solid #2e2e2e; margin-top: 12px;
    color: #ffffff; font-weight: bold;
}
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; }
QScrollBar:vertical { background: #000000; width: 11px; }
QScrollBar::handle:vertical { background: #444444; min-height: 30px; }
QScrollBar:horizontal { background: #000000; height: 11px; }
QScrollBar::handle:horizontal { background: #444444; min-width: 30px; }
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page { height: 0; width: 0; }
QStatusBar { background: #000000; color: #cccccc; border-top: 1px solid #2e2e2e; }
QProgressBar {
    border: 1px solid #2e2e2e; background: #000000;
    color: #ffffff; text-align: center; min-height: 16px;
}
QProgressBar::chunk { background: #ffffff; }
QSplitter::handle { background: #2e2e2e; }
QToolTip { background: #080808; color: #ffffff; border: 1px solid #ffffff; }
"""


# ---------------------------------------------------------------------------
# Editor with line numbers
# ---------------------------------------------------------------------------


class _LineNumberArea(QWidget):
    def __init__(self, editor: "_CodeEditor") -> None:
        super().__init__(editor)
        self._editor = editor

    def sizeHint(self) -> QSize:  # noqa: N802
        return QSize(self._editor.line_number_width(), 0)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.fillRect(event.rect(), QColor("#000000"))
        block = self._editor.firstVisibleBlock()
        number = block.blockNumber()
        top = round(
            self._editor.blockBoundingGeometry(block)
            .translated(self._editor.contentOffset())
            .top()
        )
        bottom = top + round(self._editor.blockBoundingRect(block).height())
        painter.setPen(QColor("#9a9a9a"))
        while block.isValid() and top <= event.rect().bottom():
            if block.isVisible() and bottom >= event.rect().top():
                painter.drawText(
                    0, top, self.width() - 6, self.fontMetrics().height(),
                    Qt.AlignmentFlag.AlignRight, str(number + 1),
                )
            block = block.next()
            top = bottom
            bottom = top + round(self._editor.blockBoundingRect(block).height())
            number += 1


class _CodeEditor(QPlainTextEdit):
    """QPlainTextEdit with a gutter of line numbers."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        font = QFont("DejaVu Sans Mono")
        font.setStyleHint(QFont.StyleHint.Monospace)
        font.setPointSize(11)
        self.setFont(font)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._area = _LineNumberArea(self)
        self.blockCountChanged.connect(self._on_block_count)
        self.updateRequest.connect(self._on_update)
        self._on_block_count(0)
        # Colourful syntax highlighting for smali / json / xml / java.
        from .highlight import CodeHighlighter

        self._highlighter = CodeHighlighter(self.document())

    def set_language(self, path: Path | str) -> str:
        """Detect language from *path* and apply it. Returns the language name."""
        from .highlight import language_for

        language = language_for(path)
        self._highlighter.set_language(language)
        return language

    def line_number_width(self) -> int:
        digits = max(2, len(str(self.blockCount())))
        return 16 + self.fontMetrics().horizontalAdvance("9") * digits

    def _on_block_count(self, _count: int) -> None:
        self.setViewportMargins(self.line_number_width(), 0, 0, 0)

    def _on_update(self, rect, dy: int) -> None:
        if dy:
            self._area.scroll(0, dy)
        else:
            self._area.update(0, rect.y(), self._area.width(), rect.height())
        if rect.contains(self.viewport().rect()):
            self._on_block_count(0)

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        cr = self.contentsRect()
        self._area.setGeometry(
            QRect(cr.left(), cr.top(), self.line_number_width(), cr.height())
        )


class _CompareDialog(QDialog):
    def __init__(self, parent, path: Path, diff_text: str) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"Compare — {path.name}")
        self.resize(900, 620)
        layout = QVBoxLayout(self)
        view = QPlainTextEdit()
        view.setReadOnly(True)
        view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        font = QFont("DejaVu Sans Mono")
        font.setStyleHint(QFont.StyleHint.Monospace)
        view.setFont(font)
        view.setPlainText(diff_text)
        from .highlight import CodeHighlighter

        CodeHighlighter(view.document(), "smali" if path.suffix.lower() == ".smali" else "text")
        layout.addWidget(view, 1)
        close = QPushButton("Close")
        close.clicked.connect(self.accept)
        layout.addWidget(close)


# ---------------------------------------------------------------------------
# Editor panel: tree + editor + permission editor
# ---------------------------------------------------------------------------


class EditorPanel(QWidget):
    """File tree, text editor and the permission panel for one decoded APK."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.root: Path | None = None
        self.current_file: Path | None = None
        self.on_root_changed = None  # callback set by WorkspaceTab
        self.run_buttons: list[QPushButton] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        layout.addWidget(splitter, 1)

        # -- file tree -----------------------------------------------------
        self.fs_model = QFileSystemModel(self)
        self.fs_model.setRootPath("")
        self.tree = QTreeView()
        self.tree.setModel(self.fs_model)
        for column in range(1, 4):
            self.tree.hideColumn(column)
        self.tree.setAlternatingRowColors(True)
        self.tree.doubleClicked.connect(self._on_tree_double)
        splitter.addWidget(self.tree)

        # -- editor side ----------------------------------------------------
        editor_side = QWidget()
        editor_layout = QVBoxLayout(editor_side)
        editor_layout.setContentsMargins(0, 0, 0, 0)

        self.editor = _CodeEditor()
        self.editor.document().modificationChanged.connect(self._mark_dirty)

        bar = QHBoxLayout()
        self.file_label = QLabel("no file open — double-click a file in the tree")
        self.file_label.setProperty("role", "muted")
        bar.addWidget(self.file_label, 1)
        self.lang_label = QLabel("text")
        self.lang_label.setToolTip("Syntax highlighting language (detected from the file extension)")
        self.lang_label.setStyleSheet(
            "color:#4ec9b0; border:1px solid #2e2e2e; padding:2px 8px; "
            "background:#050505; font-weight:bold;"
        )
        bar.addWidget(self.lang_label)
        self.btn_save = QPushButton("Save")
        self.btn_undo = QPushButton("Undo")
        self.btn_redo = QPushButton("Redo")
        self.btn_compare = QPushButton("Compare")
        self.btn_beautify = QPushButton("Beautify")
        for btn in (self.btn_save, self.btn_undo, self.btn_redo, self.btn_compare, self.btn_beautify):
            bar.addWidget(btn)
            self.run_buttons.append(btn)
        self.btn_save.clicked.connect(self.save_current)
        self.btn_undo.clicked.connect(self.editor.undo)
        self.btn_redo.clicked.connect(self.editor.redo)
        self.btn_compare.clicked.connect(self.compare)
        self.btn_beautify.clicked.connect(self.beautify_current)
        editor_layout.addLayout(bar)

        editor_layout.addWidget(self.editor, 1)
        splitter.addWidget(editor_side)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 3)



    # ------------------------------------------------------------ tree

    def _on_tree_double(self, index) -> None:
        path = Path(self.fs_model.filePath(index))
        if path.is_file():
            self.open_file(path)

    # ------------------------------------------------------------ root

    def set_root(self, path: Path | None) -> None:
        """Accepts a decoded folder or an APK file (decodes it first)."""
        if path is None:
            self._load_root(None)
            return
        path = Path(path).expanduser()
        if path.is_file() and path.suffix.lower() == ".apk":
            self._decode_apk(path)
        elif path.is_dir():
            if not (path / "AndroidManifest.xml").is_file():
                bus.message.emit(
                    "error",
                    f"{path} is not a decoded APK folder (no AndroidManifest.xml).",
                )
                return
            self._load_root(path)
        else:
            bus.message.emit("error", f"no such file or folder: {path}")

    def _decode_apk(self, apk: Path) -> None:
        target = Path.home() / ".apkforge" / "workspace" / apk.stem
        if target.exists() and any(target.iterdir()):
            answer = QMessageBox.question(
                self,
                "Replace workspace",
                f"{target} already exists.\nDelete it and decode fresh?",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            import shutil

            shutil.rmtree(target)

        def work():
            apktool_decode(apk, target)
            return target

        run_task("Decode", work, on_result=self._load_root, redirects_output=False)

    def _load_root(self, path: Path | None) -> None:
        self.root = path
        self.current_file = None
        self.editor.clear()
        self.editor.set_language("text.txt")
        self.lang_label.setText("plain")
        self.editor.document().setModified(False)
        self.file_label.setText(
            f"{path} — double-click a file to edit it" if path else "no workspace open"
        )
        if path is not None:
            self.fs_model.setRootPath(str(path))
            self.tree.setRootIndex(self.fs_model.index(str(path)))
        if self.on_root_changed is not None:
            self.on_root_changed(path)

    def _sync_scope(self) -> None:
        """Reload the tree from disk."""
        if self.root is not None:
            self.fs_model.setRootPath(str(self.root))
            self.tree.setRootIndex(self.fs_model.index(str(self.root)))

    # ------------------------------------------------------------ editor

    def open_file(self, path: Path | str) -> None:
        path = Path(path)
        if self.is_dirty() and self.current_file:
            answer = QMessageBox.question(
                self,
                "Unsaved changes",
                f"{self.current_file.name} has unsaved changes. Discard them?",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        try:
            if path.stat().st_size > _MAX_TEXT_BYTES or _looks_binary(path):
                self.file_label.setText(f"{path} — binary file, not editable here")
                return
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            QMessageBox.critical(self, "Cannot open", str(exc))
            return
        self.editor.setPlainText(text)
        self.editor.document().setModified(False)
        language = self.editor.set_language(path)
        self.lang_label.setText(language.upper() if language != "text" else "plain")
        self.current_file = path
        self.file_label.setText(
            f"{path}  ({human_size(path.stat().st_size)}) — Ctrl+S to save"
        )

    def is_dirty(self) -> bool:
        return self.editor.document().isModified()

    def _mark_dirty(self, *args) -> None:
        if self.current_file and self.is_dirty():
            self.file_label.setText(f"{self.current_file.name} — modified")

    def save_current(self) -> None:
        if not self.current_file:
            QMessageBox.information(self, "No file", "Open a file from the tree first.")
            return
        text = self.editor.toPlainText()
        if self.current_file.suffix.lower() == ".smali":
            issues = syntax_issues(text)
            if issues:
                shown = "\n".join(issues[:10])
                answer = QMessageBox.warning(
                    self,
                    "Smali syntax problems",
                    f"{self.current_file.name}\n\n{shown}\n\n"
                    "Rebuilding with these problems will fail.\nSave anyway?",
                )
                if answer != QMessageBox.StandardButton.Yes:
                    return
        try:
            self.current_file.write_text(text, encoding="utf-8")
        except OSError as exc:
            QMessageBox.critical(self, "Cannot save", str(exc))
            return
        self.editor.document().setModified(False)
        bus.status.emit(f"Saved {self.current_file}")
        bus.message.emit("plain", f"[+] saved {self.current_file}")

    def compare(self) -> None:
        if not self.current_file:
            QMessageBox.information(self, "No file", "Open a file from the tree first.")
            return
        try:
            disk = self.current_file.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            QMessageBox.critical(self, "Cannot read", str(exc))
            return
        edited = self.editor.toPlainText()
        diff = list(
            difflib.unified_diff(
                disk.splitlines(),
                edited.splitlines(),
                fromfile=f"a/{self.current_file.name} (on disk)",
                tofile=f"b/{self.current_file.name} (edited)",
                lineterm="",
            )
        )
        if not diff:
            bus.status.emit("Compare: no differences")
            return
        _CompareDialog(self, self.current_file, "\n".join(diff)).exec()

    def beautify_current(self) -> None:
        if not self.current_file:
            QMessageBox.information(self, "No file", "Open a file from the tree first.")
            return
        from .workspace import beautify as _beautify

        try:
            pretty = _beautify(self.editor.toPlainText(), self.current_file)
        except ValueError as exc:
            QMessageBox.critical(self, "Cannot beautify", f"{self.current_file.name}: {exc}")
            return
        self.editor.setPlainText(pretty)
        try:
            self.current_file.write_text(pretty, encoding="utf-8")
        except OSError as exc:
            QMessageBox.critical(self, "Cannot save", str(exc))
            return
        self.editor.document().setModified(False)
        bus.status.emit(f"Beautified and saved {self.current_file}")



# ---------------------------------------------------------------------------
# Workshop tab
# ---------------------------------------------------------------------------


class WorkspaceTab(QWidget):
    """The Workshop page: decode, edit, permissions, rebuild."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.prefs = Preferences()
        self.on_root_changed = None
        self.run_buttons: list[QPushButton] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)

        # -- action bar ----------------------------------------------------
        bar = QHBoxLayout()
        self.btn_decode = QPushButton("Decompile APK")
        self.btn_open_folder = QPushButton("Open Decompiled APK folder")
        self.btn_open_fm = QPushButton("Open in file manager")
        for btn in (self.btn_decode, self.btn_open_folder, self.btn_open_fm):
            bar.addWidget(btn)
            self.run_buttons.append(btn)
        self.btn_decode.clicked.connect(self._decompile)
        self.btn_open_folder.clicked.connect(self._open_existing)
        self.btn_open_fm.clicked.connect(self._open_file_manager)
        bar.addStretch(1)
        layout.addLayout(bar)

        self.editor_tab = EditorPanel()
        self.editor_tab.on_root_changed = self._root_changed
        layout.addWidget(self.editor_tab, 1)

        # -- rebuild bar ---------------------------------------------------
        rebuild_box = QHBoxLayout()
        self.authorized = QCheckBox("I am authorized to test this target")
        rebuild_box.addWidget(self.authorized)
        rebuild_box.addStretch(1)
        self.out_label = QLabel("output: (chosen on rebuild)")
        self.out_label.setProperty("role", "muted")
        rebuild_box.addWidget(self.out_label)
        self.btn_pick_out = QPushButton("Output…")
        self.btn_pick_out.clicked.connect(self._pick_output)
        self.btn_rebuild = QPushButton("Rebuild & Sign APK")
        self.btn_rebuild.clicked.connect(self.rebuild)
        for widget in (self.btn_pick_out, self.btn_rebuild):
            rebuild_box.addWidget(widget)
        self.run_buttons.extend([self.btn_pick_out, self.btn_rebuild])
        layout.addLayout(rebuild_box)
        self._out_path: str | None = self.prefs.get("workshop_output")

    # ------------------------------------------------------------ root sync

    def _root_changed(self, path: Path | None) -> None:
        if self.on_root_changed is not None:
            self.on_root_changed(path)

    def _sync_scope(self) -> None:
        self.editor_tab._sync_scope()  # noqa: SLF001

    def set_root(self, path: Path | None) -> None:
        """Accepts a decoded folder or an APK file (decodes it first)."""
        self.editor_tab.set_root(path)

    # ------------------------------------------------------------ actions

    def _decompile(self) -> None:
        chosen, _filter = QFileDialog.getOpenFileName(
            self,
            "Select target APK",
            self.prefs.get("last_apk_dir", str(Path.home())),
            "Android package (*.apk);;All files (*)",
        )
        if not chosen:
            return
        apk = Path(chosen)
        self.prefs.set("last_apk_dir", str(apk.parent))
        self.editor_tab._decode_apk(apk)  # noqa: SLF001

    def _open_existing(self) -> None:
        chosen = QFileDialog.getExistingDirectory(
            self, "Select a decoded APK folder", self.prefs.get("last_ws_dir", str(Path.home()))
        )
        if not chosen:
            return
        path = Path(chosen)
        self.prefs.set("last_ws_dir", str(path))
        if not (path / "AndroidManifest.xml").is_file():
            QMessageBox.critical(
                self,
                "Not a decoded APK",
                f"{path} has no AndroidManifest.xml.\n"
                "Decode an APK first, or pick the folder apktool created.",
            )
            return
        self.editor_tab.set_root(path)

    def _open_file_manager(self) -> None:
        path = self.editor_tab.root or Path.home()
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))

    def _pick_output(self) -> None:
        chosen, _filter = QFileDialog.getSaveFileName(
            self, "Rebuilt APK", self._out_path or "", "Android package (*.apk)"
        )
        if chosen:
            self._set_output(chosen)

    def _set_output(self, path: str) -> None:
        self._out_path = path
        self.out_label.setText(f"output: {path}")
        self.prefs.set("workshop_output", path)

    def rebuild(self) -> None:
        root = self.editor_tab.root
        if not root:
            QMessageBox.information(self, "No workspace", "Decode an APK first.")
            return
        if self.editor_tab.is_dirty() and self.editor_tab.current_file:
            answer = QMessageBox.question(
                self,
                "Unsaved changes",
                f"{self.editor_tab.current_file.name} has unsaved changes.\n"
                "Rebuild uses the files on disk. Continue anyway?",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        if not self.authorized.isChecked():
            QMessageBox.critical(
                self,
                "Authorization required",
                "Tick the authorization box: apkforge only builds against "
                "systems you own or have written permission to test.",
            )
            return
        output = self._out_path
        if not output:
            default = str(Path.home() / ".apkforge" / f"{root.name}-rebuilt.apk")
            chosen, _filter = QFileDialog.getSaveFileName(
                self, "Rebuilt APK", default, "Android package (*.apk)"
            )
            if not chosen:
                return
            self._set_output(chosen)
            output = chosen

        def scan():
            return scan_smali_tree(root)

        def proceed(issues: list[str]) -> None:
            if issues:
                shown = "\n".join(issues[:15])
                answer = QMessageBox.warning(
                    self,
                    "Smali syntax problems",
                    f"{len(issues)} problem(s) found — the rebuild would fail:\n\n"
                    f"{shown}\n\nRebuild anyway?",
                )
                if answer != QMessageBox.StandardButton.Yes:
                    return
            run_cli(
                ["rebuild", "-s", str(root), "-o", output, "--authorized"],
                "Rebuild",
            )

        run_task("Smali check", scan, on_result=proceed, redirects_output=False)
