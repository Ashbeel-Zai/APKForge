"""Forge > Smali: search a decoded APK for smali code, open it in Workshop."""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..util import human_size
from ..workers import bus, run_task

_MAX_RESULTS = 500


class SmaliPage(QWidget):
    open_requested = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.decoded_dir: Path | None = None
        self.run_buttons: list[QPushButton] = []

        top = QHBoxLayout()
        choose = QPushButton("Choose decoded APK folder…")
        choose.clicked.connect(self._choose_dir)
        self.dir_label = QLabel("(no folder)")
        self.dir_label.setProperty("role", "muted")
        top.addWidget(choose)
        top.addWidget(self.dir_label, 1)
        top.addStretch(1)

        box = QGroupBox("Search smali")
        grid = QGridLayout(box)
        self.query = QLineEdit()
        self.query.setPlaceholderText("text to find in *.smali, e.g. Lmetasploit;")
        grid.addWidget(self.query, 0, 0)
        search_btn = QPushButton("Search")
        search_btn.clicked.connect(self.search)
        self.run_buttons.append(search_btn)
        grid.addWidget(search_btn, 0, 1)
        self.case_sensitive = QCheckBox("Match case")
        grid.addWidget(self.case_sensitive, 0, 2)
        beautify_btn = QPushButton("Beautify all smali")
        beautify_btn.clicked.connect(self.beautify_all)
        self.run_buttons.append(beautify_btn)
        grid.addWidget(beautify_btn, 0, 3)

        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addWidget(box)

        result_row = QHBoxLayout()
        self.result_summary = QLabel("no search yet")
        self.result_summary.setProperty("role", "muted")
        result_row.addWidget(self.result_summary, 1)
        copy_btn = QPushButton("Copy selected line")
        copy_btn.clicked.connect(self.copy_selected)
        result_row.addWidget(copy_btn)
        layout.addLayout(result_row)

        self.results = QTreeWidget()
        self.results.setColumnCount(3)
        self.results.setHeaderLabels(["File", "Line", "Text"])
        self.results.setAlternatingRowColors(True)
        self.results.itemDoubleClicked.connect(self._open_result)
        layout.addWidget(self.results, 1)

    def set_decoded_dir(self, path: Path | None) -> None:
        self.decoded_dir = path
        self.dir_label.setText(str(path) if path else "(no folder)")

    def _choose_dir(self) -> None:
        chosen = QFileDialog.getExistingDirectory(
            self, "Select a decoded APK folder", str(Path.home())
        )
        if chosen:
            self.set_decoded_dir(Path(chosen))

    def _smali_files(self) -> list[Path]:
        if not self.decoded_dir:
            return []
        return sorted(self.decoded_dir.rglob("*.smali"))

    def search(self) -> None:
        needle = self.query.text()
        if not needle:
            QMessageBox.information(self, "Empty query", "Type text to search for.")
            return
        if not self.decoded_dir:
            QMessageBox.information(self, "No folder", "Choose a decoded APK folder first.")
            return
        files = self._smali_files()
        case = self.case_sensitive.isChecked()
        self.results.clear()

        def work():
            hits: list[tuple[str, int, str]] = []
            needle_cmp = needle if case else needle.lower()
            for path in files:
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for lineno, line in enumerate(text.splitlines(), start=1):
                    hay = line if case else line.lower()
                    if needle_cmp in hay:
                        hits.append((str(path), lineno, line.strip()))
                        if len(hits) >= _MAX_RESULTS:
                            return hits
                if len(hits) >= _MAX_RESULTS:
                    break
            return hits

        def render(hits) -> None:
            for path, lineno, line in hits:
                QTreeWidgetItem(self.results, [path, str(lineno), line[:200]])
            self.result_summary.setText(f"{len(hits)} hit(s)" + (" — capped at 500" if len(hits) >= _MAX_RESULTS else ""))
            bus.status.emit(f"Smali search: {len(hits)} hit(s)")

        run_task("Smali search", work, render, redirects_output=False)

    def _open_result(self, item: QTreeWidgetItem, _column: int) -> None:
        self.open_requested.emit(item.text(0))

    def copy_selected(self) -> None:
        """Copy the selected result line to the clipboard."""
        from PyQt6.QtWidgets import QApplication

        items = self.results.selectedItems()
        if not items:
            QMessageBox.information(self, "Nothing selected", "Select a result row first.")
            return
        text = "\n".join(
            f"{item.text(0)}:{item.text(1)}:{item.text(2)}" for item in items
        )
        QApplication.clipboard().setText(text)
        bus.status.emit("Copied selected result(s) to clipboard")

    def beautify_all(self) -> None:
        if not self.decoded_dir:
            QMessageBox.information(self, "No folder", "Choose a decoded APK folder first.")
            return
        files = self._smali_files()

        def work():
            from ..workspace import beautify as _beautify

            changed = 0
            for path in files:
                try:
                    pretty = _beautify(path.read_text(encoding="utf-8", errors="replace"), path)
                    path.write_text(pretty, encoding="utf-8")
                    changed += 1
                except (OSError, ValueError):
                    continue
            return changed

        def render(changed) -> None:
            bus.message.emit("plain", f"[+] beautified {changed}/{len(files)} smali files")
            bus.status.emit(f"Beautified {changed} smali files")

        run_task("Beautify smali", work, render, redirects_output=False)
