"""Forge > Doctor: presence and version of every external tool."""

from __future__ import annotations

from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QLabel,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .. import doctor as doctor_mod
from ..workers import bus, run_task


class DoctorPage(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.run_buttons: list[QPushButton] = []

        layout = QVBoxLayout(self)
        top_row = QVBoxLayout()
        note = QLabel(
            "Presence and version of every external tool. Required entries block a "
            "build; optional ones only block the pipeline that uses them."
        )
        note.setProperty("role", "muted")
        note.setWordWrap(True)
        top_row.addWidget(note)
        check_btn = QPushButton("Re-check")
        check_btn.clicked.connect(self.check)
        self.run_buttons.append(check_btn)
        top_row.addWidget(check_btn)
        layout.addLayout(top_row)

        self.tree = QTreeWidget()
        self.tree.setColumnCount(4)
        self.tree.setHeaderLabels(["Tool", "Status", "Path / version", "Install hint"])
        self.tree.setAlternatingRowColors(True)
        layout.addWidget(self.tree, 1)

        self.summary = QLabel("")
        self.summary.setProperty("role", "muted")
        layout.addWidget(self.summary)

    def check(self) -> None:
        self.tree.clear()

        def work():
            return doctor_mod.run_doctor()

        def render(checks) -> None:
            missing = 0
            for check in checks:
                if check.ok:
                    status, color = "ok", "#8fd18f"
                    detail = check.version or check.path or ""
                    hint = ""
                elif check.required:
                    status, color = "MISSING", "#e07a7a"
                    detail = ""
                    hint = check.hint
                    missing += 1
                else:
                    status, color = "optional", "#d8b96a"
                    detail = ""
                    hint = check.hint
                item = QTreeWidgetItem([check.name, status, detail, hint])
                item.setForeground(1, QColor(color))
                self.tree.addTopLevelItem(item)
            if missing:
                self.summary.setText(
                    f"{missing} required tool(s) missing — a build will stop at preflight."
                )
                bus.message.emit("error", "doctor: required tools missing")
            else:
                self.summary.setText("All required tools present.")
                bus.message.emit("plain", "[+] doctor: all required tools present")

        run_task("Doctor", work, render, redirects_output=False)
