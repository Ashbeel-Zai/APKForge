"""Forge > Handler: write the msfconsole resource script for a build."""

from __future__ import annotations

import shlex

from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from .. import config, payload
from ..prefs import Preferences
from ..workers import bus, run_cli


class HandlerPage(QWidget):
    def __init__(self, prefs: Preferences | None = None) -> None:
        super().__init__()
        self.prefs = prefs or Preferences()
        self.run_buttons: list[QPushButton] = []

        box = QGroupBox("msfconsole resource script")
        grid = QGridLayout(box)

        grid.addWidget(QLabel("LHOST"), 0, 0)
        self.lhost = QLineEdit()
        self.lhost.setText(self.prefs.get("handler_lhost", ""))
        grid.addWidget(self.lhost, 0, 1)
        auto_btn = QPushButton("Auto")
        auto_btn.setFixedWidth(80)
        auto_btn.clicked.connect(self._auto_lhost)
        grid.addWidget(auto_btn, 0, 2)

        grid.addWidget(QLabel("LPORT"), 1, 0)
        self.lport = QLineEdit(
            self.prefs.get("handler_lport", str(config.DEFAULT_LPORT))
        )
        self.lport.setFixedWidth(120)
        grid.addWidget(self.lport, 1, 1)

        grid.addWidget(QLabel("Payload"), 2, 0)
        self.payload_combo = QComboBox()
        self.payload_combo.addItems(config.KNOWN_PAYLOADS)
        self.payload_combo.setEditable(True)
        saved_payload = self.prefs.get("handler_payload", config.DEFAULT_PAYLOAD)
        if saved_payload:
            self.payload_combo.setCurrentText(saved_payload)
        grid.addWidget(self.payload_combo, 2, 1, 1, 2)

        grid.addWidget(QLabel("Output .rc"), 3, 0)
        out_row = QHBoxLayout()
        self.out = QLineEdit(self.prefs.get("handler_out", "handler.rc"))
        browse = QPushButton("Browse…")
        browse.setFixedWidth(100)
        browse.clicked.connect(self._browse_out)
        out_row.addWidget(self.out, 1)
        out_row.addWidget(browse)
        grid.addLayout(out_row, 3, 1, 1, 2)

        self.launch_after = QCheckBox("Launch msfconsole now (blocks until it exits)")
        grid.addWidget(self.launch_after, 4, 0, 1, 3)

        layout = QVBoxLayout(self)
        layout.addWidget(box)
        buttons = QHBoxLayout()
        write_btn = QPushButton("Write handler")
        write_btn.clicked.connect(self.write)
        copy_btn = QPushButton("Copy msfconsole command")
        copy_btn.clicked.connect(self.copy_command)
        self.run_buttons.extend([write_btn, copy_btn])
        buttons.addWidget(write_btn)
        buttons.addWidget(copy_btn)
        buttons.addStretch(1)
        layout.addLayout(buttons)
        note = QLabel(
            "The payload, LHOST and LPORT must match the APK exactly or the session "
            "never arrives."
        )
        note.setProperty("role", "muted")
        note.setWordWrap(True)
        layout.addWidget(note)
        layout.addStretch(1)

    def _auto_lhost(self) -> None:
        self.lhost.setText(payload.detect_local_ip())

    def _browse_out(self) -> None:
        from PyQt6.QtWidgets import QFileDialog

        chosen, _ = QFileDialog.getSaveFileName(self, "Handler .rc", "handler.rc")
        if chosen:
            self.out.setText(chosen)

    def _argv(self) -> list[str]:
        argv = [
            "handler",
            "--lhost", self.lhost.text().strip(),
            "--lport", self.lport.text().strip(),
            "--payload", self.payload_combo.currentText().strip(),
            "--out", self.out.text().strip() or "handler.rc",
        ]
        if self.launch_after.isChecked():
            argv.append("--run")
        return argv

    def write(self) -> None:
        if not self.lhost.text().strip():
            QMessageBox.critical(self, "Missing LHOST", "Enter the listener address.")
            return
        try:
            int(self.lport.text().strip())
        except ValueError:
            QMessageBox.critical(self, "Bad LPORT", "LPORT must be a number.")
            return
        self.prefs.update({
            "handler_lhost": self.lhost.text().strip(),
            "handler_lport": self.lport.text().strip(),
            "handler_payload": self.payload_combo.currentText().strip(),
            "handler_out": self.out.text().strip(),
        })
        run_cli(self._argv(), "Handler")

    def copy_command(self) -> None:
        from PyQt6.QtWidgets import QApplication

        path = self.out.text().strip() or "handler.rc"
        QApplication.clipboard().setText(f"msfconsole -r {shlex.quote(path)}")
        bus.status.emit("msfconsole command copied to clipboard.")
