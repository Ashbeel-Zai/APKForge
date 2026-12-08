"""Forge > Build: the full decode ▸ inject ▸ rebuild ▸ align ▸ sign ▸ verify chain.

The argument mapping lives in gui.BuildOptions (a pure dataclass shared with
the tests), so this page only collects widget state. Quick permission buttons
(CAMERA, LOCATION, …) merge into --extra-permissions: they are the
permissions the forged app asks the victim to allow.
"""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from .. import config, payload
from ..build_options import SANDBOX_CHECKS, BuildOptions, _as_int
from ..prefs import Preferences
from ..simple_app import PERMISSION_GROUPS
from ..workers import bus, run_cli

DEFAULT_PERMISSION_MODES = ("minimal", "all", "camera,files,mic", "location,sms,contacts")


class PathPicker(QWidget):
    """A button + path label; the label doubles as the stored value."""

    def __init__(self, label: str, *, save: bool = False, apk: bool = False) -> None:
        super().__init__()
        self.save = save
        self.apk = apk
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        self.btn = QPushButton(label)
        self.value_label = QLabel("(not selected)")
        self.value_label.setProperty("role", "muted")
        row.addWidget(self.btn)
        row.addWidget(self.value_label, 1)
        self.btn.clicked.connect(self.pick)

    def pick(self) -> None:
        home = str(Path.home())
        if self.save:
            pattern = "Android package (*.apk)" if self.apk else "All files (*)"
            chosen, _ = QFileDialog.getSaveFileName(self, self.btn.text(), home, pattern)
        else:
            pattern = "Android package (*.apk);;All files (*)" if self.apk else "All files (*)"
            chosen, _ = QFileDialog.getOpenFileName(self, self.btn.text(), home, pattern)
        if chosen:
            self.set(chosen)

    def set(self, value: str) -> None:
        self.value_label.setText(value)
        self.value_label.setStyleSheet("")

    def get(self) -> str:
        raw = self.value_label.text()
        return "" if raw == "(not selected)" else raw.strip()


class Collapsible(QGroupBox):
    """Group box whose content hides when the title checkbox is unchecked.

    Used to tuck expert-only fields away without removing any feature:
    everything stays collected and mapped exactly as before.
    """

    def __init__(self, title: str, *, checked: bool = False) -> None:
        super().__init__(title)
        self.setCheckable(True)
        self.setChecked(checked)
        self.content = QWidget()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(2, 2, 2, 2)
        outer.addWidget(self.content)
        self.toggled.connect(self._sync)
        self._sync(self.isChecked())

    def _sync(self, checked: bool) -> None:
        self.content.setVisible(checked)


class ForgePage(QWidget):
    workspace_ready = pyqtSignal(str)

    def __init__(self, prefs: Preferences | None = None) -> None:
        super().__init__()
        self.prefs = prefs or Preferences()
        self.run_buttons: list[QPushButton] = []
        self.last_output: str = ""

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        body = QWidget()
        column = QVBoxLayout(body)
        scroll.setWidget(body)
        outer.addWidget(scroll, 1)

        column.addWidget(self._section_target())
        column.addWidget(self._section_payload())
        column.addWidget(self._section_stealth())
        column.addWidget(self._section_signing())

        # -- footer ---------------------------------------------------------
        footer = QHBoxLayout()
        self.authorized = QCheckBox("I am authorized to test this target")
        footer.addWidget(self.authorized)
        self.chain = QLabel("  DECODE ▸ INJECT ▸ REBUILD ▸ ALIGN ▸ SIGN ▸ VERIFY")
        self.chain.setProperty("role", "muted")
        footer.addWidget(self.chain)
        footer.addStretch(1)
        self.btn_dry = QPushButton("Dry run")
        self.btn_build = QPushButton("BUILD APK")
        self.btn_open_ws = QPushButton("Open result in Workshop")
        self.btn_open_ws.setEnabled(False)
        for btn in (self.btn_dry, self.btn_build, self.btn_open_ws):
            footer.addWidget(btn)
            self.run_buttons.append(btn)
        self.btn_dry.clicked.connect(self.dry_run)
        self.btn_build.clicked.connect(self.build)
        self.btn_open_ws.clicked.connect(self._open_in_workshop)
        outer.addLayout(footer)  # fixed below the scroll area

        self.progress = QProgressBar()
        self.progress.setMaximumHeight(14)
        self.progress.setTextVisible(False)
        outer.addWidget(self.progress)
        bus.busy.connect(self._on_busy)
        bus.job_done.connect(self._on_job_done)

        saved = self.prefs.get("forge_apk")
        if saved and Path(saved).is_file():
            self.apk_picker.set(saved)

    # ------------------------------------------------------------ sections

    def _section_target(self) -> QGroupBox:
        box = QGroupBox("1 · TARGET APK")
        grid = QGridLayout(box)
        self.apk_picker = PathPicker("Target APK…", apk=True)
        self.out_picker = PathPicker("Output APK…", apk=True, save=True)
        grid.addWidget(self.apk_picker, 0, 0, 1, 2)
        grid.addWidget(self.out_picker, 1, 0, 1, 2)
        self.activity = QLineEdit()
        self.activity.setPlaceholderText("activity override — only when launcher discovery picks wrong")
        self.dex_dir = QLineEdit()
        self.dex_dir.setPlaceholderText("smali/… dir override — near-64k-method apps (inline mode)")
        grid.addWidget(self.activity, 2, 0, 1, 2)
        grid.addWidget(self.dex_dir, 3, 0, 1, 2)
        self.apk_picker.btn.clicked.connect(self._after_apk_pick)
        return box

    def _after_apk_pick(self) -> None:
        raw = self.apk_picker.value_label.text()
        if raw == "(not selected)":
            return
        path = Path(raw)
        self.prefs.set("forge_apk", str(path))
        if path.suffix.lower() == ".apk" and not self.out_picker.get():
            self.out_picker.set(str(path.with_name(path.stem + "-forged.apk")))

    def _section_payload(self) -> QGroupBox:
        box = QGroupBox("2 · PAYLOAD")
        grid = QGridLayout(box)
        row = 0
        grid.addWidget(QLabel("LHOST"), row, 0)
        self.lhost = QLineEdit()
        grid.addWidget(self.lhost, row, 1)
        auto_btn = QPushButton("Auto")
        auto_btn.setFixedWidth(80)
        auto_btn.clicked.connect(self._auto_lhost)
        grid.addWidget(auto_btn, row, 2)
        row += 1
        grid.addWidget(QLabel("LPORT"), row, 0)
        self.lport = QLineEdit(str(config.DEFAULT_LPORT))
        self.lport.setFixedWidth(120)
        grid.addWidget(self.lport, row, 1)
        row += 1
        grid.addWidget(QLabel("Payload"), row, 0)
        self.payload_combo = QComboBox()
        self.payload_combo.addItems(config.KNOWN_PAYLOADS)
        self.payload_combo.setEditable(True)
        grid.addWidget(self.payload_combo, row, 1)
        row += 1
        grid.addWidget(QLabel("Permissions"), row, 0)
        self.permissions_combo = QComboBox()
        self.permissions_combo.setEditable(True)
        self.permissions_combo.addItems(DEFAULT_PERMISSION_MODES)
        grid.addWidget(self.permissions_combo, row, 1)
        row += 1

        perms_label = QLabel("Permissions the forged app asks the victim to allow:")
        grid.addWidget(perms_label, row, 0, 1, 3)
        row += 1
        perm_widget = QWidget()
        perm_grid = QGridLayout(perm_widget)
        perm_grid.setContentsMargins(0, 0, 0, 0)
        self.perm_buttons: dict[str, QPushButton] = {}
        for index, (label, _perms) in enumerate(PERMISSION_GROUPS):
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setToolTip(", ".join(p.removeprefix("android.permission.") for p in
                                     _expand_group(label)))
            btn.toggled.connect(self._update_perm_summary)
            self.perm_buttons[label] = btn
            perm_grid.addWidget(btn, index // 6, index % 6)
        grid.addWidget(perm_widget, row, 0, 1, 3)
        row += 1

        self.custom_perms = QLineEdit()
        self.custom_perms.setPlaceholderText(
            "custom permissions — comma separated (android.permission.CAMERA or camera,record_audio)"
        )
        grid.addWidget(self.custom_perms, row, 0, 1, 3)
        row += 1
        self.perm_summary = QLabel("selected: (none)")
        self.perm_summary.setProperty("role", "muted")
        grid.addWidget(self.perm_summary, row, 0, 1, 3)
        row += 1
        grid.addWidget(QLabel("Extra msfvenom args"), row, 0)
        self.msfvenom_args = QLineEdit()
        self.msfvenom_args.setPlaceholderText("advanced — passed straight through, e.g. PrependMigrate=true")
        grid.addWidget(self.msfvenom_args, row, 1, 1, 2)
        return box

    def _section_stealth(self) -> QGroupBox:
        box = QGroupBox("3 · STEALTH & DELIVERY")
        column = QVBoxLayout(box)

        # Plain-language intro + Required/Optional legend.
        legend = QLabel(
            "<b>Required:</b> <span style='color:#ff7b72'>•</span> choose a delivery mode below. "
            "<b>Optional:</b> safe defaults are filled in — expand “Fine-tuning” only to override."
        )
        legend.setWordWrap(True)
        legend.setStyleSheet("color:#cccccc; background:#080808; padding:7px; "
                             "border:1px solid #2e2e2e;")
        column.addWidget(legend)

        intro = QLabel("How should the payload be delivered? <span style='color:#ff7b72'>*</span>")
        intro.setTextFormat(Qt.TextFormat.RichText)
        column.addWidget(intro)
        self.preset_inline = QRadioButton(
            "Inline — payload is baked into the APK (simplest; needs no Android SDK)"
        )
        self.preset_stealth = QRadioButton(
            "Stealth — APK ships no payload; encrypted blob, anti-analysis & persistence"
        )
        self.preset_inline.setToolTip(
            "Required choice. Inline puts the payload bytes directly in the DEX. "
            "Fastest to build, easiest for an analyst to find."
        )
        self.preset_stealth.setToolTip(
            "Required choice. The loader fetches/decrypts the payload at runtime. "
            "Harder to detect; needs the stage key to open the blob later."
        )
        if config.DEFAULT_STAGE_MODE == "encrypted":
            self.preset_stealth.setChecked(True)
        else:
            self.preset_inline.setChecked(True)
        # source-of-truth widgets the presets drive; collect() reads these
        # exactly like the old page did. stage_mode stays invisible (the
        # radios are its UI); stealth is shown in the advanced area.
        self.stage_mode = QComboBox()
        self.stage_mode.addItems(config.STAGE_MODES)
        self.stage_mode.setCurrentText(config.DEFAULT_STAGE_MODE)
        self.stage_mode.currentTextChanged.connect(self._stage_mode_changed)
        self.stealth = QCheckBox("Stealth preset — encrypted + every layer on (optional)")
        self.stealth.setToolTip(
            "Driven by the radio above; uncheck here for the raw encrypted "
            "pipeline without the preset extras."
        )
        self.preset_inline.toggled.connect(self._apply_preset)
        self.preset_stealth.toggled.connect(self._apply_preset)
        column.addWidget(self.preset_inline)
        column.addWidget(self.preset_stealth)

        # ---- Optional fine-tuning, split into labelled groups ----
        adv = Collapsible("Fine-tuning (all optional — defaults shown)", checked=False)
        grid = QGridLayout(adv.content)

        def group_header(title: str, row: int) -> int:
            header = QLabel(f"<b>{title}</b>")
            header.setTextFormat(Qt.TextFormat.RichText)
            header.setStyleSheet("color:#7ee787; padding-top:6px;")
            grid.addWidget(header, row, 0, 1, 3)
            return row + 1

        row = 0
        row = group_header("Stealth layers", row)
        grid.addWidget(self.stealth, row, 0, 1, 3)
        row += 1
        self.no_obfuscate = QCheckBox("Skip R8 rename (debugging only)")
        self.no_obfuscate.setToolTip("Optional. Leave off to keep identifier obfuscation.")
        self.persist = QCheckBox("Persistence — restart after reboot (BOOT_COMPLETED)")
        self.no_native_libs = QCheckBox("Do not copy lib/*.so from the payload")
        self.strict_ioc = QCheckBox("Strict IOC scan — fail the build if a payload string survives")
        self.strict_ioc.setToolTip("Optional. Recommended: catches leftover payload strings.")
        for widget in (self.no_obfuscate, self.persist, self.no_native_libs, self.strict_ioc):
            grid.addWidget(widget, row, 0, 1, 3)
            row += 1

        row = group_header("Payload identity (optional — random unless set)", row)
        grid.addWidget(QLabel("Loader package"), row, 0)
        self.loader_package = QLineEdit()
        self.loader_package.setPlaceholderText("default: random per build")
        grid.addWidget(self.loader_package, row, 1, 1, 2)
        row += 1
        grid.addWidget(QLabel("Process name"), row, 0)
        self.process_name = QLineEdit()
        self.process_name.setPlaceholderText("default: random :xxxxxxxx")
        grid.addWidget(self.process_name, row, 1, 1, 2)
        row += 1
        grid.addWidget(QLabel("Payload class"), row, 0)
        self.payload_class = QLineEdit("com.metasploit.stage.Payload")
        grid.addWidget(self.payload_class, row, 1, 1, 2)
        row += 1
        grid.addWidget(QLabel("Payload method"), row, 0)
        self.payload_method = QLineEdit("start")
        grid.addWidget(self.payload_method, row, 1, 1, 2)
        row += 1
        grid.addWidget(QLabel("minSdk"), row, 0)
        self.min_api = QLineEdit(str(config.DEFAULT_MIN_API))
        self.min_api.setFixedWidth(120)
        grid.addWidget(self.min_api, row, 1)
        row += 1

        row = group_header("Anti-analysis (optional — only used in stealth mode)", row)
        grid.addWidget(QLabel("Policy on detection"), row, 0)
        self.anti_sandbox = QComboBox()
        self.anti_sandbox.addItems(("delay", "abort", "off"))
        grid.addWidget(self.anti_sandbox, row, 1)
        row += 1
        grid.addWidget(QLabel("Delay (s)"), row, 0)
        self.sandbox_delay = QLineEdit(str(config.DEFAULT_SANDBOX_DELAY))
        self.sandbox_delay.setFixedWidth(120)
        grid.addWidget(self.sandbox_delay, row, 1)
        row += 1
        grid.addWidget(QLabel("Jitter (s)"), row, 0)
        self.sandbox_jitter = QLineEdit(str(config.DEFAULT_SANDBOX_JITTER))
        self.sandbox_jitter.setFixedWidth(120)
        grid.addWidget(self.sandbox_jitter, row, 1)
        row += 1
        checks_row = QHBoxLayout()
        checks_row.addWidget(QLabel("Checks:"))
        self.sandbox_check_vars: dict[str, QCheckBox] = {}
        for name, label in SANDBOX_CHECKS:
            check = QCheckBox(label)
            check.setChecked(True)
            self.sandbox_check_vars[name] = check
            checks_row.addWidget(check)
        checks_row.addStretch(1)
        grid.addLayout(checks_row, row, 0, 1, 3)
        row += 1

        row = group_header("Staged delivery (optional — one URL / pin per line)", row)
        note = QLabel(
            "With a stage URL, the APK ships no payload — the loader fetches the "
            "blob at runtime. Leave empty to keep the blob inside the APK."
        )
        note.setProperty("role", "muted")
        note.setWordWrap(True)
        grid.addWidget(note, row, 0, 1, 3)
        row += 1
        grid.addWidget(QLabel("Stage URLs"), row, 0)
        self.stage_urls = QPlainTextEdit()
        self.stage_urls.setFixedHeight(64)
        grid.addWidget(self.stage_urls, row, 1, 1, 2)
        row += 1
        grid.addWidget(QLabel("Certificate pins"), row, 0)
        self.stage_pins = QPlainTextEdit()
        self.stage_pins.setFixedHeight(64)
        grid.addWidget(self.stage_pins, row, 1, 1, 2)
        row += 1
        self.stage_embed = QCheckBox("Also embed the blob when URLs are set (fallback asset)")
        grid.addWidget(self.stage_embed, row, 0, 1, 3)
        row += 1
        grid.addWidget(QLabel("Stage key (64 hex)"), row, 0)
        self.stage_key = QLineEdit()
        self.stage_key.setPlaceholderText("default: random per build")
        grid.addWidget(self.stage_key, row, 1, 1, 2)
        row += 1
        grid.addWidget(QLabel("Stage passphrase"), row, 0)
        self.stage_pass = QLineEdit()
        self.stage_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.stage_pass.setPlaceholderText("use a key or a passphrase, not both")
        grid.addWidget(self.stage_pass, row, 1, 1, 2)
        row += 1
        self.stage_out_picker = PathPicker("Stage blob output… (optional)", save=True)
        grid.addWidget(self.stage_out_picker, row, 0, 1, 3)
        column.addWidget(adv)
        return box

    def _apply_preset(self, *args) -> None:
        if self.preset_stealth.isChecked():
            self.stage_mode.setCurrentText("encrypted")
            self.stealth.setChecked(True)
        else:
            self.stage_mode.setCurrentText("inline")
            self.stealth.setChecked(False)

    def _stage_mode_changed(self, mode: str) -> None:
        # keep the preset radios honest when advanced controls change the mode
        if mode == "encrypted" and not self.stealth.isChecked():
            self.preset_stealth.setChecked(True)
        elif mode == "inline" and self.stealth.isChecked():
            self.stealth.setChecked(False)
            self.preset_inline.setChecked(True)

    def _section_signing(self) -> QGroupBox:
        box = QGroupBox("4 · SIGNING & OUTPUT")
        column = QVBoxLayout(box)

        legend = QLabel(
            "<b>Required:</b> <span style='color:#ff7b72'>•</span> pick one signing mode. "
            "<b>Optional:</b> the output path is suggested automatically; "
            "keystore details only matter if you choose “My own keystore”."
        )
        legend.setWordWrap(True)
        legend.setStyleSheet("color:#cccccc; background:#080808; padding:7px; "
                             "border:1px solid #2e2e2e;")
        column.addWidget(legend)

        intro = QLabel("How should the APK be signed? <span style='color:#ff7b72'>*</span>")
        intro.setTextFormat(Qt.TextFormat.RichText)
        column.addWidget(intro)
        self.sign_auto = QRadioButton(
            "Automatic — apkforge creates and manages a keystore (recommended)"
        )
        self.sign_auto.setToolTip("Required choice. Best for most builds; no setup needed.")
        self.sign_own = QRadioButton("My own keystore — supply the .jks file below")
        self.sign_own.setToolTip("Required choice. Use when you must control the signing identity.")
        self.sign_auto.setChecked(True)
        column.addWidget(self.sign_auto)
        column.addWidget(self.sign_own)

        self.own_box = Collapsible(
            "Keystore details — required only for “My own keystore”", checked=False
        )
        grid = QGridLayout(self.own_box.content)
        self.ks_picker = PathPicker("Keystore file… (required for own keystore)")
        grid.addWidget(self.ks_picker, 0, 0, 1, 3)
        grid.addWidget(QLabel("Alias (optional)"), 1, 0)
        self.alias = QLineEdit(config.DEFAULT_KEY_ALIAS)
        self.alias.setFixedWidth(200)
        grid.addWidget(self.alias, 1, 1)
        grid.addWidget(QLabel("Keystore password (optional)"), 2, 0)
        self.ks_pass = QLineEdit()
        self.ks_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.ks_pass.setPlaceholderText("only for a keystore you supply")
        grid.addWidget(self.ks_pass, 2, 1)
        grid.addWidget(QLabel("Certificate CN (optional)"), 3, 0)
        self.cert_cn = QLineEdit()
        self.cert_cn.setPlaceholderText("used when generating a keystore")
        grid.addWidget(self.cert_cn, 3, 1)
        grid.addWidget(QLabel("Certificate O (optional)"), 4, 0)
        self.cert_o = QLineEdit()
        grid.addWidget(self.cert_o, 4, 1)
        column.addWidget(self.own_box)
        self.sign_own.toggled.connect(self.own_box.setChecked)
        self.sign_auto.toggled.connect(lambda checked: self.own_box.setChecked(not checked))

        adv = Collapsible("Output & debugging (all optional)", checked=False)
        grid2 = QGridLayout(adv.content)
        self.no_align = QCheckBox("Skip zipalign (optional — not recommended)")
        self.keep_workdir = QCheckBox("Keep the temporary workdir (optional — for debugging)")
        self.print_json = QCheckBox("Print the JSON report to the console (optional)")
        for index, widget in enumerate((self.no_align, self.keep_workdir, self.print_json)):
            grid2.addWidget(widget, index, 0, 1, 3)
        self.workdir_picker = PathPicker("Workdir base… (optional)")
        self.handler_out_picker = PathPicker("Handler .rc output… (optional)", save=True)
        self.report_out_picker = PathPicker("Report JSON output… (optional)", save=True)
        grid2.addWidget(self.workdir_picker, 3, 0, 1, 3)
        grid2.addWidget(self.handler_out_picker, 4, 0, 1, 3)
        grid2.addWidget(self.report_out_picker, 5, 0, 1, 3)
        column.addWidget(adv)
        return box

    # ------------------------------------------------------------ behaviour

    def _auto_lhost(self) -> None:
        self.lhost.setText(payload.detect_local_ip())
        bus.status.emit(f"Detected LHOST {self.lhost.text()}")

    def _update_perm_summary(self, *args) -> None:
        selected = [label for label, btn in self.perm_buttons.items() if btn.isChecked()]
        self.perm_summary.setText(
            "selected: " + (", ".join(selected) if selected else "(none)")
        )

    def _text_lines(self, edit: QPlainTextEdit) -> list[str]:
        return [l.strip() for l in edit.toPlainText().splitlines() if l.strip()]

    def selected_quick_permissions(self) -> str:
        perms: list[str] = []
        for label, btn in self.perm_buttons.items():
            if btn.isChecked():
                perms.extend(_expand_group(label))
        return ",".join(perms)

    def collect(self, *, dry_run: bool = False) -> BuildOptions:
        extra = self.custom_perms.text().strip()
        quick = self.selected_quick_permissions()
        if quick:
            extra = f"{quick},{extra}" if extra else quick
        return BuildOptions(
            apk=self.apk_picker.get(),
            output=self.out_picker.get(),
            lhost=self.lhost.text().strip(),
            lport=self.lport.text().strip(),
            payload=self.payload_combo.currentText().strip(),
            permissions=self.permissions_combo.currentText().strip(),
            extra_permissions=extra,
            msfvenom_args=self.msfvenom_args.text().strip(),
            activity=self.activity.text().strip(),
            dex_dir=self.dex_dir.text().strip(),
            stage_mode=self.stage_mode.currentText(),
            stealth=self.stealth.isChecked(),
            no_obfuscate=self.no_obfuscate.isChecked(),
            persist=self.persist.isChecked(),
            anti_sandbox=self.anti_sandbox.currentText(),
            sandbox_delay=self.sandbox_delay.text().strip(),
            sandbox_jitter=self.sandbox_jitter.text().strip(),
            sandbox_checks=[
                name for name, check in self.sandbox_check_vars.items() if check.isChecked()
            ],
            stage_urls=self._text_lines(self.stage_urls),
            stage_pins=self._text_lines(self.stage_pins),
            stage_embed=self.stage_embed.isChecked(),
            stage_key=self.stage_key.text().strip(),
            stage_pass=self.stage_pass.text(),
            stage_out=self.stage_out_picker.get(),
            loader_package=self.loader_package.text().strip(),
            process_name=self.process_name.text().strip(),
            payload_class=self.payload_class.text().strip(),
            payload_method=self.payload_method.text().strip(),
            min_api=self.min_api.text().strip(),
            no_native_libs=self.no_native_libs.isChecked(),
            strict_ioc=self.strict_ioc.isChecked(),
            keystore=self.ks_picker.get(),
            alias=self.alias.text().strip(),
            ks_pass=self.ks_pass.text(),
            cert_cn=self.cert_cn.text().strip(),
            cert_o=self.cert_o.text().strip(),
            no_align=self.no_align.isChecked(),
            keep_workdir=self.keep_workdir.isChecked(),
            workdir=self.workdir_picker.get(),
            handler_out=self.handler_out_picker.get(),
            report_out=self.report_out_picker.get(),
            dry_run=dry_run,
            print_json=self.print_json.isChecked(),
            authorized=self.authorized.isChecked(),
        )

    def build(self) -> None:
        options = self.collect()
        errors = options.validate(require_authorized=True)
        if errors:
            QMessageBox.critical(self, "Cannot build", "\n\n".join(errors))
            return
        self.last_output = options.output
        run_cli(options.to_argv(), "Build")

    def dry_run(self) -> None:
        options = self.collect(dry_run=True)
        errors = options.validate(require_authorized=False)
        if errors:
            QMessageBox.critical(self, "Cannot preview", "\n\n".join(errors))
            return
        run_cli(options.to_argv(), "Dry run")

    def _on_busy(self, busy: bool) -> None:
        self.progress.setRange(0, 0 if busy else 1)
        for btn in self.run_buttons:
            btn.setEnabled(not busy)

    def _on_job_done(self, label: str, code: int) -> None:
        if label == "Build" and code == 0 and self.last_output:
            self.btn_open_ws.setEnabled(True)

    def _open_in_workshop(self) -> None:
        if self.last_output:
            self.workspace_ready.emit(self.last_output)


def _expand_group(label: str) -> list[str]:
    from ..simple_app import _group_permissions

    return _group_permissions().get(label, [])
