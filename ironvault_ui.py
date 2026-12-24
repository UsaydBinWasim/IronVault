"""Native IronVault desktop screens."""
import json
from pathlib import Path
import threading
import time

from PySide6.QtCore import QObject, Signal, QSettings, Qt, QTimer
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QLineEdit, QFileDialog, QInputDialog, QMessageBox, QScrollArea,
    QStackedWidget, QDialog, QProgressBar, QGridLayout, QSpinBox, QComboBox
)
import ironvault_core as core
import ivdrive as svc

STYLE = """
QWidget { background:#0B0F19; color:#E6ECF5; font-family:'Segoe UI'; font-size:14px; }
QFrame, QWidget#card { background:#181F2E; border:1px solid #263044; border-radius:12px; }
QWidget#sidebar { background:#0E131F; border-right:1px solid #263044; }
QLabel { background:transparent; border:none; }
QLabel#title { font-size:30px; font-weight:700; }
QLabel#heading { font-size:20px; font-weight:600; }
QLabel#muted { color:#9CA7BD; }
QLabel#good { color:#34D399; }
QPushButton { background:#20283A; border:1px solid #35415A; border-radius:8px; padding:10px 16px; }
QPushButton:hover { background:#2A3348; }
QPushButton:pressed { background:#1E3A8A; }
QPushButton#primary { background:#255BE0; color:white; border:none; font-weight:600; }
QPushButton#primary:hover { background:#356CF0; }
QPushButton#nav { text-align:left; border:none; background:transparent; color:#9CA7BD; }
QPushButton#nav:checked { background:#1E3A8A; color:#DBE1FF; }
QPushButton:disabled { color:#647087; background:#161C29; }
QLineEdit,QComboBox,QSpinBox { background:#0E131F; border:1px solid #35415A; border-radius:8px; padding:10px; }
QProgressBar { background:#263044; border:none; border-radius:5px; height:10px; }
QProgressBar::chunk { background:#255BE0; border-radius:5px; }
"""

def label(text, style=""):
    w = QLabel(text)
    w.setWordWrap(True)
    if style:
        w.setObjectName(style)
    return w

def button(text, fn, primary=False):
    w = QPushButton(text)
    if primary:
        w.setObjectName("primary")
    w.clicked.connect(lambda checked=False: fn())
    return w

def card():
    w = QWidget()
    w.setObjectName("card")
    l = QVBoxLayout(w)
    l.setContentsMargins(20, 18, 20, 18)
    l.setSpacing(10)
    return w, l

def row(*widgets):
    w = QWidget()
    l = QHBoxLayout(w)
    l.setContentsMargins(0, 0, 0, 0)
    for item in widgets:
        l.addWidget(item)
    return w

def secret(parent, title, confirm=False):
    value, ok = QInputDialog.getText(parent, "IronVault", title, QLineEdit.EchoMode.Password)
    if not ok:
        raise core.Cancelled()
    if confirm:
        core.strong_password(value)
        repeat, ok = QInputDialog.getText(parent, "IronVault", "Confirm " + title, QLineEdit.EchoMode.Password)
        if not ok or value != repeat:
            raise core.VaultError("Passwords do not match")
    return value

def choose(parent, title, save=False, filt="All files (*)"):
    fn = QFileDialog.getSaveFileName if save else QFileDialog.getOpenFileName
    path, _ = fn(parent, title, "", filt)
    if not path:
        raise core.Cancelled()
    return path

class CreateWizard(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Create New Vault")
        self.resize(720, 510)
        self.path = ""
        self.public = None
        self.password = ""
        self.result_data = None
        self.index = 0
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 24, 24, 24)
        root.addWidget(label("Create New Vault", "title"))
        root.addWidget(label("Configure your encrypted storage in five steps.", "muted"))
        self.steps = []
        steps = QHBoxLayout()
        for name in ("Information", "Drive", "Password", "Recovery", "Review"):
            w = label(name)
            self.steps.append(w)
            steps.addWidget(w)
        root.addLayout(steps)
        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)
        self.name = QLineEdit()
        self.name.setPlaceholderText("Personal")
        self.location = QLineEdit()
        self.location.setPlaceholderText("Choose a new .ivd file")
        self.drive = QComboBox()
        self.drive.addItems(["V:", "W:", "X:", "Y:", "Z:"])
        self.capacity = QSpinBox()
        self.capacity.setRange(0, 1048576)
        self.capacity.setSuffix(" MiB")
        self.capacity.setSpecialValueText("Dynamic")
        self.pw = QLineEdit()
        self.repeat = QLineEdit()
        for w in (self.pw, self.repeat):
            w.setEchoMode(QLineEdit.EchoMode.Password)
        self.public_label = label("No recovery key selected", "muted")
        self.review = label("")
        self.add_page("Vault Information", [label("Vault name", "muted"), self.name,
            label("Storage location", "muted"), row(self.location, button("Browse", self.browse))])
        self.add_page("Drive Configuration", [label("Preferred drive letter", "muted"), self.drive,
            label("Maximum capacity", "muted"), self.capacity,
            label("The drive letter is selected again when mounting.", "muted")])
        self.add_page("Password Setup", [label("Use at least 12 characters.", "muted"),
            label("Vault password"), self.pw, label("Confirm password"), self.repeat,
            button("Show / hide password", self.toggle)])
        self.add_page("Recovery Configuration", [label("Add an ML-KEM-768 public recovery key."),
            self.public_label, row(button("Import public key", self.import_key, True),
                                   button("Generate key", self.generate_key)),
            label("Keep the encrypted private key outside the vault.", "muted")])
        self.add_page("Review & Create", [self.review])
        self.back = button("Back", lambda: self.go(-1))
        self.next = button("Continue", lambda: self.go(1), True)
        root.addWidget(row(self.back, self.next))
        self.update_step()

    def add_page(self, title, widgets):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.addWidget(label(title, "heading"))
        for w in widgets:
            lay.addWidget(w)
        lay.addStretch()
        self.stack.addWidget(page)

    def browse(self):
        try:
            self.location.setText(choose(self, "Create vault", True, "IronVault (*.ivd)"))
        except core.Cancelled:
            pass

    def toggle(self):
        mode = QLineEdit.EchoMode.Normal if self.pw.echoMode() == QLineEdit.EchoMode.Password else QLineEdit.EchoMode.Password
        self.pw.setEchoMode(mode)
        self.repeat.setEchoMode(mode)

    def import_key(self):
        try:
            path = choose(self, "Select public key", filt="Public key (*.ivpk *.pem);;All files (*)")
            key = core.load_kem_public(path)
            self.public = path
            self.public_label.setText("ML-KEM-768 · " + core.public_fingerprint(key))
        except core.Cancelled:
            pass
        except Exception as exc:
            QMessageBox.warning(self, "Recovery key", svc.safe_error(exc))

    def generate_key(self):
        try:
            prefix = choose(self, "Recovery key filename prefix", True)
            pw = secret(self, "Private key passphrase", True)
            fp = core.keygen(prefix, pw)
            svc.event("recovery_key_generated")
            self.public = prefix + ".public.ivpk"
            self.public_label.setText("ML-KEM-768 · " + fp)
            QMessageBox.information(self, "Key exported", "Save the private key securely at:\n" + prefix + ".private.ivsk")
        except core.Cancelled:
            pass
        except Exception as exc:
            QMessageBox.warning(self, "Key generation", svc.safe_error(exc))

    def update_step(self):
        self.stack.setCurrentIndex(self.index)
        for i, w in enumerate(self.steps):
            w.setStyleSheet("color:#DBE1FF; font-weight:600; background:#1E3A8A; padding:9px; border-radius:6px;"
                            if i == self.index else "color:#9CA7BD; padding:9px;")
        self.back.setEnabled(self.index > 0)
        self.next.setText("Create vault" if self.index == 4 else "Continue")

    def go(self, direction):
        try:
            if direction > 0:
                if self.index == 0:
                    if not self.name.text().strip() or not self.location.text().strip():
                        raise core.VaultError("Enter a name and storage location")
                    if Path(self.location.text()).exists():
                        raise core.VaultError("Choose a new vault file")
                if self.index == 2:
                    core.strong_password(self.pw.text())
                    if self.pw.text() != self.repeat.text():
                        raise core.VaultError("Passwords do not match")
                if self.index == 4:
                    self.result_data = (self.location.text(), self.pw.text(), [self.public] if self.public else [],
                                        self.capacity.value() * 1024**2, self.drive.currentText(), self.name.text())
                    self.pw.clear()
                    self.repeat.clear()
                    self.accept()
                    return
            self.index = max(0, self.index + direction)
            if self.index == 4:
                self.review.setText("Name: " + self.name.text() + "\nLocation: " + self.location.text() +
                    "\nPreferred drive: " + self.drive.currentText() + "\nCapacity: " + self.capacity.text() +
                    "\nRecovery: " + ("ML-KEM-768" if self.public else "Password only"))
            self.update_step()
        except Exception as exc:
            QMessageBox.warning(self, "Check your settings", svc.safe_error(exc))

class Events(QObject):
    result = Signal(str, object, object)
    mounted = Signal()
    details = Signal(object)

class Window(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("IronVault · Encrypted Virtual Drive")
        self.resize(1120, 760)
        self.setMinimumSize(800, 560)
        self.events = Events()
        self.events.result.connect(self.finished)
        self.events.mounted.connect(self.mounted)
        self.events.details.connect(self.set_details)
        self.settings = QSettings("IronVault", "Desktop")
        self.records = self.settings.value("vaults", {}) or {}
        if not isinstance(self.records, dict):
            self.records = {}
        self.busy = False
        self.active = None
        self.stop = None
        self.closing = False
        self.details = {}
        self.page = "Overview"
        self.selected = None
        central = QWidget()
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        sidebar = QWidget()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(220)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(16, 24, 16, 20)
        side.setSpacing(8)
        side.addWidget(label("⬡  IronVault", "heading"))
        side.addWidget(label("SECURE WORKSPACE", "muted"))
        side.addSpacing(28)
        self.nav = {}
        for name in ("Overview", "My Vaults", "Recovery Keys", "Activity", "Help"):
            w = QPushButton(name)
            w.setObjectName("nav")
            w.setCheckable(True)
            w.clicked.connect(lambda checked=False, n=name: self.navigate(n))
            self.nav[name] = w
            side.addWidget(w)
        side.addStretch()
        side.addWidget(label("●  Offline workspace", "good"))
        layout.addWidget(sidebar)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        layout.addWidget(self.scroll, 1)
        self.setCentralWidget(central)
        self.navigate("Overview")
        QTimer.singleShot(500, self.check_dependencies)

    def check_dependencies(self):
        if svc.os.name != "nt" or svc.winfsp_installed() or self.busy or self.active:
            return
        answer = QMessageBox.question(self, "WinFsp required",
            "WinFsp is needed to mount vaults. Download and install the official signed installer now? "
            "Windows may ask for administrator permission.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes)
        if answer == QMessageBox.StandardButton.Yes:
            self.task("dependency", svc.install_winfsp)

    def remember(self, path, name=None, drive=None):
        path = str(Path(path).resolve())
        old = self.records.get(path, {})
        self.records[path] = {"name": name or old.get("name") or Path(path).stem,
                              "drive": drive or old.get("drive") or "V:"}
        self.settings.setValue("vaults", self.records)

    def navigate(self, page):
        self.page = page
        for name, w in self.nav.items():
            w.setChecked(name == page)
        self.render()

    def render(self):
        old = self.scroll.takeWidget()
        if old:
            old.deleteLater()
        body = QWidget()
        lay = QVBoxLayout(body)
        lay.setContentsMargins(32, 26, 32, 26)
        lay.setSpacing(16)
        self.scroll.setWidget(body)
        lay.addWidget(label("IRONVAULT  /  WORKSPACE", "muted"))
        lay.addWidget(label(self.page, "title"))
        if self.page in ("Overview", "My Vaults"):
            lay.addWidget(label("Manage encrypted vaults and their drive connections.", "muted"))
            lay.addWidget(row(button("Create vault", self.create, True), button("Open existing", self.open_existing)))
            box, col = card()
            col.addWidget(label("●  " + ("Drive mounted" if self.active else "Workspace locked"), "good"))
            col.addWidget(label("Mounted drives are accessible to your Windows account." if self.active else
                                "No drive is mounted by this window.", "muted"))
            lay.addWidget(box)
            lay.addWidget(label("My Vaults", "heading"))
            found = False
            for path, record in self.records.items():
                found = True
                box, col = card()
                mounted = self.active and self.active[0] == path
                col.addWidget(label(record.get("name", Path(path).stem), "heading"))
                col.addWidget(label(path, "muted"))
                col.addWidget(label("●  Mounted · " + self.active[1] if mounted else "Locked / not mounted here",
                                    "good" if mounted else "muted"))
                col.addWidget(row(button("View details" if mounted else "Unlock",
                    lambda p=path: self.show_details(p) if self.active and self.active[0] == p else self.unlock(p), True),
                    button("Details", lambda p=path: self.show_details(p))))
                lay.addWidget(box)
            if not found:
                box, col = card()
                col.addWidget(label("Welcome to IronVault", "heading"))
                col.addWidget(label("Your encrypted virtual drive workspace. Create a vault or open an existing .ivd file to get started.", "muted"))
                lay.addWidget(box)
                box, col = card()
                col.addWidget(label("How IronVault Protects Your Files", "heading"))
                col.addWidget(label("AES-256-GCM encrypts your files and metadata. Your password or an ML-KEM-768 recovery key unlocks the vault locally.", "muted"))
                lay.addWidget(box)
            if self.page == "Overview":
                self.activity_panel(lay)
        elif self.page == "Vault Details":
            path = self.selected
            record = self.records.get(path, {})
            lay.addWidget(label(record.get("name", Path(path).stem), "heading"))
            box, col = card()
            mounted = self.active and self.active[0] == path
            col.addWidget(label("●  Mounted and Protected · " + self.active[1] if mounted else "Vault locked",
                                "good" if mounted else "muted"))
            col.addWidget(label(path, "muted"))
            if mounted and self.details:
                cap = self.details.get("capacity", {})
                col.addWidget(label("Vault Storage Capacity", "heading"))
                used, total = cap.get("used", 0), cap.get("capacity", 0)
                bar = QProgressBar()
                bar.setRange(0, 100)
                bar.setValue(min(100, int(used * 100 / max(1, total))))
                bar.setTextVisible(False)
                col.addWidget(bar)
                col.addWidget(label(f"{used / 1024**2:.1f} MiB used · {cap.get('available', 0) / 1024**2:.1f} MiB available", "muted"))
            col.addWidget(button("Safely unmount" if mounted else "Unlock vault",
                                 self.unmount if mounted else lambda: self.unlock(path), True))
            lay.addWidget(box)
            lay.addWidget(label("Vault Maintenance & Credentials", "heading"))
            grid = QGridLayout()
            for i, (title, action) in enumerate((("Verify integrity", "verify"), ("Verify with key", "verify-key"),
                ("Change password", "change"), ("Recover password", "recover"), ("Add recipient", "add"),
                ("Remove recipient", "remove"), ("Export public key", "export"))):
                w = button(title, lambda a=action: self.operation(path, a))
                w.setEnabled(not self.active and not self.busy)
                grid.addWidget(w, i // 2, i % 2)
            lay.addLayout(grid)
            lay.addWidget(button("Back to overview", lambda: self.navigate("Overview")))
        elif self.page == "Recovery Keys":
            lay.addWidget(label("Generate and protect ML-KEM-768 recovery keys.", "muted"))
            box, col = card()
            col.addWidget(label("Recovery key pair", "heading"))
            col.addWidget(label("Export a public key and a passphrase-encrypted private key.", "muted"))
            col.addWidget(button("Generate recovery key", self.keygen, True))
            lay.addWidget(box)
        elif self.page == "Activity":
            self.activity_panel(lay, True)
        elif self.page == "Help":
            lay.addWidget(label("Getting started", "heading"))
            lay.addWidget(label("Create a vault, save a recovery key separately, unlock it on an unused drive letter, and close files before unmounting.", "muted"))
            lay.addWidget(button("Migrate legacy vault", self.migrate))
            lay.addWidget(label("WinFsp must be installed separately. Keep backups and test recovery.", "muted"))
        lay.addStretch()

    def activity_panel(self, lay, full=False):
        lay.addWidget(label("Recent Activity", "heading"))
        box, col = card()
        lines = svc.activity()
        col.addWidget(label("\n".join(lines[-100 if full else -5:]) if lines else "No activity recorded yet.", "muted"))
        lay.addWidget(box)

    def task(self, name, fn):
        if self.busy:
            return
        self.busy = True
        self.centralWidget().setEnabled(False)
        self.statusBar().showMessage("Working…")
        def worker():
            try:
                self.events.result.emit(name, fn(), None)
            except Exception as exc:
                self.events.result.emit(name, None, svc.safe_error(exc))
        threading.Thread(target=worker, daemon=True).start()

    def finished(self, name, result, error):
        self.busy = False
        self.centralWidget().setEnabled(True)
        self.statusBar().clearMessage()
        if name == "mount":
            self.active = None
            self.details = {}
        if error:
            QMessageBox.warning(self, "IronVault", error)
        elif name == "create":
            path, drive, title = result
            self.remember(path, title, drive)
            self.navigate("Overview")
            QMessageBox.information(self, "Vault created", "Your encrypted vault is ready.")
        elif name not in ("mount",):
            QMessageBox.information(self, "IronVault", json.dumps(result, indent=2, ensure_ascii=False)
                                    if isinstance(result, (dict, list)) else str(result or "Completed"))
        self.render()
        if self.closing:
            self.close()

    def create(self):
        if self.active:
            return
        dlg = CreateWizard(self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            path, pw, pubs, cap, drive, name = dlg.result_data
            self.task("create", lambda: (svc.create_vault(path, pw, pubs, cap), (path, drive, name))[1])
            dlg.result_data = None

    def open_existing(self):
        try:
            path = choose(self, "Open vault", filt="IronVault (*.ivd);;All files (*)")
            self.remember(path)
            self.show_details(str(Path(path).resolve()))
        except core.Cancelled:
            pass

    def show_details(self, path):
        self.selected = path
        self.navigate("Vault Details")

    def unlock(self, path):
        if self.active or self.busy:
            QMessageBox.information(self, "Mount", "Unmount the current drive first.")
            return
        if svc.os.name == "nt" and not svc.winfsp_installed():
            self.check_dependencies()
            return
        dlg = QDialog(self)
        dlg.setWindowTitle("Unlock Vault")
        lay = QVBoxLayout(dlg)
        lay.setContentsMargins(24, 24, 24, 24)
        lay.addWidget(label("Unlock Vault", "title"))
        lay.addWidget(label(path, "muted"))
        pw = QLineEdit()
        pw.setEchoMode(QLineEdit.EchoMode.Password)
        pw.setPlaceholderText("Vault password")
        lay.addWidget(pw)
        drive = QComboBox()
        drive.addItems(["V:", "W:", "X:", "Y:", "Z:"])
        drive.setCurrentText(self.records.get(path, {}).get("drive", "V:"))
        lay.addWidget(label("Drive letter", "muted"))
        lay.addWidget(drive)
        key = [None, None]
        def use_key():
            try:
                key[0] = choose(dlg, "Private recovery key")
                key[1] = secret(dlg, "Private key passphrase")
                pw.clear()
                pw.setEnabled(False)
                pw.setPlaceholderText("Recovery key selected")
            except core.Cancelled:
                key[:] = [None, None]
                pw.setEnabled(True)
        lay.addWidget(button("Use recovery key", use_key))
        lay.addWidget(button("Unlock and mount", dlg.accept, True))
        lay.addWidget(button("Cancel", dlg.reject))
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        password, letter = pw.text(), drive.currentText()
        pw.clear()
        self.stop = threading.Event()
        self.active = (path, letter)
        self.remember(path, drive=letter)
        def run():
            svc.mount(path, letter, None if key[0] else password, key[0], key[1],
                      ready=self.events.mounted.emit, stop=self.stop, details=self.events.details.emit)
            return "Unmounted"
        self.task("mount", run)

    def set_details(self, value):
        self.details = value

    def mounted(self):
        self.busy = False
        self.centralWidget().setEnabled(True)
        self.statusBar().showMessage("Mounted at " + self.active[1])
        self.show_details(self.active[0])

    def unmount(self):
        if self.active and QMessageBox.question(self, "Safely Unmount",
            "Close all files on the drive first. Unmount now?") == QMessageBox.StandardButton.Yes:
            self.stop.set()
            self.busy = True
            self.centralWidget().setEnabled(False)
            self.statusBar().showMessage("Unmounting…")

    def keygen(self):
        if self.active or self.busy:
            return
        try:
            prefix = choose(self, "Recovery key filename prefix", True)
            pw = secret(self, "Private key passphrase", True)
            def run():
                fp = core.keygen(prefix, pw)
                svc.event("recovery_key_generated")
                return {"fingerprint": fp, "private_key": prefix + ".private.ivsk", "type": "ML-KEM-768"}
            self.task("keygen", run)
        except core.Cancelled:
            pass
        except Exception as exc:
            QMessageBox.warning(self, "Key generation", svc.safe_error(exc))

    def operation(self, path, action):
        try:
            if self.active or self.busy:
                return
            key = phrase = None
            if action in ("recover", "verify-key"):
                key = choose(self, "Private recovery key")
                phrase = secret(self, "Private key passphrase")
            pw = None if key else secret(self, "Vault password")
            new = secret(self, "New password", True) if action in ("change", "recover") else None
            pub = choose(self, "Recovery public key") if action == "add" else None
            fp = dest = None
            if action in ("remove", "export"):
                fp, ok = QInputDialog.getText(self, "Recovery recipient", "Recipient fingerprint")
                if not ok:
                    return
                if action == "remove" and QMessageBox.question(self, "Confirm", "Remove this recipient?") != QMessageBox.StandardButton.Yes:
                    return
                if action == "export":
                    dest = choose(self, "Export public key", True)
            def run():
                with svc.open_vault(path, pw, key, phrase, readonly=action in ("verify", "verify-key", "export")) as v:
                    if action in ("verify", "verify-key"):
                        return svc.verify_vault(v)
                    if action in ("change", "recover"):
                        v.change_password(new)
                        svc.event("vault_recovered" if action == "recover" else "password_changed")
                    elif action == "add":
                        v.add_recipient(core.load_kem_public(pub))
                        svc.event("recipient_added")
                    elif action == "remove":
                        v.remove_recipient(fp, True)
                        svc.event("recipient_removed")
                    elif action == "export":
                        v.export_recipient(fp, dest)
                return "Completed"
            self.task(action, run)
        except core.Cancelled:
            pass
        except Exception as exc:
            QMessageBox.warning(self, "IronVault", svc.safe_error(exc))

    def migrate(self):
        if self.active or self.busy:
            return
        try:
            src = choose(self, "Legacy vault or archive")
            dst = choose(self, "New vault", True, "IronVault (*.ivd)")
            legacy = QMessageBox.question(self, "Legacy access", "Use a legacy RSA key?") == QMessageBox.StandardButton.Yes
            key = choose(self, "Legacy RSA key") if legacy else None
            phrase = secret(self, "Legacy key passphrase") if key else None
            pw = None if key else secret(self, "Legacy password")
            new = secret(self, "New vault password", True)
            pub = choose(self, "New ML-KEM public key")
            priv = choose(self, "Matching ML-KEM private key")
            pp = secret(self, "New recovery key passphrase")
            def run():
                old = core.load_legacy_private(key, phrase) if key else None
                recovery = core.load_kem_private(priv, pp)
                result = core.migrate(src, dst, new, [core.load_kem_public(pub)], pw, old, recovery)
                svc.event("vault_migrated")
                return result
            self.task("migrate", run)
        except core.Cancelled:
            pass
        except Exception as exc:
            QMessageBox.warning(self, "Migration", svc.safe_error(exc))

    def closeEvent(self, e):
        if self.active:
            if self.closing or QMessageBox.question(self, "Close IronVault",
                "Close all files and unmount before exiting?") == QMessageBox.StandardButton.Yes:
                self.closing = True
                self.stop.set()
            e.ignore()
        elif self.busy:
            e.ignore()
        else:
            e.accept()

def launch():
    svc.setup_logging()
    app = QApplication.instance() or QApplication([])
    app.setStyleSheet(STYLE)
    window = Window()
    window.show()
    return app.exec()
