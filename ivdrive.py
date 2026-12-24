"""IronVault desktop, CLI and WinFsp adapter. Run python -m ivdrive."""
from __future__ import annotations

import argparse
import collections
import contextlib
import ctypes
import errno
import functools
import getpass
import hashlib
import json
import logging
import logging.handlers
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
import time

import ironvault_core as core

LOG = logging.getLogger("ironvault")
APPDIR = Path(os.environ.get("LOCALAPPDATA", Path.home() / ".local" / "share")) / "IronVault"


def setup_logging():
    APPDIR.mkdir(parents=True, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(APPDIR / "activity.log", maxBytes=1_000_000,
                                                   backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    LOG.addHandler(handler)
    LOG.setLevel(logging.INFO)


def event(name):
    """Only fixed application event names are recorded."""
    LOG.info("%s", name)


def activity():
    path = APPDIR / "activity.log"
    return path.read_text(encoding="utf-8").splitlines()[-200:] if path.exists() else []


def safe_error(exc):
    if isinstance(exc, core.VaultError):
        return str(exc)
    if isinstance(exc, FileExistsError):
        return "The destination already exists"
    if isinstance(exc, FileNotFoundError):
        return "File or vault not found"
    if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
        return "Insufficient storage space"
    if isinstance(exc, sqlite3.Error):
        return "Database operation failed. Check the vault and available disk space"
    if exc.__class__.__name__ == "UnsupportedAlgorithm":
        return "This cryptographic backend does not support ML-KEM"
    return "Operation failed. Check the path, permissions and installed dependencies"


def password_prompt(label="Password", confirm=False):
    value = getpass.getpass(label + ": ")
    if confirm:
        core.strong_password(value)
        if value != getpass.getpass("Repeat: "):
            raise core.VaultError("Passwords do not match")
    return value


def open_vault(path, password=None, key=None, passphrase=None, readonly=False):
    private = core.load_kem_private(key, passphrase or "") if key else None
    try:
        vault = core.Vault(path, password, private, readonly=readonly)
    except core.UnlockError:
        event("unlock_failed")
        raise
    event("vault_opened")
    return vault


def create_vault(path, password, public=(), capacity=0):
    core.Vault.create(path, password, [core.load_kem_public(p) for p in public], capacity)
    event("vault_created")


def drive_letter(letter):
    letter = letter.upper().rstrip("\\")
    if not re.fullmatch(r"[D-Z]:", letter):
        raise core.VaultError("Choose an unused drive letter from D: to Z:")
    if os.name != "nt":
        raise core.VaultError("Mounting requires Windows and WinFsp")
    if ctypes.windll.kernel32.GetLogicalDrives() & (1 << (ord(letter[0]) - 65)):
        raise core.VaultError("Drive letter is already in use")
    return letter


def winfsp_operations(vault):
    """Construct the Windows adapter lazily so the storage engine is portable."""
    from winfspy import (BaseFileSystemOperations, FILE_ATTRIBUTE, CREATE_FILE_CREATE_OPTIONS,
                         NTStatusError, NTStatusAccessDenied, NTStatusObjectNameNotFound,
                         NTStatusObjectNameCollision, NTStatusNotADirectory,
                         NTStatusDirectoryNotEmpty, NTStatusEndOfFile)
    from winfspy.plumbing import NTSTATUS
    from winfspy.plumbing.security_descriptor import SecurityDescriptor
    from winfspy.plumbing.win32_filetime import EPOCH_AS_FILETIME

    # Use the current Windows user and SYSTEM for the mounted volume.
    result = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True,
                            text=True, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
    sid_match = re.search(r"S-1-\d+(?:-\d+)+", result.stdout)
    if not sid_match:
        raise core.VaultError("Could not determine the current Windows user")
    sid = sid_match.group()
    sd = SecurityDescriptor.from_string("O:" + sid + "G:SYD:P(A;;FA;;;" + sid + ")(A;;FA;;;SY)")
    attr = FILE_ATTRIBUTE
    allowed_attrs = int(attr.FILE_ATTRIBUTE_READONLY | attr.FILE_ATTRIBUTE_HIDDEN |
                        attr.FILE_ATTRIBUTE_SYSTEM | attr.FILE_ATTRIBUTE_ARCHIVE)

    def status(fn):
        @functools.wraps(fn)
        def wrapped(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except FileNotFoundError:
                raise NTStatusObjectNameNotFound() from None
            except FileExistsError:
                raise NTStatusObjectNameCollision() from None
            except NotADirectoryError:
                raise NTStatusNotADirectory() from None
            except OSError as exc:
                codes = {errno.ENOTEMPTY: NTSTATUS.STATUS_DIRECTORY_NOT_EMPTY,
                         errno.ENOSPC: NTSTATUS.STATUS_DISK_FULL,
                         errno.EINVAL: NTSTATUS.STATUS_INVALID_PARAMETER,
                         errno.EFBIG: NTSTATUS.STATUS_FILE_TOO_LARGE}
                raise NTStatusError(codes.get(exc.errno, NTSTATUS.STATUS_ACCESS_DENIED)) from None
            except (core.VaultError, sqlite3.Error):
                event("filesystem_error")
                raise NTStatusError(NTSTATUS.STATUS_DATA_ERROR) from None
        return wrapped

    def ft(ns):
        return ns // 100 + EPOCH_AS_FILETIME

    def ns(filetime):
        return max(0, (filetime - EPOCH_AS_FILETIME) * 100) if filetime else 0

    class Adapter(BaseFileSystemOperations):
        def __init__(self):
            super().__init__()
            self.guard = threading.RLock()
            self.refs = collections.Counter()

        def context(self, ident, access=0):
            self.refs[ident] += 1
            return (ident, access)

        def info(self, ident):
            n = vault.info(ident)
            attrs = int(attr.FILE_ATTRIBUTE_DIRECTORY if n["dir"] else attr.FILE_ATTRIBUTE_ARCHIVE)
            attrs |= n.get("attributes", 0) & allowed_attrs
            return {"file_attributes": attrs, "allocation_size": (n["size"] + 4095) // 4096 * 4096,
                    "file_size": n["size"], "creation_time": ft(n["created"]),
                    "last_access_time": ft(n["accessed"]), "last_write_time": ft(n["modified"]),
                    "change_time": ft(n["modified"]), "index_number": int(ident[:16], 16) or 1}

        def writable(self, ident):
            if vault.info(ident).get("attributes", 0) & 1:
                raise NTStatusAccessDenied()

        @status
        def get_volume_info(self):
            cap = vault.capacity()
            return {"total_size": cap["capacity"], "free_size": cap["available"], "volume_label": "IronVault"}

        @status
        def set_volume_label(self, label):
            raise NTStatusAccessDenied()

        @status
        def get_security_by_name(self, file_name):
            ident = vault.lookup(file_name)
            return self.info(ident)["file_attributes"], sd.handle, sd.size

        @status
        def get_security(self, file_context):
            return sd

        @status
        def set_security(self, file_context, security_information, modification_descriptor):
            raise NTStatusAccessDenied()

        @status
        def create(self, file_name, create_options, granted_access, file_attributes,
                   security_descriptor, allocation_size):
            with self.guard:
                directory = bool(create_options & CREATE_FILE_CREATE_OPTIONS.FILE_DIRECTORY_FILE)
                ident = vault.create_node(file_name, directory)
                if file_attributes & allowed_attrs:
                    vault.attributes(ident, int(file_attributes) & allowed_attrs)
                return self.context(ident, granted_access)

        @status
        def open(self, file_name, create_options, granted_access):
            with self.guard:
                ident = vault.lookup(file_name)
                return self.context(ident, granted_access)

        @status
        def close(self, file_context):
            with self.guard:
                ident = file_context[0]
                self.refs[ident] -= 1
                if not self.refs[ident]:
                    del self.refs[ident]

        @status
        def get_file_info(self, file_context):
            return self.info(file_context[0])

        @status
        def read(self, file_context, offset, length):
            ident = file_context[0]
            if offset >= vault.info(ident)["size"]:
                raise NTStatusEndOfFile()
            return vault.read(ident, offset, length)

        @status
        def write(self, file_context, buffer, offset, write_to_end_of_file, constrained_io):
            ident = file_context[0]
            with self.guard:
                self.writable(ident)
                size = vault.info(ident)["size"]
                if write_to_end_of_file:
                    offset = size
                if constrained_io:
                    buffer = buffer[:max(0, size - offset)]
                return vault.write(ident, offset, bytes(buffer))

        @status
        def set_file_size(self, file_context, new_size, set_allocation_size):
            ident = file_context[0]
            self.writable(ident)
            # Allocation requests do not change the logical end of file.
            if not set_allocation_size:
                vault.truncate(ident, new_size)

        @status
        def overwrite(self, file_context, file_attributes, replace_file_attributes, allocation_size):
            ident = file_context[0]
            self.writable(ident)
            vault.truncate(ident, 0)

        @status
        def set_basic_info(self, file_context, file_attributes, creation_time, last_access_time,
                           last_write_time, change_time, file_info):
            ident = file_context[0]
            if file_attributes != attr.INVALID_FILE_ATTRIBUTES:
                vault.attributes(ident, int(file_attributes) & allowed_attrs)
            vault.times(ident, ns(creation_time), ns(last_access_time), ns(last_write_time))
            return self.info(ident)

        @status
        def can_delete(self, file_context, file_name):
            ident = file_context[0]
            self.writable(ident)
            with self.guard:
                if self.refs[ident] > 1:
                    raise NTStatusAccessDenied()
                if vault.info(ident)["dir"] and vault.children(ident):
                    raise NTStatusDirectoryNotEmpty()

        @status
        def cleanup(self, file_context, file_name, flags):
            if flags & 1:  # FspCleanupDelete
                ident = file_context[0]
                with self.guard:
                    vault.remove(ident, vault.info(ident)["dir"])

        @status
        def rename(self, file_context, file_name, new_file_name, replace_if_exists):
            with self.guard:
                ident = file_context[0]
                self.writable(ident)
                try:
                    target = vault.lookup(new_file_name)
                except FileNotFoundError:
                    target = None
                if target and target != ident and self.refs[target]:
                    raise NTStatusAccessDenied()
                vault.rename(ident, new_file_name, replace_if_exists)

        @status
        def read_directory(self, file_context, marker):
            ident = file_context[0]
            entries = []
            for child, node in vault.children(ident):
                entries.append({"file_name": node["name"], **self.info(child)})
            entries.sort(key=lambda item: item["file_name"].casefold())
            if marker is not None:
                entries = [e for e in entries if e["file_name"].casefold() > marker.casefold()]
            return entries

        @status
        def get_dir_info_by_name(self, file_context, file_name):
            for child, node in vault.children(file_context[0]):
                if node["name"].casefold() == file_name.casefold():
                    return {"file_name": node["name"], **self.info(child)}
            raise NTStatusObjectNameNotFound()

        @status
        def flush(self, file_context):
            # Every write already commits with synchronous=FULL.
            return None

    return Adapter()


def start_filesystem(vault, letter):
    from winfspy import FileSystem
    from winfspy.plumbing.win32_filetime import filetime_now
    operations = winfsp_operations(vault)
    fs = FileSystem(letter, operations, sector_size=512, sectors_per_allocation_unit=8,
                    max_component_length=255, volume_creation_time=filetime_now(),
                    volume_serial_number=int(vault.header["id"][:8], 16),
                    file_info_timeout=0, case_sensitive_search=0, case_preserved_names=1,
                    unicode_on_disk=1, persistent_acls=0, post_cleanup_when_modified_only=1,
                    um_file_context_is_user_context2=1, file_system_name="IronVault")
    try:
        fs.start()
    except BaseException:
        if fs.started:
            fs.stop()
        raise
    return fs

def pipe_identity(path):
    digest = hashlib.sha256(os.path.normcase(str(Path(path).resolve())).encode()).hexdigest()
    return r"\\.\pipe\IronVault-" + digest, APPDIR / ("session-" + digest + ".bin")


def dpapi(data, protect):
    """Protect IPC authentication material with the current Windows user's DPAPI."""
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]

    buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    src, dst = Blob(len(data), buf), Blob()
    crypt = ctypes.windll.crypt32
    if protect:
        ok = crypt.CryptProtectData(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(dst))
    else:
        ok = crypt.CryptUnprotectData(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(dst))
    if not ok:
        raise core.VaultError("Windows could not protect or unlock the mount session")
    try:
        return ctypes.string_at(dst.data, dst.size)
    finally:
        ctypes.windll.kernel32.LocalFree(dst.data)


def unmount(path):
    from multiprocessing.connection import Client
    address, secret_file = pipe_identity(path)
    try:
        secret = dpapi(secret_file.read_bytes(), False)
        with Client(address, family="AF_PIPE", authkey=secret) as conn:
            conn.send_bytes(b"stop-v1")
            reply = conn.recv_bytes(128)
        if reply != b"stopped":
            raise core.VaultError("The mount could not be stopped cleanly")
    except (OSError, EOFError):
        raise core.VaultError("No accessible mount session was found") from None
    event("vault_unmounted")


def mount(path, letter, password=None, key=None, passphrase=None, ready=lambda: None, stop=None):
    """Own the filesystem until stopped. IPC carries only an authenticated stop request."""
    from multiprocessing.connection import Listener
    from multiprocessing import AuthenticationError
    letter = drive_letter(letter)
    stop = stop or threading.Event()
    done = threading.Event()
    address, secret_file = pipe_identity(path)
    listener = fs = vault = None
    outcome = [False]
    wrote_secret = False
    try:
        vault = open_vault(path, password, key, passphrase)
        listener = Listener(address, family="AF_PIPE", authkey=(secret := secrets.token_bytes(32)))
        APPDIR.mkdir(parents=True, exist_ok=True)
        # DPAPI binds the secret to the current Windows user.
        protected = dpapi(secret, True)
        secret_file.write_bytes(protected)
        wrote_secret = True
        fs = start_filesystem(vault, letter)

        def serve():
            while not done.is_set():
                try:
                    conn = listener.accept()
                except (OSError, EOFError, AuthenticationError):
                    if done.is_set():
                        return
                    continue
                with conn:
                    try:
                        request = conn.recv_bytes(32)
                        if request != b"stop-v1":
                            conn.send_bytes(b"invalid")
                            continue
                        stop.set()
                        done.wait()
                        conn.send_bytes(b"stopped" if outcome[0] else b"failed")
                        return
                    except (OSError, EOFError):
                        continue

        threading.Thread(target=serve, daemon=True).start()
        event("vault_mounted")
        ready()
        try:
            while not stop.wait(0.25):
                pass
        except KeyboardInterrupt:
            stop.set()
        fs.stop()
        fs = None
        vault.close()
        vault = None
        outcome[0] = True
        event("vault_unmounted")
    finally:
        try:
            if fs is not None and fs.started:
                fs.stop()
        finally:
            try:
                if vault is not None:
                    vault.close()
            finally:
                done.set()
                if listener is not None:
                    listener.close()
                if wrote_secret:
                    secret_file.unlink(missing_ok=True)


def print_result(value):
    if isinstance(value, (dict, list)):
        print(json.dumps(value, indent=2, ensure_ascii=False))
    elif value is not None:
        print(value)


def slot_list(vault):
    return [{"type": s["type"], "fingerprint": s.get("fp"), "created": s.get("created")}
            for s in vault.header["slots"]]


def verify_vault(vault):
    try:
        result = vault.verify()
    except (core.IntegrityError, sqlite3.Error):
        event("integrity_failed")
        raise
    event("integrity_verified")
    return result


def benchmark(size_mib=4, letter=None):
    """Measure a disposable vault using bounded buffers and random credentials."""
    import tempfile
    if not 1 <= size_mib <= 1024:
        raise core.VaultError("Benchmark size must be between 1 and 1024 MiB")
    timings = {}
    def measure(label, fn):
        start = time.perf_counter()
        result = fn()
        timings[label] = round(time.perf_counter() - start, 4)
        return result
    password = secrets.token_urlsafe(32)
    key = measure("keygen_seconds", core.kem_module().MLKEM768PrivateKey.generate)
    with tempfile.TemporaryDirectory(prefix="ironvault-bench-") as temp:
        path = Path(temp) / "bench.ivd"
        measure("create_seconds", lambda: core.Vault.create(path, password, [key.public_key()]))
        vault = measure("unlock_seconds", lambda: core.Vault(path, password))
        try:
            ident = vault.create_node("/benchmark.bin")
            chunk = secrets.token_bytes(1024 * 1024)
            def write_all():
                for offset in range(0, size_mib * len(chunk), len(chunk)):
                    vault.write(ident, offset, chunk)
            measure("sequential_write_seconds", write_all)
            def read_all():
                for offset in range(0, size_mib * len(chunk), len(chunk)):
                    if vault.read(ident, offset, len(chunk)) != chunk:
                        raise core.IntegrityError("Benchmark data mismatch")
            measure("sequential_read_seconds", read_all)
            offsets = [secrets.randbelow(size_mib * len(chunk) - 4096 + 1) for _ in range(32)]
            measure("32_random_reads_seconds", lambda: [vault.read(ident, x, 4096) for x in offsets])
            measure("32_random_writes_seconds", lambda: [vault.write(ident, x, bytes(4096)) for x in offsets])
            measure("verify_seconds", vault.verify)
            if letter:
                fs = measure("mount_seconds", lambda: start_filesystem(vault, drive_letter(letter)))
                measure("unmount_seconds", fs.stop)
        finally:
            vault.close()
        recovered = measure("recovery_seconds", lambda: core.Vault(path, private=key, readonly=True))
        recovered.close()
    return {"size_mib": size_mib, "seconds": timings}


def self_test(letter=None):
    """Exercise a disposable vault and optionally a real Windows drive."""
    import tempfile
    from PySide6 import QtWidgets  # Verify desktop dependencies load.
    password = secrets.token_urlsafe(32)
    key = core.kem_module().MLKEM768PrivateKey.generate()
    with tempfile.TemporaryDirectory(prefix="ironvault-check-") as temp:
        path = Path(temp) / "check.ivd"
        core.Vault.create(path, password, [key.public_key()])
        with core.Vault(path, private=key, readonly=True) as vault:
            vault.verify()
        if letter:
            ready, stop, errors = threading.Event(), threading.Event(), []
            def worker():
                try:
                    mount(path, letter, password, ready=ready.set, stop=stop)
                except Exception as exc:
                    errors.append(exc)
                finally:
                    ready.set()
            thread = threading.Thread(target=worker, daemon=True)
            thread.start()
            try:
                if not ready.wait(30) or errors:
                    raise core.VaultError("Mount self-test failed")
                root = Path(letter.rstrip(chr(92)) + chr(92))
                folder = root / "Test"
                folder.mkdir()
                file = folder / "one.txt"
                file.write_bytes(b"IronVault test")
                file = file.rename(folder / "two.txt")
                if file.read_bytes() != b"IronVault test":
                    raise core.IntegrityError("Mount self-test data mismatch")
                file.unlink()
                folder.rmdir()
                unmount(path)
            finally:
                stop.set()
                thread.join(20)
            if thread.is_alive() or errors:
                raise core.VaultError("Mount self-test did not stop cleanly")
    return "Self-test passed"


def build_desktop(output):
    """Build a single-file desktop executable without redistributing WinFsp."""
    import tempfile
    if os.name != "nt" or getattr(sys, "frozen", False):
        raise core.VaultError("Build from the Windows Python source environment")
    root = Path(__file__).resolve().parent
    spec = f'''from pathlib import Path
a = Analysis([{str(root / "ivdrive.py")!r}], pathex=[{str(root)!r}], binaries=[], datas=[], hiddenimports=[])
a.binaries = [x for x in a.binaries if not (Path(x[0]).name.lower().startswith("winfsp-") or Path(x[0]).suffix.lower() == ".sys")]
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name="IronVault", debug=False,
          bootloader_ignore_signals=False, strip=False, upx=False, console=False)
'''
    with tempfile.TemporaryDirectory(prefix="ironvault-build-") as temp:
        specpath = Path(temp) / "IronVault.spec"
        specpath.write_text(spec, encoding="utf-8")
        subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--distpath", str(Path(output).resolve()),
                        "--workpath", str(Path(temp) / "work"), str(specpath)], check=True)
    return "Build completed"


def cli(argv=None):
    parser = argparse.ArgumentParser(description="IronVault encrypted virtual drive")
    sub = parser.add_subparsers(dest="command")
    create = sub.add_parser("create")
    create.add_argument("vault")
    create.add_argument("--recipient", action="append", default=[])
    create.add_argument("--capacity", type=int, default=0, help="Maximum logical bytes, 0 for dynamic")
    m = sub.add_parser("mount")
    m.add_argument("vault")
    m.add_argument("drive")
    m.add_argument("--key")
    u = sub.add_parser("unmount")
    u.add_argument("vault")
    k = sub.add_parser("keygen")
    k.add_argument("prefix")
    for command in ("verify", "list", "change-password", "recover", "add-recipient", "remove-recipient"):
        p = sub.add_parser(command)
        p.add_argument("vault")
        p.add_argument("--key")
        if command == "add-recipient":
            p.add_argument("public")
        if command == "remove-recipient":
            p.add_argument("fingerprint")
    export = sub.add_parser("export-recipient")
    export.add_argument("vault")
    export.add_argument("fingerprint")
    export.add_argument("output")
    mig = sub.add_parser("migrate")
    mig.add_argument("source")
    mig.add_argument("output")
    mig.add_argument("--key", help="Legacy RSA private PEM")
    mig.add_argument("--recipient", action="append", required=True, help="New ML-KEM public key")
    mig.add_argument("--recovery-key", required=True, help="Matching new encrypted ML-KEM private key for verification")
    sub.add_parser("activity")
    sub.add_parser("gui")
    build = sub.add_parser("build", help="Build a Windows desktop executable using PyInstaller")
    build.add_argument("output", help="Output directory")
    bench = sub.add_parser("benchmark")
    bench.add_argument("--size-mib", type=int, default=4)
    bench.add_argument("--drive", help="Optional unused Windows drive letter for mount timing")
    check = sub.add_parser("self-test")
    check.add_argument("--drive", help="Optional unused Windows drive letter for a real mount test")
    args = parser.parse_args(argv)
    if args.command in (None, "gui"):
        return desktop()
    setup_logging()
    cmd = args.command
    if cmd == "create":
        create_vault(args.vault, password_prompt("New password", True), args.recipient, args.capacity)
        return "Vault created"
    if cmd == "keygen":
        fp = core.keygen(args.prefix, password_prompt("Private key passphrase", True))
        event("recovery_key_generated")
        return {"type": "ML-KEM-768", "fingerprint": fp, "created": int(time.time()), "exported": True}
    if cmd == "unmount":
        unmount(args.vault)
        return "Unmounted"
    if cmd == "activity":
        return activity()
    if cmd == "benchmark":
        return benchmark(args.size_mib, args.drive)
    if cmd == "self-test":
        return self_test(args.drive)
    if cmd == "build":
        return build_desktop(args.output)
    if cmd == "migrate":
        password = None if args.key else password_prompt("Legacy password")
        private = core.load_legacy_private(args.key, password_prompt("Legacy key passphrase")) if args.key else None
        recovery = core.load_kem_private(args.recovery_key, password_prompt("New recovery key passphrase"))
        result = core.migrate(args.source, args.output, password_prompt("New password", True),
                              [core.load_kem_public(p) for p in args.recipient], password, private, recovery)
        event("vault_migrated")
        return result
    key = getattr(args, "key", None)
    passphrase = password_prompt("Private key passphrase") if key else None
    password = None if key else password_prompt()
    if cmd == "mount":
        print("Starting mount. Press Ctrl+C to stop after closing open files.")
        return mount(args.vault, args.drive, password, key, passphrase,
                     ready=lambda: print("Mounted at " + args.drive))
    if cmd == "recover" and not key:
        raise core.VaultError("Recovery requires --key")
    with open_vault(args.vault, password, key, passphrase, readonly=cmd in ("verify", "list", "export-recipient")) as vault:
        if cmd == "verify":
            return verify_vault(vault)
        if cmd == "list":
            return {"recipients": slot_list(vault), "capacity": vault.capacity(),
                    "root": [n["name"] for _, n in vault.children(vault.header["root"])]}
        if cmd in ("change-password", "recover"):
            vault.change_password(password_prompt("New password", True))
            event("vault_recovered" if cmd == "recover" else "password_changed")
            return "Password updated"
        if cmd == "add-recipient":
            vault.add_recipient(core.load_kem_public(args.public))
            event("recipient_added")
            return "Recipient added"
        if cmd == "export-recipient":
            vault.export_recipient(args.fingerprint, args.output)
            return "Public key exported"
        if cmd == "remove-recipient":
            if input("Remove this recovery recipient? Type YES: ") != "YES":
                return "Cancelled"
            vault.remove_recipient(args.fingerprint, confirmed=True)
            event("recipient_removed")
            return "Recipient removed"

def desktop():
    """Qt is optional for CLI use. Blocking work runs outside the UI thread."""
    try:
        from PySide6.QtCore import QObject, Signal, Slot
        from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
            QLabel, QLineEdit, QPushButton, QFileDialog, QInputDialog, QMessageBox, QTextEdit)
    except ImportError:
        raise core.VaultError("Install PySide6 to launch the desktop application") from None
    setup_logging()

    class Signals(QObject):
        result = Signal(str, object, object)
        mounted = Signal()

    class Window(QMainWindow):
        def __init__(self):
            super().__init__()
            self.setWindowTitle("IronVault")
            self.resize(740, 510)
            self.signals = Signals()
            self.signals.result.connect(self.finished)
            self.signals.mounted.connect(self.on_mounted)
            self.busy = self.active = self.closing = False
            self.stop = None
            self.path = QLineEdit()
            self.path.setPlaceholderText("Select an encrypted vault")
            browse = QPushButton("Browse")
            browse.clicked.connect(self.browse)
            row = QHBoxLayout()
            row.addWidget(self.path)
            row.addWidget(browse)
            layout = QVBoxLayout()
            layout.addWidget(QLabel("Vault location"))
            layout.addLayout(row)
            self.buttons = {}
            actions = [("Create vault", "create"), ("Mount", "mount"), ("Mount with key", "mount-key"),
                       ("Unmount", "unmount"), ("Generate recovery key", "keygen"),
                       ("Recover password", "recover"), ("Change password", "change-password"),
                       ("Add recipient", "add"), ("Remove recipient", "remove"), ("Export public key", "export"),
                       ("Verify", "verify"), ("Verify with key", "verify-key"), ("Vault details", "details"),
                       ("Migrate legacy vault", "migrate"), ("Activity", "activity"), ("Help", "help")]
            for index in range(0, len(actions), 3):
                line = QHBoxLayout()
                for label, action in actions[index:index + 3]:
                    button = QPushButton(label)
                    button.clicked.connect(lambda checked=False, a=action: self.action(a))
                    self.buttons[action] = button
                    line.addWidget(button)
                layout.addLayout(line)
            self.output = QTextEdit()
            self.output.setReadOnly(True)
            layout.addWidget(self.output)
            body = QWidget()
            body.setLayout(layout)
            self.setCentralWidget(body)
            self.refresh()
            self.output.setPlainText("Select a vault or create one.")

        def refresh(self):
            for name, button in self.buttons.items():
                button.setEnabled((self.active and name == "unmount") or
                                  (not self.busy and not self.active and name != "unmount"))
            self.path.setEnabled(not self.busy and not self.active)

        def browse(self):
            p, _ = QFileDialog.getOpenFileName(self, "Select vault", "", "IronVault (*.ivd);;All files (*)")
            if p:
                self.path.setText(p)

        def file(self, title, save=False, filter="All files (*)"):
            fn = QFileDialog.getSaveFileName if save else QFileDialog.getOpenFileName
            return fn(self, title, "", filter)[0]

        def secret(self, label, confirm=False):
            value, ok = QInputDialog.getText(self, "IronVault", label, QLineEdit.EchoMode.Password)
            if not ok:
                raise core.Cancelled()
            if confirm:
                core.strong_password(value)
                repeat, ok = QInputDialog.getText(self, "IronVault", "Repeat", QLineEdit.EchoMode.Password)
                if not ok or value != repeat:
                    raise core.VaultError("Passwords do not match")
            return value

        def choose_key(self):
            key = self.file("Select private recovery key", filter="Private key (*.ivsk);;All files (*)")
            if not key:
                raise core.Cancelled()
            return key, self.secret("Private key passphrase")

        def run(self, name, fn, mounting=False):
            self.busy = True
            if mounting:
                self.stop = threading.Event()
                self.active = True
            self.refresh()
            self.output.setPlainText("Working...")
            def worker():
                try:
                    value = fn()
                    self.signals.result.emit(name, value, None)
                except Exception as exc:
                    self.signals.result.emit(name, None, safe_error(exc))
            threading.Thread(target=worker, daemon=True).start()

        @Slot()
        def on_mounted(self):
            self.busy = False
            self.output.setPlainText("Mounted at " + self.mount_letter + ". Close files before unmounting.")
            self.refresh()

        @Slot(str, object, object)
        def finished(self, name, value, error):
            self.busy = self.active = False
            self.refresh()
            self.output.setPlainText(error or (json.dumps(value, indent=2, ensure_ascii=False)
                                      if isinstance(value, (dict, list)) else str(value or "Completed")))
            if self.closing:
                self.close()

        def action(self, action):
            try:
                path = self.path.text().strip()
                if action == "unmount":
                    if QMessageBox.question(self, "Unmount", "Close all files on the drive first. Unmount now?") == QMessageBox.StandardButton.Yes:
                        self.stop.set()
                        self.busy = True
                        self.refresh()
                    return
                if action == "activity":
                    self.output.setPlainText("\n".join(activity()))
                    return
                if action == "help":
                    QMessageBox.information(self, "IronVault help",
                        "Generate a recovery key and keep its encrypted private key separately. "
                        "Create a vault, mount it on an unused drive letter, and close all files before unmounting. "
                        "Use Recover password with the private key if the vault password is lost.")
                    return
                if action == "keygen":
                    prefix = self.file("Choose recovery key name", True)
                    if not prefix:
                        return
                    pw = self.secret("Private key passphrase", True)
                    def generate():
                        fp = core.keygen(prefix, pw)
                        event("recovery_key_generated")
                        return {"type": "ML-KEM-768", "fingerprint": fp, "exported": True}
                    self.run(action, generate)
                    return
                if action == "migrate":
                    source = self.file("Select legacy vault or IVLT2 archive")
                    output = self.file("New vault destination", True, "IronVault (*.ivd)")
                    if not source or not output:
                        return
                    legacy_key = QMessageBox.question(self, "Legacy access", "Use a legacy RSA private key?") == QMessageBox.StandardButton.Yes
                    private = None
                    password = None
                    if legacy_key:
                        keyfile = self.file("Select legacy RSA private key")
                        if not keyfile:
                            return
                        private = core.load_legacy_private(keyfile, self.secret("Key passphrase"))
                    else:
                        password = self.secret("Legacy password")
                    new = self.secret("New password", True)
                    public = self.file("Select new ML-KEM public key")
                    if not public:
                        return
                    recovery_file, recovery_phrase = self.choose_key()
                    def migrate_vault():
                        recovery = core.load_kem_private(recovery_file, recovery_phrase)
                        report = core.migrate(source, output, new, [core.load_kem_public(public)], password, private, recovery)
                        event("vault_migrated")
                        return report
                    self.run(action, migrate_vault)
                    return
                if action == "create":
                    path = self.file("Create vault", True, "IronVault (*.ivd)")
                    if not path:
                        return
                    self.path.setText(path)
                    pw = self.secret("New password", True)
                    public = self.file("Select recovery public key, or cancel to skip")
                    capacity, ok = QInputDialog.getInt(self, "Vault capacity", "Maximum MiB, or 0 for dynamic", 0, 0, 1048576)
                    if not ok:
                        return
                    self.run(action, lambda: (create_vault(path, pw, [public] if public else [], capacity * 1024**2), "Vault created")[1])
                    return
                if not path:
                    raise core.VaultError("Select a vault first")
                if action in ("mount", "mount-key"):
                    letter, ok = QInputDialog.getText(self, "Mount", "Drive letter", text="V:")
                    if not ok:
                        return
                    key, phrase = self.choose_key() if action == "mount-key" else (None, None)
                    pw = None if key else self.secret("Vault password")
                    self.mount_letter = letter
                    self.run("mount", lambda: mount(path, letter, pw, key, phrase,
                             ready=self.signals.mounted.emit, stop=self.stop) or "Unmounted", True)
                    return
                key, phrase = self.choose_key() if action in ("recover", "verify-key") else (None, None)
                pw = None if key else self.secret("Vault password")
                new = self.secret("New password", True) if action in ("recover", "change-password") else None
                public = self.file("Select recovery public key") if action == "add" else None
                if action == "add" and not public:
                    return
                fp = None
                destination = None
                if action in ("remove", "export"):
                    fp, ok = QInputDialog.getText(self, "Recovery recipient", "Recipient fingerprint")
                    if not ok:
                        return
                    if action == "remove" and QMessageBox.question(self, "Confirm removal", "Remove this recovery recipient?") != QMessageBox.StandardButton.Yes:
                        return
                    if action == "export":
                        destination = self.file("Export public key", True)
                        if not destination:
                            return
                def execute():
                    with open_vault(path, pw, key, phrase, readonly=action in ("verify", "verify-key", "details", "export")) as vault:
                        if action in ("verify", "verify-key"):
                            return verify_vault(vault)
                        if action == "details":
                            return {"format": core.VERSION, "recipients": slot_list(vault), "capacity": vault.capacity()}
                        if action in ("recover", "change-password"):
                            vault.change_password(new)
                            event("vault_recovered" if action == "recover" else "password_changed")
                        elif action == "add":
                            vault.add_recipient(core.load_kem_public(public))
                            event("recipient_added")
                        elif action == "remove":
                            vault.remove_recipient(fp, True)
                            event("recipient_removed")
                        elif action == "export":
                            vault.export_recipient(fp, destination)
                        return "Completed"
                self.run(action, execute)
            except core.Cancelled:
                return
            except Exception as exc:
                self.output.setPlainText(safe_error(exc))

        def closeEvent(self, e):
            if self.active:
                if not self.closing and QMessageBox.question(self, "Close IronVault",
                    "Close files on the drive before closing IronVault. Unmount and exit?") != QMessageBox.StandardButton.Yes:
                    e.ignore()
                    return
                self.closing = True
                self.stop.set()
                e.ignore()
            elif self.busy:
                e.ignore()
            else:
                e.accept()

    app = QApplication.instance() or QApplication(sys.argv)
    window = Window()
    window.show()
    return app.exec()


if __name__ == "__main__":
    try:
        result = cli()
        if isinstance(result, int):
            sys.exit(result)
        print_result(result)
    except KeyboardInterrupt:
        print("Cancelled", file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        print(safe_error(exc), file=sys.stderr)
        sys.exit(1)
