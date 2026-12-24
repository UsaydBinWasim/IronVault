"""IronVault core: AES-256-GCM containers with password and RSA-3072 recovery slots."""
import base64, hashlib, hmac, json, os, struct, tarfile, tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC, CHUNK, MIN_PASS = b"IVLT2", 1 << 20, 12
OAEP = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
b64 = lambda b: base64.b64encode(b).decode()
unb64 = base64.b64decode


class Cancelled(Exception):
    pass


# ---------- keys ----------
def fingerprint(public):
    der = public.public_bytes(serialization.Encoding.DER,
                              serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def generate_keys(folder, name, passphrase):
    if len(passphrase) < MIN_PASS:
        raise ValueError(f"Passphrase needs at least {MIN_PASS} characters")
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    private_path = Path(folder) / f"{name}.private.pem"
    public_path = Path(folder) / f"{name}.public.pem"
    if private_path.exists() or public_path.exists():
        raise FileExistsError("A key with that name already exists")
    with open(private_path, "xb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(passphrase.encode())))
    with open(public_path, "xb") as f:
        f.write(key.public_key().public_bytes(serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo))
    return fingerprint(key.public_key())


def load_private(path, passphrase):
    try:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), passphrase.encode())
    except (ValueError, TypeError):
        raise ValueError("Wrong passphrase or invalid private key") from None
    return _check(key)


def load_public(path):
    return _check(serialization.load_pem_public_key(Path(path).read_bytes()))


def _check(key):
    if getattr(key, "key_size", 0) != 3072:
        raise ValueError("Key must be RSA-3072")
    return key


# ---------- header ----------
def _kdf(password, salt):
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode())


def _header(dek, file_id, password, recipients):
    slots = []
    if password:
        if len(password) < MIN_PASS:
            raise ValueError(f"Password needs at least {MIN_PASS} characters")
        salt, nonce = os.urandom(16), os.urandom(12)
        slots.append({"type": "pw", "salt": b64(salt), "nonce": b64(nonce),
                      "key": b64(AESGCM(_kdf(password, salt)).encrypt(nonce, dek, file_id))})
    for public in map(load_public, recipients):
        slots.append({"type": "rsa", "fp": fingerprint(public),
                      "key": b64(public.encrypt(dek, OAEP))})
    if not slots or len(slots) > 17:
        raise ValueError("Give a password and/or 1 to 16 recovery public keys")
    body = json.dumps({"id": b64(file_id), "slots": slots}).encode()
    return MAGIC + struct.pack(">I", len(body)) + body + hmac.digest(dek, body, "sha256")


def _exact(f, n):
    data = f.read(n)
    if len(data) != n:
        raise ValueError("Container is truncated")
    return data


def _open_header(f, password=None, private=None):
    if f.read(5) != MAGIC:
        raise ValueError("Not an IronVault container")
    size = struct.unpack(">I", _exact(f, 4))[0]
    if size > 65536:
        raise ValueError("Invalid header")
    body, mac = _exact(f, size), _exact(f, 32)
    header = json.loads(body)
    file_id = unb64(header["id"])
    if len(file_id) != 16 or not isinstance(header.get("slots"), list) or not 1 <= len(header["slots"]) <= 17:
        raise ValueError("Invalid legacy header")
    dek = None
    for slot in header["slots"]:
        try:
            if private and slot["type"] == "rsa" and slot["fp"] == fingerprint(private.public_key()):
                dek = private.decrypt(unb64(slot["key"]), OAEP)
            elif password and not private and slot["type"] == "pw":
                salt = unb64(slot["salt"])
                if len(salt) != 16:
                    raise ValueError("Invalid legacy salt")
                key = _kdf(password, salt)
                dek = AESGCM(key).decrypt(unb64(slot["nonce"]), unb64(slot["key"]), file_id)
            if dek is not None:
                break
        except (InvalidTag, ValueError):
            pass
    if dek is None:
        raise ValueError("Wrong password, or this key is not a recipient")
    if not hmac.compare_digest(mac, hmac.digest(dek, body, "sha256")):
        raise ValueError("Header has been tampered with")
    return dek, file_id


# ---------- streaming ----------
class Sealer:
    def __init__(self, out, dek, file_id, tick):
        self.out, self.aes, self.id, self.tick = out, AESGCM(dek), file_id, tick
        self.buf, self.count = bytearray(), 0

    def _emit(self, data, last):
        ct = self.aes.encrypt(self.count.to_bytes(12, "big"), data, self.id + bytes([last]))
        self.out.write(struct.pack(">IB", len(ct), last) + ct)
        self.count += 1
        self.tick(len(data))

    def write(self, data):
        self.buf += data
        while len(self.buf) > CHUNK:
            self._emit(bytes(self.buf[:CHUNK]), 0)
            del self.buf[:CHUNK]
        return len(data)

    def close(self):
        self._emit(bytes(self.buf), 1)


class Opener:
    def __init__(self, src, dek, file_id, tick):
        self.src, self.aes, self.id, self.tick = src, AESGCM(dek), file_id, tick
        self.buf, self.count, self.done = bytearray(), 0, False

    def _next(self):
        size, last = struct.unpack(">IB", _exact(self.src, 5))
        if last > 1 or not 16 <= size <= CHUNK + 16:
            raise ValueError("Corrupted container")
        data = self.aes.decrypt(self.count.to_bytes(12, "big"), _exact(self.src, size),
                                self.id + bytes([last]))
        self.count += 1
        self.buf += data
        self.tick(len(data))
        if last:
            self.done = True
            if self.src.read(1):
                raise ValueError("Unexpected data after end of container")

    def read(self, n):
        while len(self.buf) < n and not self.done:
            self._next()
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def drain(self):
        while self.read(CHUNK):
            pass


def _temp_beside(path):
    fd, name = tempfile.mkstemp(prefix=".ivault-", dir=Path(path).resolve().parent)
    os.close(fd)
    return Path(name)


def _publish(temp, target):
    if Path(target).exists():
        raise FileExistsError(f"{target} already exists")
    os.rename(temp, target)


def _no_links(info):
    if info.issym() or info.islnk():
        raise ValueError(f"Symbolic links are not supported: {info.name}")
    return info


# ---------- operations ----------
def encrypt(source, target, password, recipients, tick=lambda n: None):
    source, target = Path(source).resolve(), Path(target).resolve()
    if not source.exists():
        raise FileNotFoundError("Source not found")
    if source.is_dir() and target.is_relative_to(source):
        raise ValueError("Save the container outside the folder being encrypted")
    if target.exists():
        raise FileExistsError("Container already exists")
    for root, dirs, _ in os.walk(source):
        if any(os.path.islink(os.path.join(root, d)) or
               getattr(os.lstat(os.path.join(root, d)), "st_file_attributes", 0) & 0x400 for d in dirs):
            raise ValueError("Folder contains a junction, which is not supported")
    dek, file_id = os.urandom(32), os.urandom(16)
    header = _header(dek, file_id, password, recipients)
    temp = _temp_beside(target)
    try:
        with open(temp, "wb") as out:
            out.write(header)
            sealer = Sealer(out, dek, file_id, tick)
            with tarfile.open(fileobj=sealer, mode="w|") as tar:
                tar.add(source, arcname=source.name or "drive", filter=_no_links)
            sealer.close()
            out.flush()
            os.fsync(out.fileno())
        with open(temp, "rb") as f:  # read back and authenticate before publishing
            f.seek(len(header))
            Opener(f, dek, file_id, tick).drain()
        _publish(temp, target)
    finally:
        temp.unlink(missing_ok=True)


def verify(container, password=None, private=None, tick=lambda n: None):
    with open(container, "rb") as f:
        dek, file_id = _open_header(f, password, private)
        Opener(f, dek, file_id, tick).drain()


def decrypt(container, folder, password=None, private=None, tick=lambda n: None):
    target = Path(folder) / f"{Path(container).stem}_restored"
    if target.exists():
        raise FileExistsError(f"{target} already exists")
    with open(container, "rb") as f:
        dek, file_id = _open_header(f, password, private)
        with tempfile.TemporaryDirectory(prefix=".ivault-", dir=folder) as temp:
            out = Path(temp) / "data"
            out.mkdir()
            reader = Opener(f, dek, file_id, tick)
            with tarfile.open(fileobj=reader, mode="r|") as tar:
                tar.extractall(out, filter="data")
            reader.drain()  # everything must authenticate before files appear
            _publish(out, target)
    return target


def rekey(container, output, password, private, new_password, recipients):
    """New password/recipients for the same data key. Old copies keep old credentials."""
    temp = _temp_beside(output)
    try:
        with open(container, "rb") as f, open(temp, "wb") as out:
            dek, file_id = _open_header(f, password, private)
            out.write(_header(dek, file_id, new_password, recipients))
            while block := f.read(CHUNK):
                out.write(block)
        verify(temp, new_password, None) if new_password else None
        _publish(temp, output)
    finally:
        temp.unlink(missing_ok=True)

# IronVault v3: canonical SQLite container. The functions above read/write the
# original IVLT2 archive format for compatibility only.
import contextlib
import functools
import sqlite3
import shutil
import threading
import time
import re
import errno
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

BLOCK = 65536
VERSION = 3
KDF = {"n": 2**17, "r": 8, "p": 1}
MAX_FILE = 2**40


class VaultError(Exception):
    """A user-safe vault error."""


class UnlockError(VaultError):
    """Credentials did not unlock the vault."""


class IntegrityError(VaultError):
    """Authenticated storage failed validation."""


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def decode(data):
    return json.loads(data.decode("utf-8"))


def derive(key, salt, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(key)


def password_key(password, salt, params):
    if params != KDF or len(salt) != 16:
        raise IntegrityError("Unsupported or unsafe password parameters")
    return Scrypt(salt=salt, length=32, n=params["n"], r=params["r"], p=params["p"]).derive(password.encode("utf-8"))


def strong_password(password):
    if len(password) < MIN_PASS:
        raise VaultError("Use at least 12 characters")


def wrap(key, plaintext, aad):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def unwrap(key, data, aad):
    if len(data) < 28:
        raise IntegrityError("Truncated encrypted record")
    return AESGCM(key).decrypt(data[:12], data[12:], aad)


def kem_module():
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem
        return mlkem
    except ImportError:
        raise VaultError("Install cryptography 50.0.2 for ML-KEM support") from None


def public_fingerprint(key):
    return hashlib.sha256(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def load_kem_public(path):
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, kem_module().MLKEM768PublicKey):
        raise VaultError("Expected an ML-KEM-768 public key")
    return key


def load_kem_private(path, password):
    try:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password.encode("utf-8"))
    except (ValueError, TypeError):
        raise UnlockError("Incorrect passphrase or invalid private key") from None
    if not isinstance(key, kem_module().MLKEM768PrivateKey):
        raise VaultError("Expected an ML-KEM-768 private key")
    return key


def keygen(prefix, password):
    """Export standard PEM SPKI and encrypted PKCS#8, without overwriting."""
    strong_password(password)
    key = kem_module().MLKEM768PrivateKey.generate()
    public = Path(str(prefix) + ".public.ivpk")
    private = Path(str(prefix) + ".private.ivsk")
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    sec = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(password.encode("utf-8")))
    # Parse the encrypted export before writing it.
    check = serialization.load_pem_private_key(sec, password.encode("utf-8"))
    if public_fingerprint(check.public_key()) != public_fingerprint(key.public_key()):
        raise IntegrityError("Private key export verification failed")
    created = []
    try:
        for path, data in ((private, sec), (public, pub)):
            with path.open("xb") as f:
                created.append(path)
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        raise
    return public_fingerprint(key.public_key())


def password_slot(dek, vid, password):
    strong_password(password)
    salt = os.urandom(16)
    sid = os.urandom(16).hex()
    aad = encode(["IronVault", VERSION, vid, "password", sid])
    return {"type": "scrypt", "id": sid, "salt": salt.hex(), "params": KDF.copy(),
            "wrapped": wrap(password_key(password, salt, KDF), dek, aad).hex()}


def kem_context(vid, sid, fp):
    return encode(["IronVault", VERSION, vid, "ML-KEM-768/HKDF-SHA256", sid, fp])


def recovery_slot(dek, vid, public):
    if not isinstance(public, kem_module().MLKEM768PublicKey):
        raise VaultError("Expected an ML-KEM-768 public key")
    fp, sid = public_fingerprint(public), os.urandom(16).hex()
    secret, ciphertext = public.encapsulate()
    context = kem_context(vid, sid, fp)
    kek = derive(secret, bytes.fromhex(vid), context)
    wrapped = wrap(kek, dek, context)
    if not hmac.compare_digest(unwrap(kek, wrapped, context), dek):
        raise IntegrityError("Recovery slot verification failed")
    return {"type": "mlkem768", "id": sid, "fp": fp, "ct": ciphertext.hex(),
            "wrapped": wrapped.hex(), "created": int(time.time()),
            "public": public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo).hex()}


def unlock_slots(header, password=None, private=None):
    try:
        vid = header["id"]
        slots = header["slots"]
        if not isinstance(slots, list) or not 1 <= len(slots) <= 17:
            raise IntegrityError("Invalid key slots")
        for slot in slots:
            try:
                if password is not None and slot["type"] == "scrypt":
                    key = password_key(password, bytes.fromhex(slot["salt"]), slot["params"])
                    aad = encode(["IronVault", VERSION, vid, "password", slot["id"]])
                elif private is not None and slot["type"] == "mlkem768":
                    fp = public_fingerprint(private.public_key())
                    if fp != slot["fp"]:
                        continue
                    aad = kem_context(vid, slot["id"], fp)
                    secret = private.decapsulate(bytes.fromhex(slot["ct"]))
                    key = derive(secret, bytes.fromhex(vid), aad)
                else:
                    continue
                dek = unwrap(key, bytes.fromhex(slot["wrapped"]), aad)
                if len(dek) != 32:
                    raise IntegrityError("Invalid data key")
                return dek
            except InvalidTag:
                continue
    except (KeyError, ValueError, TypeError):
        raise IntegrityError("Invalid vault header") from None
    raise UnlockError("Incorrect password or recovery key")


def header_mac(dek, header):
    key = derive(dek, bytes.fromhex(header["id"]), b"IronVault/v3/header-mac")
    return hmac.digest(key, encode(header), "sha256")


def validate_header(header):
    """Bound untrusted fields before running the password KDF."""
    def hex_length(value, size):
        return isinstance(value, str) and len(value) == size * 2 and len(bytes.fromhex(value)) == size
    try:
        if (header["version"] != VERSION or header["block"] != BLOCK or
                not hex_length(header["id"], 16) or not hex_length(header["root"], 16) or
                not hex_length(header["catalog"], 32) or type(header["capacity"]) is not int or
                not 0 <= header["capacity"] <= MAX_FILE):
            raise ValueError
        slots = header["slots"]
        if not isinstance(slots, list) or not 1 <= len(slots) <= 17:
            raise ValueError
        ids, fingerprints, passwords = set(), set(), 0
        for slot in slots:
            if not hex_length(slot["id"], 16) or slot["id"] in ids or not hex_length(slot["wrapped"], 60):
                raise ValueError
            ids.add(slot["id"])
            if slot["type"] == "scrypt":
                passwords += 1
                if passwords != 1 or slot["params"] != KDF or not hex_length(slot["salt"], 16):
                    raise ValueError
            elif slot["type"] == "mlkem768":
                if (not hex_length(slot["fp"], 32) or slot["fp"] in fingerprints or
                        not hex_length(slot["ct"], 1088) or not 1000 <= len(bytes.fromhex(slot["public"])) <= 2048):
                    raise ValueError
                fingerprints.add(slot["fp"])
            else:
                raise ValueError
        if passwords != 1 or len(fingerprints) > 16:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise IntegrityError("Invalid or unsupported vault header") from None


class ProcessLock:
    """Nonblocking OS lock on a persistent sidecar; never unlink while in use."""
    def __init__(self, path):
        self.file = open(str(Path(path).resolve()) + ".lock", "a+b")
        try:
            self.file.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.file.close()
            raise VaultError("Vault is already in use") from None

    def close(self):
        self.file.close()


def validate_name(name):
    if (not isinstance(name, str) or not name or name in (".", "..") or
        len(name.encode("utf-16-le")) > 510 or name[-1] in " ." or
        any(ord(c) < 32 or c in '<>:"/\\|?*' for c in name) or
        re.fullmatch(r"(?i)(con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])", name.split(".")[0])):
        raise OSError(errno.EINVAL, "Invalid Windows filename")
    return name


def path_parts(path):
    parts = str(path).replace("\\", "/").split("/")
    return [validate_name(p) for p in parts if p]


def transaction(fn):
    @functools.wraps(fn)
    def call(self, *args, **kwargs):
        with self._mutex:
            if self._closed:
                raise VaultError("Vault is closed")
            if self.readonly:
                raise VaultError("Vault is read-only")
            self.db.execute("BEGIN IMMEDIATE")
            old_header = self.header.copy()
            try:
                self._assert_state()
                result = fn(self, *args, **kwargs)
                self._save_header()
                self.db.commit()
                return result
            except BaseException:
                self.db.rollback()
                self.header = old_header
                raise
    return call


class Vault:
    """Authenticated SQLite filesystem. All mutations commit as one transaction."""
    def __init__(self, path, password=None, private=None, readonly=False):
        self.path = Path(path).resolve()
        if not self.path.is_file():
            raise FileNotFoundError(self.path)
        self._lock = ProcessLock(self.path)
        self._mutex = threading.RLock()
        self._closed = False
        self.readonly = readonly
        self.db = None
        try:
            self.db = self._connect(self.path, readonly)
            row = self.db.execute("SELECT body, mac FROM header WHERE id=1").fetchone()
            if not row or len(row[0]) > 262144:
                raise IntegrityError("Invalid vault header")
            self.header = decode(row[0])
            if self.header.get("version") != VERSION:
                raise VaultError("Unsupported vault version")
            validate_header(self.header)
            self.dek = unlock_slots(self.header, password, private)
            if not hmac.compare_digest(row[1], header_mac(self.dek, self.header)):
                raise IntegrityError("Vault header authentication failed")
            self._check_catalog()
            self._node(self.header["root"])
        except BaseException:
            if self.db:
                self.db.close()
            self._lock.close()
            raise

    @staticmethod
    def _connect(path, readonly=False):
        db = sqlite3.connect(Path(path).resolve().as_uri() + ("?mode=ro" if readonly else "?mode=rw"), uri=True,
                             isolation_level=None, check_same_thread=False, timeout=5)
        db.execute("PRAGMA trusted_schema=OFF")
        if readonly:
            db.execute("PRAGMA query_only=ON")
        else:
            db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    @classmethod
    def create(cls, path, password, recipients=(), capacity=0):
        strong_password(password)
        if not isinstance(capacity, int) or not 0 <= capacity <= MAX_FILE:
            raise VaultError("Invalid capacity")
        if len(recipients) > 16:
            raise VaultError("At most 16 recovery recipients")
        path = Path(path).resolve()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        obj = cls.__new__(cls)
        obj.path, obj._mutex, obj._closed, obj.readonly = path, threading.RLock(), False, False
        obj.db = None
        obj._lock = None
        try:
            obj._lock = ProcessLock(path)
            obj.dek = os.urandom(32)
            vid, root = os.urandom(16).hex(), os.urandom(16).hex()
            slots = [password_slot(obj.dek, vid, password)]
            slots += [recovery_slot(obj.dek, vid, k) for k in recipients]
            if len({s.get("fp") for s in slots if s["type"] == "mlkem768"}) != len(recipients):
                raise VaultError("Duplicate recovery recipient")
            obj.header = {"version": VERSION, "id": vid, "root": root, "slots": slots,
                          "block": BLOCK, "capacity": capacity}
            obj.db = cls._connect(path)
            obj.db.execute("BEGIN IMMEDIATE")
            obj.db.execute("CREATE TABLE header(id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL, mac BLOB NOT NULL)")
            obj.db.execute("CREATE TABLE nodes(id TEXT PRIMARY KEY, data BLOB NOT NULL)")
            obj.db.execute("CREATE TABLE blocks(node TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE, idx INTEGER NOT NULL CHECK(idx>=0), data BLOB NOT NULL, PRIMARY KEY(node,idx))")
            obj._put_node(root, obj._new_node(None, "", True))
            obj._save_header()
            obj.db.commit()
        except BaseException:
            if obj.db:
                obj.db.close()
            if obj._lock:
                obj._lock.close()
            path.unlink(missing_ok=True)
            raise
        obj.close()

    @staticmethod
    def _new_node(parent, name, directory):
        now = time.time_ns()
        return {"parent": parent, "name": name, "dir": directory, "size": 0,
                "created": now, "modified": now, "accessed": now, "hashes": {}}

    def _record_context(self, purpose, node, index=-1):
        return encode(["IronVault", VERSION, self.header["id"], purpose, node, index])

    def _seal_record(self, purpose, node, data, index=-1):
        # Each encryption gets an independent key and nonce. Salt is public.
        salt = os.urandom(32)
        aad = self._record_context(purpose, node, index)
        key = derive(self.dek, salt, aad)
        return salt + wrap(key, data, aad)

    def _open_record(self, purpose, node, blob, index=-1):
        if len(blob) < 60:
            raise IntegrityError("Truncated encrypted record")
        aad = self._record_context(purpose, node, index)
        try:
            return unwrap(derive(self.dek, blob[:32], aad), blob[32:], aad)
        except InvalidTag:
            raise IntegrityError("Encrypted record authentication failed") from None

    def _node(self, ident):
        row = self.db.execute("SELECT data FROM nodes WHERE id=?", (ident,)).fetchone()
        if not row:
            raise FileNotFoundError(errno.ENOENT, "Object not found")
        blob = row[0]
        # Try both separated keys without exposing object type in the database.
        for kind in ("directory", "file"):
            try:
                plaintext = self._open_record(kind, ident, blob)
                break
            except IntegrityError:
                continue
        else:
            raise IntegrityError("Metadata authentication failed")
        try:
            node = decode(plaintext)
            if bool(node["dir"]) != (kind == "directory"):
                raise IntegrityError("Invalid metadata type")
            return node
        except (ValueError, KeyError, TypeError):
            raise IntegrityError("Invalid metadata") from None

    def _put_node(self, ident, node):
        kind = "directory" if node["dir"] else "file"
        blob = self._seal_record(kind, ident, encode(node))
        self.db.execute("INSERT INTO nodes VALUES (?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data", (ident, blob))

    def _catalog(self):
        digest = hashlib.sha256()
        for ident, blob in self.db.execute("SELECT id,data FROM nodes ORDER BY id"):
            digest.update(ident.encode("ascii"))
            digest.update(hashlib.sha256(blob).digest())
        return digest.hexdigest()

    def _check_catalog(self):
        if not hmac.compare_digest(self.header.get("catalog", ""), self._catalog()):
            raise IntegrityError("Node catalog authentication failed")

    def _assert_state(self):
        row = self.db.execute("SELECT body,mac FROM header WHERE id=1").fetchone()
        if (not row or row[0] != encode(self.header) or
                not hmac.compare_digest(row[1], header_mac(self.dek, self.header))):
            raise IntegrityError("Vault header changed unexpectedly")
        self._check_catalog()

    def _save_header(self):
        self.header["catalog"] = self._catalog()
        self.db.execute("INSERT OR REPLACE INTO header VALUES (1,?,?)",
                        (encode(self.header), header_mac(self.dek, self.header)))

    def _children(self, parent):
        return [(i, n) for (i,) in self.db.execute("SELECT id FROM nodes").fetchall()
                if (n := self._node(i))["parent"] == parent]

    def _find(self, path):
        ident = self.header["root"]
        for name in path_parts(path):
            if not self._node(ident)["dir"]:
                raise NotADirectoryError(errno.ENOTDIR, "Not a directory")
            matches = [i for i, n in self._children(ident) if n["name"].casefold() == name.casefold()]
            if not matches:
                raise FileNotFoundError(errno.ENOENT, "Object not found")
            ident = matches[0]
        return ident

    def _parent(self, path):
        parts = path_parts(path)
        if not parts:
            raise OSError(errno.EACCES, "Cannot modify root")
        parent = self._find("/".join(parts[:-1]))
        if not self._node(parent)["dir"]:
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory")
        return parent, parts[-1]

    def _collision(self, parent, name, exclude=None):
        return next((i for i, n in self._children(parent) if i != exclude and n["name"].casefold() == name.casefold()), None)

    def lookup(self, path):
        with self._mutex:
            self._assert_state()
            return self._find(path)

    def info(self, ident):
        with self._mutex:
            self._assert_state()
            return self._node(ident)

    def children(self, ident):
        with self._mutex:
            self._assert_state()
            if not self._node(ident)["dir"]:
                raise NotADirectoryError(errno.ENOTDIR, "Not a directory")
            return self._children(ident)

    @transaction
    def create_node(self, path, directory=False):
        parent, name = self._parent(path)
        if self._collision(parent, name):
            raise FileExistsError(errno.EEXIST, "Name already exists")
        ident = os.urandom(16).hex()
        self._put_node(ident, self._new_node(parent, name, directory))
        return ident

    def _block(self, ident, node, index):
        digest = node["hashes"].get(str(index))
        row = self.db.execute("SELECT data FROM blocks WHERE node=? AND idx=?", (ident, index)).fetchone()
        if not digest or not row or not hmac.compare_digest(digest, hashlib.sha256(row[0]).hexdigest()):
            raise IntegrityError("Missing or modified file block")
        data = self._open_record("block", ident, row[0], index)
        if len(data) != BLOCK:
            raise IntegrityError("Invalid block length")
        return data

    def _store_block(self, ident, node, index, data):
        blob = self._seal_record("block", ident, bytes(data).ljust(BLOCK, b"\0"), index)
        self.db.execute("INSERT OR REPLACE INTO blocks VALUES (?,?,?)", (ident, index, blob))
        node["hashes"][str(index)] = hashlib.sha256(blob).hexdigest()

    def _capacity(self, old_size, new_size):
        if new_size > MAX_FILE or new_size < 0:
            raise OSError(errno.EFBIG, "File too large")
        growth = max(0, (new_size + BLOCK - 1) // BLOCK - (old_size + BLOCK - 1) // BLOCK)
        if growth * (BLOCK + 4096) > shutil.disk_usage(self.path.parent).free:
            raise OSError(errno.ENOSPC, "Insufficient backing storage")
        cap = self.header["capacity"]
        if cap:
            used = sum(self._node(i)["size"] for (i,) in self.db.execute("SELECT id FROM nodes").fetchall())
            if used - old_size + new_size > cap:
                raise OSError(errno.ENOSPC, "Vault capacity exceeded")

    def read(self, ident, offset, size):
        if offset < 0 or size < 0:
            raise OSError(errno.EINVAL, "Invalid offset")
        with self._mutex:
            self._assert_state()
            node = self._node(ident)
            if node["dir"]:
                raise IsADirectoryError(errno.EISDIR, "Is a directory")
            end = min(node["size"], offset + size)
            out = bytearray()
            while offset < end:
                idx, start = divmod(offset, BLOCK)
                count = min(BLOCK - start, end - offset)
                out += self._block(ident, node, idx)[start:start + count]
                offset += count
            return bytes(out)

    def _resize(self, ident, node, size):
        old = node["size"]
        self._capacity(old, size)
        if size < old:
            keep = (size + BLOCK - 1) // BLOCK
            self.db.execute("DELETE FROM blocks WHERE node=? AND idx>=?", (ident, keep))
            node["hashes"] = {k: v for k, v in node["hashes"].items() if int(k) < keep}
            if size % BLOCK:
                idx = size // BLOCK
                data = self._block(ident, node, idx)[:size % BLOCK]
                self._store_block(ident, node, idx, data)
        elif size > old:
            pos = old
            while pos < size:
                idx, start = divmod(pos, BLOCK)
                count = min(BLOCK - start, size - pos)
                block = bytearray(self._block(ident, node, idx)) if start else bytearray(BLOCK)
                block[start:start + count] = bytes(count)
                self._store_block(ident, node, idx, block)
                pos += count
        node["size"] = size

    @transaction
    def write(self, ident, offset, data):
        if offset < 0:
            raise OSError(errno.EINVAL, "Invalid offset")
        node = self._node(ident)
        if node["dir"]:
            raise IsADirectoryError(errno.EISDIR, "Is a directory")
        if not data:
            return 0
        if offset + len(data) > node["size"]:
            self._resize(ident, node, offset + len(data))
        done = 0
        while done < len(data):
            idx, start = divmod(offset + done, BLOCK)
            count = min(BLOCK - start, len(data) - done)
            block = bytearray(self._block(ident, node, idx))
            block[start:start + count] = data[done:done + count]
            self._store_block(ident, node, idx, block)
            done += count
        node["modified"] = time.time_ns()
        self._put_node(ident, node)
        return done

    @transaction
    def truncate(self, ident, size):
        node = self._node(ident)
        if node["dir"]:
            raise IsADirectoryError(errno.EISDIR, "Is a directory")
        self._resize(ident, node, size)
        node["modified"] = time.time_ns()
        self._put_node(ident, node)

    @transaction
    def remove(self, ident, directory=False):
        if ident == self.header["root"]:
            raise OSError(errno.EACCES, "Cannot remove root")
        node = self._node(ident)
        if node["dir"] != directory:
            raise OSError(errno.EISDIR if node["dir"] else errno.ENOTDIR, "Wrong object type")
        if node["dir"] and self._children(ident):
            raise OSError(errno.ENOTEMPTY, "Directory not empty")
        self.db.execute("DELETE FROM nodes WHERE id=?", (ident,))

    @transaction
    def rename(self, ident, destination, replace=False):
        if ident == self.header["root"]:
            raise OSError(errno.EACCES, "Cannot rename root")
        node = self._node(ident)
        parent, name = self._parent(destination)
        p = parent
        while p is not None:
            if p == ident:
                raise OSError(errno.EINVAL, "Cannot move into itself")
            p = self._node(p)["parent"]
        target = self._collision(parent, name, ident)
        if target:
            if not replace:
                raise FileExistsError(errno.EEXIST, "Name already exists")
            other = self._node(target)
            if node["dir"] != other["dir"] or (other["dir"] and self._children(target)):
                raise OSError(errno.EACCES, "Cannot replace target")
            self.db.execute("DELETE FROM nodes WHERE id=?", (target,))
        node.update(parent=parent, name=name, modified=time.time_ns())
        self._put_node(ident, node)

    @transaction
    def times(self, ident, created=0, accessed=0, modified=0):
        node = self._node(ident)
        for key, value in (("created", created), ("accessed", accessed), ("modified", modified)):
            if value:
                node[key] = value
        self._put_node(ident, node)

    @transaction
    def attributes(self, ident, attributes):
        """Persist supported Windows attribute bits inside encrypted metadata."""
        node = self._node(ident)
        node["attributes"] = attributes & 0x27
        self._put_node(ident, node)

    @transaction
    def change_password(self, password):
        slot = password_slot(self.dek, self.header["id"], password)
        self.header["slots"] = [slot] + [s for s in self.header["slots"] if s["type"] != "scrypt"]
        if not hmac.compare_digest(unlock_slots(self.header, password=password), self.dek):
            raise IntegrityError("New password verification failed")

    @transaction
    def add_recipient(self, public):
        slots = self.header["slots"]
        fp = public_fingerprint(public)
        if len([s for s in slots if s["type"] == "mlkem768"]) >= 16 or any(s.get("fp") == fp for s in slots):
            raise VaultError("Recipient already exists or limit reached")
        self.header["slots"] = slots + [recovery_slot(self.dek, self.header["id"], public)]

    @transaction
    def remove_recipient(self, fingerprint, confirmed=False):
        if not confirmed:
            raise VaultError("Recipient removal requires confirmation")
        slots = [s for s in self.header["slots"] if s.get("fp") != fingerprint]
        if not slots or len(slots) == len(self.header["slots"]):
            raise VaultError("Recipient not found or last unlock method")
        self.header["slots"] = slots

    def export_recipient(self, fingerprint, destination):
        """Export the authenticated public key for an existing recovery slot."""
        with self._mutex:
            self._assert_state()
            slot = next((s for s in self.header["slots"] if s.get("fp") == fingerprint), None)
            if not slot or slot["type"] != "mlkem768":
                raise VaultError("Recipient not found")
            public = serialization.load_der_public_key(bytes.fromhex(slot["public"]))
            if not isinstance(public, kem_module().MLKEM768PublicKey) or public_fingerprint(public) != fingerprint:
                raise IntegrityError("Recipient fingerprint mismatch")
            with Path(destination).open("xb") as out:
                out.write(public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

    def verify(self):
        """Read-only logical verification; raises on the first error."""
        with self._mutex:
            self._assert_state()
            result = self.db.execute("PRAGMA integrity_check").fetchall()
            if result != [("ok",)]:
                raise IntegrityError("SQLite integrity check failed")
            row = self.db.execute("SELECT body,mac FROM header WHERE id=1").fetchone()
            header = decode(row[0])
            if not hmac.compare_digest(row[1], header_mac(self.dek, header)) or header != self.header:
                raise IntegrityError("Header authentication failed")
            self._check_catalog()
            for slot in self.header["slots"]:
                if slot["type"] == "mlkem768":
                    public = serialization.load_der_public_key(bytes.fromhex(slot["public"]))
                    if not isinstance(public, kem_module().MLKEM768PublicKey) or public_fingerprint(public) != slot["fp"]:
                        raise IntegrityError("Recovery recipient fingerprint mismatch")
            ids = [i for (i,) in self.db.execute("SELECT id FROM nodes")]
            nodes = {i: self._node(i) for i in ids}
            root = self.header["root"]
            if root not in nodes or not nodes[root]["dir"] or nodes[root]["parent"] is not None:
                raise IntegrityError("Invalid root")
            seen, blocks = set(), 0
            for i, n in nodes.items():
                if i != root:
                    validate_name(n["name"])
                    parent = n["parent"]
                    if parent not in nodes or not nodes[parent]["dir"]:
                        raise IntegrityError("Invalid parent")
                    pair = (parent, n["name"].casefold())
                    if pair in seen:
                        raise IntegrityError("Duplicate name")
                    seen.add(pair)
                    chain = {i}
                    while parent is not None:
                        if parent in chain or parent not in nodes:
                            raise IntegrityError("Directory cycle")
                        chain.add(parent)
                        parent = nodes[parent]["parent"]
                expected = 0 if n["dir"] else (n["size"] + BLOCK - 1) // BLOCK
                if set(n["hashes"]) != {str(k) for k in range(expected)}:
                    raise IntegrityError("Invalid block catalog")
                actual = self.db.execute("SELECT idx FROM blocks WHERE node=? ORDER BY idx", (i,)).fetchall()
                if [k for (k,) in actual] != list(range(expected)):
                    raise IntegrityError("Missing or orphan block")
                for k in range(expected):
                    self._block(i, n, k)
                blocks += expected
            if self.db.execute("PRAGMA foreign_key_check").fetchone():
                raise IntegrityError("Orphan database record")
            return {"result": "VERIFIED",
                    "checks": {"header": "PASSED", "database": "PASSED", "key_slots": "PASSED",
                               "metadata": "PASSED", "directory_tree": "PASSED",
                               "block_catalog": "PASSED", "block_authentication": "PASSED"},
                    "files": sum(not n["dir"] for n in nodes.values()),
                    "directories": sum(n["dir"] for n in nodes.values()), "blocks": blocks}

    def capacity(self):
        with self._mutex:
            self._assert_state()
            used = sum(self._node(i)["size"] for (i,) in self.db.execute("SELECT id FROM nodes").fetchall())
            free = shutil.disk_usage(self.path.parent).free
            cap = self.header["capacity"]
            available = min(free, max(0, cap - used)) if cap else free
            return {"used": used, "available": available, "capacity": cap or used + free, "physical_free": free}

    def close(self):
        with self._mutex:
            if self._closed:
                return
            try:
                if not self.readonly:
                    self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                self.db.close()
                self._lock.close()
                self.dek = None
                self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

def load_legacy_private(path, password):
    """Load an explicitly supplied legacy RSA-3072 recovery key."""
    try:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password.encode())
    except (ValueError, TypeError):
        raise UnlockError("Incorrect passphrase or invalid legacy key") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise VaultError("Expected a legacy RSA private key")
    return _check(key)


def _legacy_sqlite_copy(source, target, password, private):
    db = sqlite3.connect(Path(source).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        db.execute("BEGIN")
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise IntegrityError("Legacy database integrity check failed")
        meta = dict(db.execute("SELECT k,v FROM meta"))
        try:
            key = (private.decrypt(meta["rsa"], OAEP) if private else
                   unwrap(_kdf(password, meta["salt"]), meta["pw"], b"master"))
        except (InvalidTag, ValueError, KeyError, AttributeError):
            raise UnlockError("Incorrect legacy credentials") from None
        nodes = {}
        for ident, blob in db.execute("SELECT id,blob FROM nodes"):
            try:
                nodes[ident] = decode(unwrap(key, blob, b"node%d" % ident))
            except (InvalidTag, ValueError):
                raise IntegrityError("Legacy metadata authentication failed") from None
        if 1 not in nodes or not nodes[1]["dir"]:
            raise IntegrityError("Invalid legacy root")
        mapped = {1: target.header["root"]}
        pending = set(nodes) - {1}
        files = blocks = 0
        while pending:
            progress = False
            for ident in list(pending):
                n = nodes[ident]
                if n["parent"] not in mapped:
                    continue
                parent = mapped[n["parent"]]
                if not nodes[n["parent"]]["dir"]:
                    raise IntegrityError("Invalid legacy parent")
                validate_name(n["name"])
                path_parts_list = [n["name"]]
                p = n["parent"]
                while p != 1:
                    path_parts_list.insert(0, nodes[p]["name"])
                    p = nodes[p]["parent"]
                dest = target.create_node("/".join(path_parts_list), bool(n["dir"]))
                mapped[ident] = dest
                if not n["dir"]:
                    files += 1
                    size = n["size"]
                    if not isinstance(size, int) or not 0 <= size <= MAX_FILE:
                        raise IntegrityError("Invalid legacy file size")
                    # Old format permits absent blocks as zero-filled sparse regions.
                    for idx, blob in db.execute("SELECT idx,data FROM blocks WHERE node=? ORDER BY idx", (ident,)):
                        if not 0 <= idx < (size + BLOCK - 1) // BLOCK:
                            raise IntegrityError("Invalid legacy block index")
                        try:
                            data = unwrap(key, blob, b"%d:%d" % (ident, idx))
                        except InvalidTag:
                            raise IntegrityError("Legacy block authentication failed") from None
                        if len(data) > BLOCK:
                            raise IntegrityError("Invalid legacy block size")
                        data = data[:min(BLOCK, size - idx * BLOCK)]
                        if data:
                            target.write(dest, idx * BLOCK, data)
                        blocks += 1
                    target.truncate(dest, size)
                target.times(dest, n.get("ctime", 0), n.get("atime", 0), n.get("mtime", 0))
                pending.remove(ident)
                progress = True
            if not progress:
                raise IntegrityError("Legacy directory cycle or missing parent")
        for (ident,) in db.execute("SELECT DISTINCT node FROM blocks"):
            if ident not in nodes or nodes[ident]["dir"]:
                raise IntegrityError("Orphan legacy blocks")
        return {"files": files, "legacy_blocks": blocks, "warning": "Legacy sparse blocks and tree have no authenticated global catalog"}
    finally:
        db.close()


def _legacy_archive_copy(source, target, password, private):
    count = 0
    with open(source, "rb") as f:
        dek, vid = _open_header(f, password, private)
        reader = Opener(f, dek, vid, lambda n: None)
        with tarfile.open(fileobj=reader, mode="r|") as tar:
            for member in tar:
                name = member.name.replace("\\", "/").rstrip("/")
                parts = path_parts(name)
                if not parts or name.startswith("/") or ":" in name or not (member.isdir() or member.isfile()):
                    raise IntegrityError("Unsupported legacy archive entry")
                path = "/".join(parts)
                if member.isdir():
                    target.create_node(path, True)
                else:
                    ident = target.create_node(path)
                    src = tar.extractfile(member)
                    pos = 0
                    while data := src.read(BLOCK):
                        target.write(ident, pos, data)
                        pos += len(data)
                    if pos != member.size:
                        raise IntegrityError("Truncated legacy archive")
                    count += 1
        reader.drain()
    return {"files": count}


def migrate(source, output, new_password, recipients=(), password=None, private=None, recovery_private=None):
    """Stream a legacy container into a new verified vault. Never overwrite source."""
    source, output = Path(source).resolve(), Path(output).resolve()
    if source == output or output.exists():
        raise FileExistsError("Destination must be a new file")
    if not recipients or recovery_private is None or not isinstance(recovery_private, kem_module().MLKEM768PrivateKey):
        raise VaultError("Migration requires a new ML-KEM recipient and its private key for verification")
    if public_fingerprint(recovery_private.public_key()) not in {public_fingerprint(k) for k in recipients}:
        raise VaultError("The verification key must match a new recovery recipient")
    with source.open("rb") as f:
        magic = f.read(16)
    if magic.startswith(MAGIC):
        copier = _legacy_archive_copy
    elif magic == b"SQLite format 3\0":
        copier = _legacy_sqlite_copy
    else:
        raise VaultError("Unrecognized legacy format")
    with tempfile.TemporaryDirectory(prefix=".ironvault-migrate-", dir=output.parent) as temp:
        staged = Path(temp) / "new.ivd"
        Vault.create(staged, new_password, recipients)
        with Vault(staged, new_password) as vault:
            report = copier(source, vault, password, private)
            report["verification"] = vault.verify()
        with Vault(staged, private=recovery_private, readonly=True) as vault:
            vault.verify()
            report["recovery_verified"] = True
        # Same-volume atomic publication without replacing an existing file.
        if os.name == "nt":
            os.rename(staged, output)
        else:
            os.link(staged, output)
            staged.unlink()
    return report
