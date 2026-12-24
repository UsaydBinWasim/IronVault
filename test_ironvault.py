"""Tests for IronVault storage, recovery, migration and optional real WinFsp I/O."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
import time

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

import ironvault_core as c
import ivdrive


@pytest.fixture(scope="module")
def recovery():
    return c.kem_module().MLKEM768PrivateKey.generate()


@pytest.fixture
def vault(tmp_path):
    path = tmp_path / "test.ivd"
    c.Vault.create(path, "correct horse battery")
    with c.Vault(path, "correct horse battery") as v:
        yield v


def test_crypto_primitives():
    key, salt = os.urandom(32), os.urandom(16)
    assert len(key) == len(c.password_key("a long password", salt, c.KDF)) == 32
    assert c.password_key("a long password", salt, c.KDF) != c.password_key("a long password", os.urandom(16), c.KDF)
    assert c.derive(key, salt, b"a") != c.derive(key, salt, b"b")
    a, b = c.wrap(key, b"message", b"context"), c.wrap(key, b"message", b"context")
    assert a[:12] != b[:12] and c.unwrap(key, a, b"context") == b"message"
    for blob, aad in ((a[:-1] + bytes([a[-1] ^ 1]), b"context"),
                      (bytes([a[0] ^ 1]) + a[1:], b"context"), (a, b"other")):
        with pytest.raises(InvalidTag):
            c.unwrap(key, blob, aad)
    with pytest.raises(c.IntegrityError):
        c.password_key("x", salt, {"n": 2**40, "r": 8, "p": 1})


@pytest.mark.parametrize("size", [0, 1, c.BLOCK - 1, c.BLOCK, c.BLOCK + 1, 3*c.BLOCK + 17])
def test_boundaries(vault, size):
    ident = vault.create_node("/unicode-雪.txt")
    data = os.urandom(size)
    assert vault.write(ident, 0, data) == size
    assert vault.read(ident, 0, size + 10) == data
    assert vault.read(ident, 3, 17) == data[3:20]
    assert vault.verify()["result"] == "VERIFIED"


def test_writes_truncation_and_tree(vault):
    folder = vault.create_node("/Folder", True)
    ident = vault.create_node("/folder/file")
    vault.write(ident, 0, b"abc")
    vault.write(ident, c.BLOCK + 7, b"xyz")
    assert vault.read(ident, 0, c.BLOCK + 10) == b"abc" + bytes(c.BLOCK + 4) + b"xyz"
    vault.write(ident, 1, b"ZZ")
    vault.truncate(ident, 2)
    vault.truncate(ident, 8)
    assert vault.read(ident, 0, 20) == b"aZ" + bytes(6)
    vault.rename(ident, "/renamed")
    assert vault.lookup("/RENAMED") == ident
    vault.remove(folder, True)
    vault.remove(ident)
    assert vault.verify()["files"] == 0


def test_paths_and_collisions(vault):
    vault.create_node("/Folder", True)
    vault.create_node("/Folder/File")
    with pytest.raises(FileExistsError):
        vault.create_node("/folder/fILE")
    for path in ("/../x", "/a/./b", "/CON.txt", "/bad.", "/bad ", "/a:b", "/a?b"):
        with pytest.raises(OSError):
            vault.create_node(path)
    with pytest.raises(OSError):
        vault.rename(vault.lookup("/Folder"), "/Folder/sub")
    with pytest.raises(OSError):
        vault.remove(vault.lookup("/Folder"), True)
    with pytest.raises(NotADirectoryError):
        vault.create_node("/Folder/File/x")
    assert vault.lookup("\\folder\\file")


def test_rollback_and_capacity(tmp_path, monkeypatch):
    p = tmp_path / "cap.ivd"
    c.Vault.create(p, "correct horse battery", capacity=100)
    with c.Vault(p, "correct horse battery") as v:
        f = v.create_node("/f")
        v.write(f, 0, b"hello")
        with pytest.raises(OSError):
            v.write(f, 99, b"xx")
        original = v._put_node
        def fail(*args):
            raise OSError("simulated disk failure")
        monkeypatch.setattr(v, "_put_node", fail)
        with pytest.raises(OSError):
            v.write(f, 0, b"bad")
        monkeypatch.setattr(v, "_put_node", original)
        assert v.read(f, 0, 20) == b"hello"
        assert v.verify()["blocks"] == 1


def test_reopen_lock_and_password(tmp_path):
    p = tmp_path / "vault.ivd"
    c.Vault.create(p, "correct horse battery")
    with c.Vault(p, "correct horse battery") as v:
        with pytest.raises(c.VaultError, match="already in use"):
            c.Vault(p, "correct horse battery")
        f = v.create_node("/secret-name")
        v.write(f, 0, b"secret contents")
        v.change_password("different long password")
    with pytest.raises(c.UnlockError):
        c.Vault(p, "correct horse battery")
    with c.Vault(p, "different long password") as v:
        assert v.read(v.lookup("/secret-name"), 0, 50) == b"secret contents"
    assert b"secret-name" not in p.read_bytes()
    assert b"secret contents" not in p.read_bytes()


def test_concurrent_writes(vault):
    f = vault.create_node("/f")
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda i: vault.write(f, i*100, bytes([i])*100), range(20)))
    assert vault.read(f, 0, 2000) == b"".join(bytes([i])*100 for i in range(20))
    vault.verify()


@pytest.mark.parametrize("damage", ["block", "missing", "orphan", "node", "header"])
def test_corruption(tmp_path, damage):
    p = tmp_path / "vault.ivd"
    c.Vault.create(p, "correct horse battery")
    with c.Vault(p, "correct horse battery") as v:
        f = v.create_node("/f")
        v.write(f, 0, b"hello")
        if damage == "block":
            blob = v.db.execute("SELECT data FROM blocks").fetchone()[0]
            v.db.execute("UPDATE blocks SET data=?", (blob[:-1] + bytes([blob[-1]^1]),))
        elif damage == "missing":
            v.db.execute("DELETE FROM blocks")
        elif damage == "orphan":
            v.db.execute("PRAGMA foreign_keys=OFF")
            v.db.execute("INSERT INTO blocks VALUES ('orphan',0,x'00')")
        elif damage == "node":
            v.db.execute("DELETE FROM nodes WHERE id=?", (f,))
        else:
            v.db.execute("UPDATE header SET mac=zeroblob(32)")
        with pytest.raises(c.IntegrityError):
            v.verify()
    if damage in ("node", "header"):
        with pytest.raises(c.IntegrityError):
            c.Vault(p, "correct horse battery")


def test_kem_recovery(tmp_path):
    prefixes = [tmp_path / "one", tmp_path / "two"]
    fps = [c.keygen(p, "private key passphrase") for p in prefixes]
    pubs = [c.load_kem_public(str(p)+".public.ivpk") for p in prefixes]
    keys = [c.load_kem_private(str(p)+".private.ivsk", "private key passphrase") for p in prefixes]
    with pytest.raises(c.UnlockError):
        c.load_kem_private(str(prefixes[0])+".private.ivsk", "wrong")
    assert b"ENCRYPTED PRIVATE KEY" in Path(str(prefixes[0])+".private.ivsk").read_bytes()
    shared, ct = pubs[0].encapsulate()
    assert keys[0].decapsulate(ct) == shared
    p = tmp_path / "recover.ivd"
    c.Vault.create(p, "correct horse battery", pubs)
    for key in keys:
        with c.Vault(p, private=key) as v:
            v.verify()
    wrong = c.kem_module().MLKEM768PrivateKey.generate()
    with pytest.raises(c.UnlockError):
        c.Vault(p, private=wrong)
    with c.Vault(p, private=keys[0]) as v:
        export = tmp_path / "export.ivpk"
        v.export_recipient(fps[0], export)
        assert c.public_fingerprint(c.load_kem_public(export)) == fps[0]
        v.change_password("new password after loss")
        with pytest.raises(c.VaultError):
            v.remove_recipient(fps[0])
        v.remove_recipient(fps[0], True)
        v.add_recipient(wrong.public_key())
    with pytest.raises(c.UnlockError):
        c.Vault(p, private=keys[0])
    with c.Vault(p, private=keys[1]) as v:
        v.verify()
    with c.Vault(p, "new password after loss") as v:
        v.verify()
    with c.Vault(p, "new password after loss", readonly=True) as v:
        with pytest.raises(c.VaultError, match="read-only"):
            v.create_node("/no")


def test_tampered_kem_ciphertext(tmp_path):
    key = c.kem_module().MLKEM768PrivateKey.generate()
    dek, vid = os.urandom(32), os.urandom(16).hex()
    slot = c.recovery_slot(dek, vid, key.public_key())
    raw = bytearray.fromhex(slot["ct"])
    raw[0] ^= 1
    slot["ct"] = raw.hex()
    with pytest.raises(c.UnlockError):
        c.unlock_slots({"id": vid, "slots": [slot]}, private=key)


def test_legacy_sqlite_migration(tmp_path, recovery):
    source, output = tmp_path / "old.ivd", tmp_path / "new.ivd"
    key, salt = os.urandom(32), os.urandom(16)
    db = sqlite3.connect(source)
    db.executescript("CREATE TABLE meta(k TEXT PRIMARY KEY,v BLOB); CREATE TABLE nodes(id INTEGER PRIMARY KEY,blob BLOB); CREATE TABLE blocks(node INTEGER,idx INTEGER,data BLOB,PRIMARY KEY(node,idx));")
    db.executemany("INSERT INTO meta VALUES (?,?)", [("salt",salt), ("pw",c.wrap(c._kdf("legacy password",salt),key,b"master"))])
    root = {"parent":0,"name":"","dir":True,"size":0}
    file = {"parent":1,"name":"old.txt","dir":False,"size":5}
    for i, n in ((1,root),(2,file)):
        db.execute("INSERT INTO nodes VALUES (?,?)", (i,c.wrap(key,json.dumps(n).encode(),b"node%d"%i)))
    db.execute("INSERT INTO blocks VALUES (2,0,?)", (c.wrap(key,b"hello",b"2:0"),))
    db.commit()
    db.close()
    before = hashlib.sha256(source.read_bytes()).digest()
    report = c.migrate(source, output, "new long password", [recovery.public_key()],
                       password="legacy password", recovery_private=recovery)
    assert report["verification"]["files"] == 1
    assert report["recovery_verified"]
    assert hashlib.sha256(source.read_bytes()).digest() == before
    with c.Vault(output, "new long password") as v:
        assert v.read(v.lookup("/old.txt"),0,10) == b"hello"


def test_legacy_rsa_migration(tmp_path, recovery):
    legacy = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    source, output = tmp_path / "old.ivd", tmp_path / "new.ivd"
    key, salt = os.urandom(32), os.urandom(16)
    db = sqlite3.connect(source)
    db.executescript("CREATE TABLE meta(k TEXT PRIMARY KEY,v BLOB); CREATE TABLE nodes(id INTEGER PRIMARY KEY,blob BLOB); CREATE TABLE blocks(node INTEGER,idx INTEGER,data BLOB,PRIMARY KEY(node,idx));")
    db.executemany("INSERT INTO meta VALUES (?,?)", [("salt", salt),
        ("pw", c.wrap(c._kdf("legacy password", salt), key, b"master")),
        ("rsa", legacy.public_key().encrypt(key, c.OAEP))])
    db.execute("INSERT INTO nodes VALUES (1,?)", (c.wrap(key, json.dumps(
        {"parent": 0, "name": "", "dir": True, "size": 0}).encode(), b"node1"),))
    db.commit()
    db.close()
    report = c.migrate(source, output, "new long password", [recovery.public_key()],
                       private=legacy, recovery_private=recovery)
    assert report["recovery_verified"]


def test_open_vault_rejects_external_metadata_replay(vault):
    ident = vault.create_node("/original")
    original = vault.db.execute("SELECT data FROM nodes WHERE id=?", (ident,)).fetchone()[0]
    vault.rename(ident, "/renamed")
    vault.db.execute("UPDATE nodes SET data=? WHERE id=?", (original, ident))
    with pytest.raises(c.IntegrityError):
        vault.lookup("/original")
    with pytest.raises(c.IntegrityError):
        vault.create_node("/another")


def test_interrupted_transaction(tmp_path):
    path = tmp_path / "crash.ivd"
    c.Vault.create(path, "correct horse battery")
    program = """
import os, sys
from ironvault_core import Vault
v = Vault(sys.argv[1], sys.stdin.read())
v.db.execute('BEGIN IMMEDIATE')
v._put_node(v.header['root'], dict(v.info(v.header['root']), name='uncommitted'))
os._exit(23)
"""
    result = subprocess.run([sys.executable, "-c", program, str(path)],
                            input="correct horse battery", text=True)
    assert result.returncode == 23
    with c.Vault(path, "correct horse battery") as v:
        assert v.info(v.header["root"])["name"] == ""
        v.verify()


def test_archive_migration_and_failure(tmp_path, recovery):
    source = tmp_path / "original.txt"
    source.write_bytes(b"archive data" * 10000)
    archive, output = tmp_path / "old.ivlt", tmp_path / "new.ivd"
    c.encrypt(source, archive, "legacy password", [])
    before = hashlib.sha256(archive.read_bytes()).digest()
    with pytest.raises(ValueError):
        c.migrate(archive, output, "new long password", [recovery.public_key()], password="wrong", recovery_private=recovery)
    assert not output.exists()
    c.migrate(archive, output, "new long password", [recovery.public_key()], password="legacy password", recovery_private=recovery)
    assert hashlib.sha256(archive.read_bytes()).digest() == before
    with c.Vault(output, "new long password") as v:
        assert v.read(v.lookup("/original.txt"), 0, 200000) == source.read_bytes()


def test_archive_rsa_migration(tmp_path, recovery):
    legacy = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    public = tmp_path / "legacy.public.pem"
    public.write_bytes(legacy.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    source, archive, output = tmp_path / "file.txt", tmp_path / "old.ivlt", tmp_path / "new.ivd"
    source.write_bytes(b"legacy RSA archive")
    c.encrypt(source, archive, None, [public])
    report = c.migrate(archive, output, "new long password", [recovery.public_key()],
                       private=legacy, recovery_private=recovery)
    assert report["recovery_verified"]
    with c.Vault(output, private=recovery) as vault:
        assert vault.read(vault.lookup("/file.txt"), 0, 100) == source.read_bytes()


@pytest.mark.skipif(os.name != "nt" or not os.environ.get("IRONVAULT_TEST_DRIVE"),
                    reason="Set IRONVAULT_TEST_DRIVE to an unused Windows drive letter")
def test_real_winfsp(tmp_path, monkeypatch):
    monkeypatch.setattr(ivdrive, "APPDIR", tmp_path / "app")
    p = tmp_path / "mounted.ivd"
    c.Vault.create(p, "correct horse battery")
    ready, stopped = threading.Event(), threading.Event()
    errors = []
    def worker():
        try:
            ivdrive.mount(p, os.environ["IRONVAULT_TEST_DRIVE"], "correct horse battery", ready=ready.set, stop=stopped)
        except Exception as e:
            errors.append(e)
        finally:
            ready.set()
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    assert ready.wait(30)
    if errors:
        raise errors[0]
    root = Path(os.environ["IRONVAULT_TEST_DRIVE"] + "\\")
    try:
        folder = root / "Folder"
        folder.mkdir()
        file = folder / "test.txt"
        file.write_bytes(b"hello")
        assert file.read_bytes() == b"hello"
        file.write_bytes(b"updated")
        file = file.rename(folder / "renamed.txt")
        assert file.read_bytes() == b"updated"
        file.unlink()
        folder.rmdir()
        (root / "persist.txt").write_bytes(b"persistent" * 10000)
        ivdrive.unmount(p)
    finally:
        stopped.set()
        thread.join(20)
    assert not thread.is_alive() and not errors
    with c.Vault(p, "correct horse battery") as v:
        v.verify()
        assert v.read(v.lookup("/persist.txt"), 0, 200000) == b"persistent" * 10000


@pytest.mark.skipif(os.name != "nt" or not os.environ.get("IRONVAULT_TEST_DRIVE"),
                    reason="Set IRONVAULT_TEST_DRIVE to an unused Windows drive letter")
def test_winfsp_remount(tmp_path, monkeypatch):
    monkeypatch.setattr(ivdrive, "APPDIR", tmp_path / "app")
    path = tmp_path / "remount.ivd"
    c.Vault.create(path, "correct horse battery")
    letter = os.environ["IRONVAULT_TEST_DRIVE"]
    for cycle in range(3):
        ready, stop, errors = threading.Event(), threading.Event(), []
        def worker():
            try:
                ivdrive.mount(path, letter, "correct horse battery", ready=ready.set, stop=stop)
            except Exception as exc:
                errors.append(exc)
                ready.set()
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        assert ready.wait(30)
        try:
            if errors:
                raise errors[0]
            file = Path(letter + "\\") / "persist.txt"
            if cycle == 0:
                file.write_bytes(b"remount data")
            else:
                assert file.read_bytes() == b"remount data"
            if cycle == 1:
                ivdrive.unmount(path)
            else:
                stop.set()
            thread.join(20)
            assert not thread.is_alive()
            if errors:
                raise errors[0]
        finally:
            stop.set()
            thread.join(20)
