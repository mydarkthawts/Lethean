"""Backup & restore — one portable file for everything in the data dir.

Format v1 (a ZIP, extension .lethean):
  manifest.json      format version, app version, creation time, row counts
  lethean.db       consistent online backup of the live SQLite database
                     (profiles, logins, items, history, jobs, brokers,
                      footprint, network devices, identity)
  archive/...        cleanup bundles (JSON + HTML + media), if any
  network/scans/...  archived network scans, if any

Optional passphrase: the whole ZIP is sealed with AES-256-GCM
(PBKDF2-SHA256, 200k iterations) behind a SDBK1 header — the same scheme as
encrypted archive bundles, so one forgotten style of password never appears.

Restore semantics: importing replaces the current data (the export you
imported is itself the safety net). Nuke deletes the database file and
re-creates an empty schema.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import sqlite3
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

MAGIC = b"SDBK1\x00"      # file signature for encrypted backups
FORMAT_VERSION = 1
DB_NAME = "lethean.db"
SUBDIRS = ("archive", "network/scans")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _encrypt(data: bytes, passphrase: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes

    salt = os.urandom(16)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200_000)
    key = kdf.derive(passphrase.encode("utf-8"))
    nonce = os.urandom(12)
    return MAGIC + salt + nonce + AESGCM(key).encrypt(nonce, data, None)


def _decrypt(data: bytes, passphrase: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes

    if not data.startswith(MAGIC):
        raise ValueError("not an encrypted Lethean backup")
    salt, nonce = data[len(MAGIC):len(MAGIC) + 16], data[len(MAGIC) + 16:len(MAGIC) + 28]
    ct = data[len(MAGIC) + 28:]
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200_000)
    key = kdf.derive(passphrase.encode("utf-8"))
    try:
        return AESGCM(key).decrypt(nonce, ct, None)
    except Exception:
        raise ValueError("wrong passphrase for this backup")


def _table_counts(db_path: str) -> dict:
    c = sqlite3.connect(db_path)
    try:
        out = {}
        for t in ("profiles", "config", "items", "history", "jobs",
                  "brokers", "footprint", "net_devices"):
            row = c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()
            out[t] = row[0] if row else 0
        return out
    finally:
        c.close()


def build_backup(data_dir: Path, passphrase: str | None = None,
                 db_path: str | Path | None = None) -> tuple[Path, dict]:
    """Bundle the data dir into one .lethean file. Returns (file path, manifest).

    The database is copied with SQLite's online backup API, so it is a
    consistent snapshot even while the app keeps running.

    `db_path` overrides the default <data_dir>/lethean.db — used when the DB
    is sealed at rest and the real SQLite file is the hidden live work copy.
    """
    data_dir = Path(data_dir)
    db = Path(db_path) if db_path else data_dir / DB_NAME
    if not db.exists():
        raise ValueError("no database found — run the app once first")

    tmpdir = Path(tempfile.mkdtemp(prefix="lethean-export-"))
    try:
        manifest = {
            "format": "lethean-backup",
            "version": FORMAT_VERSION,
            "created_at": _now(),
            "encrypted": bool(passphrase),
        }
        # consistent copy of the live database
        # S8 (2026-12-17): the DB file is sealed at rest (Tier 1 machine key or
        # Tier 2 passphrase). Unseal with the machine key when available; the
        # caller can also pass db_path=<live work copy> explicitly.
        src_path = db
        from . import pqcrypto
        from .storage import _load_machine_secret
        if pqcrypto.is_sealed_file(db):
            # S8: the .live.db work copy (if present) is the freshest authoritative
            # plaintext — deferred sealing means the sealed file can lag commits.
            # The online-backup API snapshots it consistently even mid-write.
            live = Path(db).parent / ".live.db"
            if live.exists():
                src_path = live
            else:
                sec = _load_machine_secret(db)
                if sec is None:
                    raise ValueError(
                        "database is sealed at rest — pass db_path=<live work copy> "
                        "(Store.live_db_path) or restore the .machine.key file")
                try:
                    plain, _st = pqcrypto.unseal(open(db, "rb").read(), sec)
                except Exception:
                    raise ValueError("database is sealed under a user passphrase — "
                                     "unlock it first or pass db_path=<live work copy>")
                # NOTE: distinct name — writing the plaintext copy to DB_NAME here
                # collided with the backup DESTINATION (self-backup deadlock).
                src_path = tmpdir / "src_plain.db"
                src_path.write_bytes(plain)
        src = sqlite3.connect(str(src_path))
        dst = sqlite3.connect(str(tmpdir / DB_NAME))
        with dst:
            src.backup(dst)
        src.close()
        dst.close()
        manifest["counts"] = _table_counts(str(tmpdir / DB_NAME))

        zip_path = tmpdir / "bundle.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("manifest.json", json.dumps(manifest, indent=1))
            z.write(tmpdir / DB_NAME, DB_NAME)
            for sub in SUBDIRS:
                root = data_dir / sub
                if not root.exists():
                    continue
                for f in sorted(root.rglob("*")):
                    if f.is_file():
                        z.write(f, str(Path(sub) / f.relative_to(root)))

        blob = zip_path.read_bytes()
        out = tmpdir / "backup.lethean"
        if passphrase:
            out.write_bytes(_encrypt(blob, passphrase))
        else:
            out.write_bytes(blob)
        return out, manifest
    finally:
        # caller owns the .lethean file; drop the staging zip + db copy
        for p in tmpdir.glob("bundle.zip"):
            p.unlink(missing_ok=True)
        for p in tmpdir.glob(DB_NAME):
            p.unlink(missing_ok=True)


def open_backup(data: bytes, passphrase: str | None = None) -> tuple[Path, dict]:
    """Decrypt (if needed) + extract a backup into a fresh temp dir.

    Returns (dir containing manifest.json / lethean.db / archive/…, manifest).
    Raises ValueError with a user-friendly message on any problem.
    """
    if data.startswith(MAGIC):
        if not passphrase:
            raise ValueError("this backup is encrypted — enter its passphrase")
        data = _decrypt(data, passphrase)
    if data[:4] != b"PK\x03\x04":
        raise ValueError("not a Lethean backup file (no ZIP signature)")

    tmpdir = Path(tempfile.mkdtemp(prefix="lethean-import-"))
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():  # path-traversal guard
                parts = Path(info.filename).parts
                if info.filename.startswith("/") or ".." in parts:
                    raise ValueError(f"backup has an unsafe path: {info.filename}")
            z.extractall(tmpdir)
        mf_path = tmpdir / "manifest.json"
        manifest = json.loads(mf_path.read_text(encoding="utf-8")) if mf_path.exists() else {}
        if not (tmpdir / DB_NAME).exists():
            raise ValueError("backup has no database file")
        return tmpdir, manifest
    except Exception:
        shutil.rmtree(tmpdir, ignore_errors=True)
        raise
