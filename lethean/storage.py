"""Local SQLite persistence — the heart of the on-device design.

Every item you scan is stored locally, so cleanups can re-run without
re-scanning, stats are instant, and your deletion history never leaves the
machine.

Tables
------
profiles named identities ("default" + any number of family/other profiles)
config   per-(platform, profile) credentials/settings (JSON)
items    everything we've seen on each platform (PRESENT / DELETED / EDITED), per profile
history  one row per deleted item (audit trail + archive source), per profile
jobs     cleanup runs with progress + log, per profile
runs     automation bookkeeping ("last ran" for disappearing mode), per profile
brokers  per-broker opt-out state (data broker removal) — shared across profiles
footprint public-footprint exposures ("what the web knows about you") — per
          profile since B4 (each profile's scans only ever touch their own rows)
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from . import pqcrypto


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# v1.7.0 (multi-identity): the per-row fields of an identity entry. API keys,
# region and toggles are PROFILE-level (top of the identity dict), never per row.
IDENTITY_ENTRY_FIELDS = ("label", "name", "email", "phone", "address", "handles")


def identity_entries(ident) -> list[dict]:
    """Normalize a stored __identity dict to its list of identity entries.

    v1.7.0: identity is a LIST of entries —
    {"entries": [{label, name, email, phone, address, handles}, ...]} — with the
    profile-level settings (HIBP/EmailRep keys, region, toggles) on the top
    dict. The legacy flat shape ({name, email, ...} at top level) normalizes to
    a single entry, so every consumer treats both shapes identically and old
    data stays readable with no destructive migration: the flat shape simply
    persists (mirrored from entry #1 on every save) until readers move on.
    Lives here — not footprint or server — because the storage migration and
    profile_export need it too, without import cycles."""
    if not isinstance(ident, dict):
        return []
    ents = ident.get("entries")
    if isinstance(ents, list) and ents:
        return [e for e in ents if isinstance(e, dict)]
    if any(str(ident.get(k) or "").strip()
           for k in ("name", "email", "phone", "address", "handles")):
        # Shallow, field-filtered COPY — never the input dict itself: callers
        # like identity_get do d["entries"] = identity_entries(d), and handing
        # back `ident` there would make the dict reference itself (the JSON
        # encoder then recursed until the stack died — caught pre-commit).
        return [{k: ident[k] for k in IDENTITY_ENTRY_FIELDS if k in ident}]
    return []


def identity_queries(ident: dict) -> set[str]:
    """Every raw string scan_identity() would search for this identity.

    Used for footprint attribution of LEGACY rows (scanned before B4 gave the
    table a profile column, or owned by two profiles at once) and to sweep a
    deleted profile's leftover rows — with the column in place, exact deletes
    use `profile=?` and this is only the fallback. (Lives here, not in
    profile_export, so the storage migration can use it without an import
    cycle; profile_export re-exports it for server.py.)

    v1.7.0: spans EVERY identity entry — the union is what a multi-identity
    scan can surface, so attribution and profile-deletion sweeps stay complete.
    The legacy flat shape normalizes to one entry (identity_entries)."""
    out: set[str] = set()
    for e in identity_entries(ident):
        handles = e.get("handles") or ""
        if isinstance(handles, list):
            handles = ", ".join(str(x) for x in handles)
        for v in (e.get("email"), e.get("phone"),
                  e.get("name"), *re.split(r"[,\s]+", str(handles))):
            v = (v or "").strip()
            if v:
                out.add(v)
    return out


SCHEMA = """
CREATE TABLE IF NOT EXISTS profiles(
    name TEXT PRIMARY KEY,          -- slug: 'default', 'mom', ...
    label TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS config(
    platform TEXT NOT NULL,
    profile  TEXT NOT NULL DEFAULT 'default',
    data TEXT NOT NULL,
    PRIMARY KEY(platform, profile)
);

-- One row per piece of content seen. Unique identity:
-- (platform, account, kind, remote_id).
CREATE TABLE IF NOT EXISTS items(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    platform TEXT NOT NULL,
    account  TEXT NOT NULL DEFAULT 'default',
    kind     TEXT NOT NULL,
    remote_id TEXT NOT NULL,
    text     TEXT NOT NULL DEFAULT '',
    created_at TEXT,
    url      TEXT NOT NULL DEFAULT '',
    extra_json TEXT NOT NULL DEFAULT '{}',
    status   TEXT NOT NULL DEFAULT 'PRESENT' CHECK(status IN ('PRESENT','DELETED','EDITED')),
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    UNIQUE(platform, account, kind, remote_id)
);
CREATE INDEX IF NOT EXISTS idx_items_platform_status ON items(platform, status, created_at);

CREATE TABLE IF NOT EXISTS history(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    platform TEXT NOT NULL,
    account  TEXT NOT NULL DEFAULT 'default',
    item_id TEXT NOT NULL,
    kind TEXT,
    text_snippet TEXT,
    created_at_platform TEXT,
    deleted_at TEXT,
    status TEXT,
    error TEXT
);

CREATE TABLE IF NOT EXISTS jobs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    platform TEXT NOT NULL,
    account  TEXT NOT NULL DEFAULT 'default',
    filter_json TEXT,
    state TEXT NOT NULL DEFAULT 'running',
    total INTEGER NOT NULL DEFAULT 0,
    done INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0,
    log TEXT NOT NULL DEFAULT '',
    started_at TEXT,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS runs(
    platform TEXT NOT NULL,
    profile  TEXT NOT NULL DEFAULT 'default',
    rule_key TEXT NOT NULL DEFAULT 'disappearing',
    last_run_at TEXT,
    last_job_id INTEGER,
    PRIMARY KEY(platform, profile, rule_key)
);

-- Round 49: the activity audit trail (owner: “every action in the program should
-- have a log… so the settings > log section shows it — as well as the account
-- connectors”). One row per state-changing API call, written by middleware
-- AFTER the response so the recorded status is the one the client got. The
-- audit trail never carries request bodies or query values — an activity log
-- that copies credentials would be a liability, not a feature — so only the
-- route shape (path with its template params stripped), method, outcome and
-- profile live here. Per-profile, machine-local: NOT part of profile exports,
-- not carried by backups, and nuke wipes it with everything else.
CREATE TABLE IF NOT EXISTS activity(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    account TEXT NOT NULL DEFAULT 'default',
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status INTEGER NOT NULL
);

-- Data broker removal: one row per broker in the catalog.
CREATE TABLE IF NOT EXISTS brokers(
    key TEXT PRIMARY KEY,                 -- catalog key, e.g. 'spokeo'
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','submitted','confirmed','failed')),
    identity_json TEXT NOT NULL DEFAULT '{}',  -- name/email/phone used at submit time
    last_attempt TEXT,
    note TEXT NOT NULL DEFAULT ''
);

-- Public footprint: every place a scan saw an identity on the open web.
-- B4: per profile — UNIQUE is (profile, source, url); scans/marks/summaries
-- are scoped so two profiles never flip each other's rows to 'removed'.
CREATE TABLE IF NOT EXISTS footprint(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile TEXT NOT NULL DEFAULT 'default',  -- B4: whose identity was scanned
    source TEXT NOT NULL,                 -- 'hibp' | 'gravatar' | 'github' | 'web'
    query TEXT NOT NULL,                  -- the identity value that was searched
    url TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    snippet TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'present' CHECK(status IN ('present','removed')),
    found_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(profile, source, url)
);
CREATE INDEX IF NOT EXISTS idx_footprint_status ON footprint(status, source);
-- idx_footprint_profile is created by _migrate (a pre-B4 database still has the
-- old column-less table at executescript time, and _migrate always runs next).

-- Local network scanner: one row per MAC address ever seen on the LAN.
-- Keyed by MAC (not IP) so history survives DHCP churn; ips is the full set
-- of addresses observed across scans.
CREATE TABLE IF NOT EXISTS net_devices(
    mac TEXT PRIMARY KEY,
    ip TEXT NOT NULL DEFAULT '',
    ips TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    device_guess TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    label TEXT NOT NULL DEFAULT '',   -- user-assigned name (overrides nothing, just identifies)
    note TEXT NOT NULL DEFAULT '',    -- free-form user note
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    seen_count INTEGER NOT NULL DEFAULT 1
);
"""


# ---- S8 (2026-12-17): machine-local key (Tier 1) + credential vault ----------
# Tier 1: the DB file is ALWAYS sealed at rest, keyed by a random 256-bit secret
# in .machine.key (0600) beside the DB — basic forensic tooling sees ciphertext.
# Vault: config blobs are additionally encrypted (AES-256-GCM) under a key
# HKDF-derived from the machine secret, so credential values are never plaintext
# even inside a decrypted DB. The "VLT1:" marker makes migration idempotent and
# foreign-key blobs (imports from another machine) detectable, never fatal.
# Honest limit: an attacker with the whole disk
# (key file included) or the running user account is NOT stopped — that is what
# Tier 2 (user-passphrase sealing, E8 first-run prompt) exists for.
#
# S8b (2026-12-17): passphrase-wrapped recovery copy. Whenever Tier 2 exists,
# the machine secret is ALSO stored inside the database as a "VPK1:" config
# row, wrapped under a key derived from the user's passphrase (distinct HKDF
# label from the DB KEK — never reused across purposes). Lose .machine.key and
# unlocking with the passphrase adopts the copy and re-persists it: the vault
# comes back with the database. The row is deliberately NOT vault-encrypted
# (that would be circular — the copy must be readable WITHOUT the vault key);
# its at-rest protection is the PQ seal of the database file itself.
#
# E5 (2026-12-17): OS keyring storage for the machine secret. When a working
# keyring backend exists (optional `keyring` dependency), the random secret
# lives THERE instead of the plaintext .machine.key file: an existing file is
# migrated only after a verified round-trip, fresh DBs never create one, and
# S8b recovery re-persists into the keyring. No backend / LTHEAN_NO_KEYRING=1 /
# any error -> the 0600 file path is used unchanged. Connector-level secrets
# stay vault-encrypted in the DB — the keyring holds the vault's root, not
# every credential (that extension remains a future option).
import base64
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_VAULT_MAGIC = "VLT1:"
_VAULT_CACHE: dict = {}
_WRAP_MAGIC = "VPK1:"           # S8b: passphrase-wrapped machine-secret copy
_WRAP_PLATFORM = "__vaultkey"   # its config row — excluded from exports + vault migration


def _secure_wipe(path) -> None:
    """S6: best-effort secure deletion of a plaintext artifact.

    Overwrites the file with random bytes (fsync'd), then unlinks it. Honest
    limit: journaling / copy-on-write filesystems and SSD wear-levelling can
    retain older blocks — this removes the plaintext file that is simply
    *sitting there*, not forensic-grade sanitisation. The unlink always runs,
    even if the overwrite fails, so an error path never preserves a stray copy.
    """
    p = Path(path)
    try:
        remaining = p.stat().st_size
        with open(p, "r+b") as f:
            while remaining > 0:
                chunk = os.urandom(min(remaining, 1 << 20))
                f.write(chunk)
                remaining -= len(chunk)
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass
    try:
        p.unlink()
    except OSError:
        pass


def _sweep_legacy_prev(db_path) -> None:
    """S6 migration: pre-S6 builds preserved stale work copies as
    ``.live.db.prev`` forever. Unlock no longer creates such copies, so sweep
    any leftovers whenever a Store is constructed (i.e. every server start).
    """
    parent = Path(db_path).parent
    for suffix in ("", "-wal", "-shm"):
        _secure_wipe(str(parent / (".live.db" + suffix + ".prev")))
_KEYRING_SERVICE = "lethean-machine-key"  # E5: OS credential-store service name


def _machine_key_path(db_path: str) -> Path:
    return Path(db_path).parent / ".machine.key"


# ---- E5 (2026-12-17): OS keyring for the machine secret ---------------------
def _keyring():
    """E5: the `keyring` module when a usable backend exists, else None.
    Never raises: missing library, fail backend, kill-switch env or any
    discovery error all mean "unavailable" -> the 0600 file path stays
    authoritative. The verdict is re-checked per call (no cached state, so
    tests can inject backends and the kill switch works at any time)."""
    if os.environ.get("LTHEAN_NO_KEYRING"):
        return None
    try:
        import keyring
        from keyring.backends.fail import Keyring as _FailKeyring
        if isinstance(keyring.get_keyring(), _FailKeyring):
            return None
        return keyring
    except Exception:
        return None


def _keyring_username(db_path: str) -> str:
    """Per-DB entry name: a SHA-256 prefix of the resolved DB path (stable
    across str/Path forms; the raw path never lands in the keyring)."""
    return "machine:" + hashlib.sha256(str(Path(db_path).resolve()).encode()).hexdigest()[:32]


def _keyring_get(db_path: str) -> str | None:
    kr = _keyring()
    if kr is None:
        return None
    try:
        return kr.get_password(_KEYRING_SERVICE, _keyring_username(db_path)) or None
    except Exception:
        return None



def _keyring_set(db_path: str, sec: str) -> bool:
    """True only after a VERIFIED round-trip: the backend must read back
    exactly what we wrote. A backend that silently drops writes fails here —
    callers then keep the plaintext file instead of losing the secret."""
    kr = _keyring()
    if kr is None:
        return False
    user = _keyring_username(db_path)
    try:
        kr.set_password(_KEYRING_SERVICE, user, sec)
        return kr.get_password(_KEYRING_SERVICE, user) == sec
    except Exception:
        return False


def _maybe_migrate_to_keyring(db_path: str, sec: str) -> bool:
    """E5: move a file-based secret into the OS keyring (verified round-trip
    FIRST), then remove the plaintext file. True when the file is gone.
    Any failure keeps the file — the status quo is always safe."""
    if _keyring() is None or not _machine_key_path(db_path).exists():
        return False
    if not _keyring_set(db_path, sec):
        return False
    try:
        _machine_key_path(db_path).unlink()
        return True
    except OSError:
        return False


def _load_machine_secret(db_path: str) -> str | None:
    """E5: OS keyring first when a backend is available; the 0600 file beside
    the DB is the fallback (and the migration source)."""
    sec = _keyring_get(db_path)
    if sec:
        return sec
    try:
        sec = _machine_key_path(db_path).read_text().strip()
        return sec or None
    except OSError:
        return None


def _ensure_machine_secret(db_path: str) -> str:
    sec = _load_machine_secret(db_path)
    if sec:
        _maybe_migrate_to_keyring(db_path, sec)  # E5: file + keyring available -> move it
        return sec
    sec = secrets.token_hex(32)
    if _keyring_set(db_path, sec):
        return sec  # E5: keyring-only — no plaintext file is ever created
    p = _machine_key_path(db_path)
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(sec)
    os.chmod(str(p), 0o600)  # explicit: never trust umask/env to keep the key private
    try:
        return _machine_key_path(db_path).read_text().strip() or secrets.token_hex(32)
    except OSError:
        return secrets.token_hex(32)


def _vault_key(db_path: str) -> bytes:
    k = _VAULT_CACHE.get(db_path)
    if k is None:
        sec = _load_machine_secret(db_path) or ""
        k = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                 info=b"lethean-credential-vault-v1").derive(sec.encode())
        _VAULT_CACHE[db_path] = k
    return k


def _vault_enc(text: str, db_path: str) -> str:
    nonce = os.urandom(12)
    ct = AESGCM(_vault_key(db_path)).encrypt(nonce, text.encode(), None)
    return _VAULT_MAGIC + base64.b64encode(nonce + ct).decode()


def vault_key_for(db_path: str) -> bytes:
    """E7: raw credential-vault key bytes, for export wrapping only.

    The export ships vault-encrypted credential blobs (never plaintext) plus
    this key wrapped for the destination machine. In-memory use only — callers
    must not persist it except through profile_export's documented wrapping.
    """
    return _vault_key(str(db_path))


def _vault_try_dec(blob: str, db_path: str) -> str | None:
    """Decrypt a VLT1 blob; None when it belongs to a DIFFERENT machine key
    (foreign import) — callers treat that as absent data, never a crash."""
    if not blob.startswith(_VAULT_MAGIC):
        return blob
    try:
        raw = base64.b64decode(blob[len(_VAULT_MAGIC):])
        return AESGCM(_vault_key(db_path)).decrypt(raw[:12], raw[12:], None).decode()
    except Exception:
        return None


def _wrap_enc(secret: str, wk: bytes) -> str:
    """S8b: wrap the machine secret under the passphrase-derived key."""
    nonce = os.urandom(12)
    ct = AESGCM(wk).encrypt(nonce, secret.encode(), None)
    return _WRAP_MAGIC + base64.b64encode(nonce + ct).decode()


def _wrap_dec(blob: str | None, wk: bytes) -> str | None:
    """Unwrap a VPK1 blob; None when foreign/corrupt/malformed (never raises)."""
    if not blob or not blob.startswith(_WRAP_MAGIC):
        return None
    try:
        raw = base64.b64decode(blob[len(_WRAP_MAGIC):])
        return AESGCM(wk).decrypt(raw[:12], raw[12:], None).decode()
    except Exception:
        return None


def _persist_machine_secret(db_path: str, sec: str) -> None:
    """S8b+E5: make a recovered machine secret durable — OS keyring when one
    is available (no plaintext file created), else the 0600 file beside the
    DB. Never clobbers an existing file (it stays canonical)."""
    if _keyring_set(db_path, sec):
        return
    p = _machine_key_path(db_path)
    if p.exists():
        return
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(sec)
    os.chmod(str(p), 0o600)  # explicit: never trust umask/env to keep the key private


PROFILE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


class _SealedConn:
    """Connection wrapper: commits like sqlite3, then re-seals the DB file.

    Used only in encrypted mode. `with store._conn() as c` still hands back a
    real sqlite3.Connection; sealing happens on clean exit (writes only).

    P2: the underlying connection is now SHARED for the store's lifetime, so
    total_changes accumulates across calls — write detection must be a DELTA
    (snapshot at enter, compare at exit). The old `total_changes > 0` test was
    only correct because connections were per-call; on a shared connection it
    would be true forever after the first write and tick the seal counter on
    plain reads too.
    """

    def __init__(self, store: "Store", conn: sqlite3.Connection):
        self._store = store
        self._conn = conn
        self._changes_before = 0

    def __enter__(self) -> sqlite3.Connection:
        self._changes_before = self._conn.total_changes
        return self._conn

    def __exit__(self, exc_type, exc, tb):
        try:
            self._conn.__exit__(exc_type, exc, tb)  # commit / rollback
        finally:
            if exc_type is None and self._conn.total_changes - self._changes_before > 0:
                # S8/P1: deferred sealing — re-seal every _SEAL_EVERY commits
                # (and always on lock()/shutdown) instead of re-encrypting the
                # whole file per commit. A crash between seals loses NOTHING:
                # startup reconciliation prefers the newer .live.db (see __init__).
                self._store._seals_pending += 1
                if self._store._seals_pending >= self._store._SEAL_EVERY:
                    self._store._seals_pending = 0
                    self._store._seal_now()  # lock already held by the caller


class Store:
    _SEAL_EVERY = 64  # S8: commits between deferred re-seals (P1-aware)

    def __init__(self, db_path: str):
        self.db_path = str(db_path)
        # S6: remove plaintext .live.db.prev leftovers kept by pre-S6 builds
        _sweep_legacy_prev(self.db_path)
        self._lock = threading.Lock()
        self.crypto: pqcrypto.SealedState | None = None  # set while unlocked
        self._live_path = str(Path(self.db_path).parent / ".live.db")
        self._machine_secret: str | None = None  # S8 Tier 1 key material (in memory only)
        # B18: which seal protects the file AT REST — 'machine' (Tier 1),
        # 'passphrase' (Tier 2) or None (plain / not yet known). Tracked in
        # memory at seal/unlock transitions; deliberately NEVER derived by
        # trial-unsealing (PBKDF2 1M rounds would make /api/dbcrypto/status slow).
        self._tier: str | None = None
        # S8b: passphrase-derived key wrapping the in-DB recovery copy of the
        # machine secret (VPK1 row). Set on every passphrase event (unlock /
        # enable / change), cleared on lock(). Derivation costs one PBKDF2
        # pass per unlock — deliberate: the recovery copy must never go stale
        # silently, and an imported foreign copy must be replaced on import.
        self._wrap_key: bytes | None = None
        self._seals_pending = 0  # S8: deferred re-seal counter (P1-aware; seal on lock/close/threshold)
        # P2: the one shared SQLite connection (lazily opened by _shared_conn;
        # closed whenever the live file is replaced/removed — see _close_shared_conn)
        self._conn_shared: sqlite3.Connection | None = None
        if pqcrypto.is_sealed_file(self.db_path):
            # S8: sealed under the LOCAL machine key? auto-unlock — Tier 1 needs
            # no user action. Otherwise (Tier 2 passphrase / missing key file)
            # keep the legacy locked flow; unlock() materializes the live copy.
            sec = _load_machine_secret(self.db_path)
            if sec is None:
                return
            _maybe_migrate_to_keyring(self.db_path, sec)  # E5: existing file secret -> keyring when available
            try:
                plain, state = pqcrypto.unseal(open(self.db_path, "rb").read(), sec)
            except Exception:
                return  # sealed under a user passphrase (Tier 2) — locked until unlock()
            self._machine_secret = sec
            self._tier = 'machine'  # B18: Tier-1 auto-unlock (also covers crash-reconcile path)
            # S8 crash reconciliation: if a .live.db work copy exists and differs
            # from the sealed payload, a previous session died between deferred
            # seals — the LIVE copy is newer and wins (no committed write lost);
            # re-seal it immediately so the file at rest is consistent again.
            live = Path(self._live_path)
            if live.exists():
                try:
                    newer = live.read_bytes() != plain
                except OSError:
                    newer = False
                if newer:
                    self.crypto = state
                    self._seal_now()
                    return self._finish_unlock(state)
            self._write_live(plain)
            self._finish_unlock(state)
            return
        # plain DB: migrate, vault-wrap credential rows, then activate Tier 1.
        self._machine_secret = _ensure_machine_secret(self.db_path)
        with self._lock, self._conn() as c:
            c.executescript(SCHEMA)
            self._migrate(c)
            self._migrate_vault(c)
        state = pqcrypto.new_state(self._machine_secret)
        raw = open(self.db_path, "rb").read()
        self._close_shared_conn()  # P2: db_path is renamed to the work copy below
        os.replace(self.db_path, self._live_path)  # plain DB becomes the work copy
        blob = pqcrypto.seal(raw, state)
        tmp = self.db_path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.db_path)
        self.crypto = state
        self._tier = 'machine'  # B18: fresh plain DB activated under Tier 1

    def _migrate(self, c: sqlite3.Connection):
        """Bring pre-profile databases forward (in place, idempotent).

        Old config table was keyed by platform alone; jobs/history/runs had no
        account/profile column. Everything old belongs to 'default'.
        """
        cols = {r[1] for r in c.execute("PRAGMA table_info(config)")}
        if "profile" not in cols:  # rebuild with composite PK (ALTER can't change PKs)
            c.execute("CREATE TABLE config_new("
                      "platform TEXT NOT NULL, profile TEXT NOT NULL DEFAULT 'default',"
                      "data TEXT NOT NULL, PRIMARY KEY(platform, profile))")
            c.execute("INSERT INTO config_new SELECT platform, 'default', data FROM config")
            c.execute("DROP TABLE config")
            c.execute("ALTER TABLE config_new RENAME TO config")
        for table, col in (("jobs", "account"), ("history", "account"), ("runs", "profile")):
            have = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
            if col not in have:
                c.execute(f"ALTER TABLE {table} ADD COLUMN {col} TEXT NOT NULL DEFAULT 'default'")
        # net_devices: label/note were added after the first release
        for col in ("label", "note"):
            have = {r[1] for r in c.execute("PRAGMA table_info(net_devices)")}
            if col not in have:
                c.execute(f"ALTER TABLE net_devices ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
        # runs: old PK was (platform, rule_key); rebuild so profiles don't share cadence rows
        pk = [r[1] for r in c.execute("PRAGMA table_info(runs)") if r[5] > 0]
        if "profile" not in pk:
            c.execute("CREATE TABLE runs_new("
                      "platform TEXT NOT NULL, profile TEXT NOT NULL DEFAULT 'default',"
                      "rule_key TEXT NOT NULL DEFAULT 'disappearing', last_run_at TEXT,"
                      "last_job_id INTEGER, PRIMARY KEY(platform, profile, rule_key))")
            c.execute("INSERT INTO runs_new SELECT platform, COALESCE(profile,'default'), rule_key,"
                      "last_run_at, last_job_id FROM runs")
            c.execute("DROP TABLE runs")
            c.execute("ALTER TABLE runs_new RENAME TO runs")
        # items: pre-edit schema only allowed PRESENT/DELETED — rebuild to accept EDITED
        row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='items'").fetchone()
        if row and "'EDITED'" not in (row[0] or ""):
            old_cols = {r[1] for r in c.execute("PRAGMA table_info(items)")}
            acct = "account" if "account" in old_cols else "'default'"
            c.execute("CREATE TABLE items_new("
                      "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                      "platform TEXT NOT NULL, account TEXT NOT NULL DEFAULT 'default',"
                      "kind TEXT NOT NULL, remote_id TEXT NOT NULL,"
                      "text TEXT NOT NULL DEFAULT '', created_at TEXT, url TEXT NOT NULL DEFAULT '',"
                      "extra_json TEXT NOT NULL DEFAULT '{}',"
                      "status TEXT NOT NULL DEFAULT 'PRESENT' CHECK(status IN ('PRESENT','DELETED','EDITED')),"
                      "first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,"
                      "UNIQUE(platform, account, kind, remote_id))")
            c.execute(f"INSERT INTO items_new SELECT id, platform, {acct}, kind, remote_id,"
                      " text, created_at, url, extra_json, status, first_seen, last_seen FROM items")
            c.execute("DROP TABLE items")
            c.execute("ALTER TABLE items_new RENAME TO items")
            c.execute("CREATE INDEX IF NOT EXISTS idx_items_platform_status ON items(platform, status, created_at)")
        # B2 repair: early builds appended the literal two-character sequence
        # backslash+n to jobs.log instead of real newlines. Fix legacy rows once
        # (idempotent — rows without the sequence are skipped by the WHERE).
        c.execute("UPDATE jobs SET log=ltrim(replace(log, '\\n', char(10)), char(10))"
                  " WHERE instr(log, '\\n') > 0")
        # B4: footprint gains a per-profile column; UNIQUE becomes
        # (profile, source, url). ALTER can't change constraints — rebuild the
        # table; legacy rows land on 'default', then a one-shot attribution
        # pass moves each to the profile whose identity UNIQUELY owns its query
        # value (ambiguous or unknown rows stay on 'default').
        cols = {r[1] for r in c.execute("PRAGMA table_info(footprint)")}
        if "profile" not in cols:
            c.execute("CREATE TABLE footprint_new("
                      "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                      "profile TEXT NOT NULL DEFAULT 'default',"
                      "source TEXT NOT NULL, query TEXT NOT NULL, url TEXT NOT NULL,"
                      "title TEXT NOT NULL DEFAULT '', snippet TEXT NOT NULL DEFAULT '',"
                      "domain TEXT NOT NULL DEFAULT '',"
                      "status TEXT NOT NULL DEFAULT 'present' CHECK(status IN ('present','removed')),"
                      "found_at TEXT NOT NULL, last_seen TEXT NOT NULL,"
                      "UNIQUE(profile, source, url))")
            c.execute("INSERT INTO footprint_new(id, profile, source, query, url, title, snippet,"
                      " domain, status, found_at, last_seen)"
                      " SELECT id, 'default', source, query, url, title, snippet, domain,"
                      " status, found_at, last_seen FROM footprint")
            c.execute("DROP TABLE footprint")
            c.execute("ALTER TABLE footprint_new RENAME TO footprint")
            c.execute("CREATE INDEX IF NOT EXISTS idx_footprint_status ON footprint(status, source)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_footprint_profile ON footprint(profile, status)")
        # One-shot attribution (idempotent via the __meta flag). Only rows still
        # on 'default' are considered, and the flag stops repeats — later scans
        # of the 'default' profile are never re-attributed away to someone else.
        row = c.execute("SELECT data FROM config WHERE platform='__meta' AND profile='default'").fetchone()
        raw = row["data"] if row else ""
        if raw.startswith(_VAULT_MAGIC):  # wrapped by _migrate_vault on a previous open
            raw = _vault_try_dec(raw, self.db_path) or ""
        try:
            meta = json.loads(raw) if raw else {}
        except (ValueError, TypeError):
            meta = {}
        if not meta.get("footprint_profile_v1"):
            owners: dict[str, set[str]] = {}
            for r in c.execute("SELECT profile, data FROM config WHERE platform='__identity'").fetchall():
                data = r["data"]
                if data.startswith(_VAULT_MAGIC):
                    data = _vault_try_dec(data, self.db_path)
                    if data is None:
                        continue  # foreign machine key — stay conservative, don't guess
                try:
                    ident = json.loads(data)
                except (ValueError, TypeError):
                    continue
                for v in identity_queries(ident):
                    if len(v) >= 2:
                        owners.setdefault(v, set()).add(r["profile"])
            for v, profs in owners.items():
                if len(profs) == 1:
                    c.execute("UPDATE footprint SET profile=? WHERE profile='default' AND query=?",
                              (next(iter(profs)), v))
            meta["footprint_profile_v1"] = 1
            c.execute("INSERT OR REPLACE INTO config(platform, profile, data)"
                      " VALUES('__meta','default',?)", (json.dumps(meta),))
        # Seed the default profile — ONCE, ever, tracked by the __meta flag
        # seeded_default_v1. v0.4.41 (hard-gate): INSERT OR IGNORE re-seeded
        # 'default' on every open, so the first-run wizard's final step
        # (deleting the empty seeded default) would have been undone on the
        # next start — and an all-deleted profile list must stay empty too.
        row = c.execute("SELECT data FROM config WHERE platform='__meta' AND profile='default'").fetchone()
        raw = row["data"] if row else ""
        if raw.startswith(_VAULT_MAGIC):  # wrapped by _migrate_vault on a previous open
            raw = _vault_try_dec(raw, self.db_path) or ""
        try:
            meta = json.loads(raw) if raw else {}
        except (ValueError, TypeError):
            meta = {}
        if not meta.get("seeded_default_v1"):
            if not c.execute("SELECT 1 FROM profiles LIMIT 1").fetchone():
                c.execute("INSERT INTO profiles(name, label, created_at) VALUES('default', 'Default', ?)", (_now(),))
            meta["seeded_default_v1"] = 1
            c.execute("INSERT OR REPLACE INTO config(platform, profile, data)"
                      " VALUES('__meta','default',?)", (json.dumps(meta),))

    def _migrate_vault(self, c: sqlite3.Connection):
        """S8: encrypt any plaintext config blob in place (idempotent via marker)."""
        for r in c.execute("SELECT platform, profile, data FROM config").fetchall():
            if r["platform"] == _WRAP_PLATFORM or r["data"].startswith(_WRAP_MAGIC):
                continue  # S8b: the recovery copy must stay readable WITHOUT the vault key
            if not r["data"].startswith(_VAULT_MAGIC):
                c.execute("UPDATE config SET data=? WHERE platform=? AND profile=?",
                          (_vault_enc(r["data"], self.db_path), r["platform"], r["profile"]))

    # -- state ----------------------------------------------------------------
    @property
    def live_db_path(self) -> str:
        """The actual SQLite file right now (sealed mode: the hidden work copy)."""
        return self._live_path if self.crypto is not None else self.db_path

    def crypto_enabled(self) -> bool:
        """True when the DB file on disk is sealed (survives lock/unlock)."""
        return self.crypto is not None or pqcrypto.is_sealed_file(self.db_path)

    def crypto_tier(self) -> str | None:
        """B18: 'machine' (Tier 1), 'passphrase' (Tier 2) or None (plain DB,
        or sealed-and-locked without a transition seen yet — e.g. a fresh
        start on a user-passphrase DB: unknown until unlocked). Describes the
        seal of the file at rest; kept across lock() because the last seal
        used the state this tier refers to."""
        if self.crypto is None and not pqcrypto.is_sealed_file(self.db_path):
            return None
        return self._tier

    def is_unlocked(self) -> bool:
        return self.crypto is not None

    # -- E8: first-run setup flag (stored in the shared __meta blob) ----------
    def get_meta(self) -> dict:
        """The __meta JSON blob (vault-aware). Never raises: a missing,
        corrupt or foreign-key blob yields {} so callers always get a dict.
        When the DB is sealed-and-locked the read is refused -> {} as well;
        server routes only run unlocked (db_lock_guard 423s otherwise)."""
        try:
            with self._conn() as c:
                row = c.execute("SELECT data FROM config WHERE platform='__meta'"
                                " AND profile='default'").fetchone()
        except (RuntimeError, sqlite3.Error):
            return {}
        raw = row["data"] if row else ""
        if not raw:
            return {}
        dec = _vault_try_dec(raw, self.db_path)
        if dec is None:
            return {}  # foreign machine key — treat as absent, never crash
        try:
            m = json.loads(dec)
        except (ValueError, TypeError):
            return {}
        return m if isinstance(m, dict) else {}

    def mark_setup_complete(self, choice: str) -> dict:
        """E8: record that the first-run encryption prompt was answered —
        exactly once, ever (D4-1). choice: 'enabled' | 'skipped'. The blob is
        vault-wrapped when the vault key is available; the plaintext fallback
        is wrapped by _migrate_vault on the next open (idempotent)."""
        meta = self.get_meta()
        meta["setup_complete_v1"] = 1
        meta["setup_choice"] = choice
        meta["setup_at"] = _now()
        blob = json.dumps(meta, sort_keys=True)
        try:
            blob = _vault_enc(blob, self.db_path)
        except Exception:  # noqa: BLE001 — vault unavailable; _migrate_vault wraps later
            pass
        with self._conn() as c:
            c.execute("INSERT OR REPLACE INTO config(platform, profile, data)"
                      " VALUES('__meta','default',?)", (blob,))
        return meta

    # -- S8b: passphrase-wrapped machine-secret recovery copy (VPK1 row) -------
    def _read_wrap_row(self) -> str | None:
        """Raw VPK1 blob from the config table, or None. Caller holds the lock."""
        try:
            with self._conn() as c:
                r = c.execute("SELECT data FROM config WHERE platform=? AND profile='default'",
                              (_WRAP_PLATFORM,)).fetchone()
                return r["data"] if r else None
        except (RuntimeError, sqlite3.Error):
            return None

    def _write_wrap_row(self, secret: str | None):
        """(Re)wrap the machine secret under this session's passphrase key and
        store it. No-op without a wrap key or without a secret to wrap.
        Caller holds the lock."""
        if self._wrap_key is None or not secret:
            return
        with self._conn() as c:
            c.execute("INSERT OR REPLACE INTO config(platform, profile, data)"
                      " VALUES(?, 'default', ?)", (_WRAP_PLATFORM, _wrap_enc(secret, self._wrap_key)))

    def _drop_wrap_row(self):
        """Remove the recovery copy (passphrase removal / foreign import).
        Caller holds the lock."""
        try:
            with self._conn() as c:
                c.execute("DELETE FROM config WHERE platform=?", (_WRAP_PLATFORM,))
        except (RuntimeError, sqlite3.Error):
            pass

    def _reconcile_wrap_row(self):
        """S8b: make the recovery copy match reality. Caller holds the lock,
        DB unlocked, _wrap_key set. Cases:
          - machine secret MISSING (key file lost / keyring emptied) and the
            copy unwraps -> ADOPT it, re-persist it, refresh the vault cache;
          - secret present but copy missing/foreign/stale -> re-wrap it;
          - copy already matches the secret -> nothing (steady state, no write).
        A missing secret with no unwrappable copy is left alone: there is
        nothing on this machine to back up until a secret exists again."""
        sec = self._machine_secret or _load_machine_secret(self.db_path)
        unwrapped = _wrap_dec(self._read_wrap_row(), self._wrap_key) if self._wrap_key else None
        if unwrapped and not sec:
            self._machine_secret = unwrapped
            _persist_machine_secret(self.db_path, unwrapped)
            _VAULT_CACHE.pop(self.db_path, None)  # vault key must re-derive from the restored secret
            sec = unwrapped
        if sec and unwrapped != sec:
            self._write_wrap_row(sec)

    def _conn(self):
        if self.crypto is None and pqcrypto.is_sealed_file(self.db_path):
            raise RuntimeError("database is locked — call store.unlock() first")
        conn = self._shared_conn()
        if self.crypto is None:
            return conn
        return _SealedConn(self, conn)

    # -- P2: one shared SQLite connection for the store's lifetime ------------
    def _shared_conn(self) -> sqlite3.Connection:
        """The single connection every store call uses (opened lazily).

        P2: before, EVERY store method opened a fresh sqlite3 connection and
        relied on CPython refcount GC to close it — churn on every call and
        correctness that depended on GC semantics. All store calls hold
        self._lock (the `with self._lock, self._conn() as c:` pattern), so one
        connection is fully serialized; check_same_thread=False already covers
        the job/scheduler threads.

        The connection must NOT outlive the file it points at: every place
        that replaces or removes the live DB (init's Tier-1 activation, lock,
        unlock, enable, disable, swap_in_new_db, /api/nuke) calls
        _close_shared_conn() first; the next _conn() reopens lazily against
        the current live_db_path.
        """
        conn = self._conn_shared
        if conn is None:
            conn = sqlite3.connect(self.live_db_path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            self._conn_shared = conn
        return conn

    def _close_shared_conn(self):
        """Close the shared connection if open; the next _conn() reopens.
        Caller must hold self._lock (no store call may be mid-use)."""
        conn = self._conn_shared
        if conn is not None:
            self._conn_shared = None
            conn.close()

    # -- post-quantum encryption at rest --------------------------------------
    def _seal_now(self):
        """Re-seal the live work file to db_path. Caller holds self._lock."""
        raw = open(self._live_path, "rb").read()
        blob = pqcrypto.seal(raw, self.crypto)
        tmp = self.db_path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.db_path)

    def _write_live(self, plain: bytes):
        tmp = self._live_path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(plain)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self._live_path)

    def _finish_unlock(self, state: pqcrypto.SealedState):
        """Schema-migrate the live copy and go unlocked. Caller holds lock."""
        self.crypto = state  # first — so _conn() targets the live work copy
        with self._conn() as c:
            c.executescript(SCHEMA)
            self._migrate(c)

    def unlock(self, passphrase: str) -> dict:
        """Decrypt the sealed file into the hidden work copy and open it.

        Returns {"stale_live": bool} — True when a leftover unsealed work copy
        (a session that died between commit and re-seal) was found on disk. The
        sealed state wins and the stale copy is *securely wiped* (S6): plaintext
        work copies must not linger on disk. Writes it held beyond the last seal
        are lost — the same loss a crash already implies — but no plaintext
        residue is kept.
        """
        with self._lock:
            if not pqcrypto.is_sealed_file(self.db_path):
                raise ValueError("database is not encrypted")
            self._close_shared_conn()  # P2: the live copy is wiped/replaced below
            blob = open(self.db_path, "rb").read()
            plain, state = pqcrypto.unseal(blob, passphrase)
            stale = False
            live = Path(self._live_path)
            if live.exists():
                try:
                    stale = live.read_bytes() != plain
                except OSError:
                    stale = True  # unreadable leftover — treat as foreign, wipe it
                if stale:
                    # S6: securely wipe instead of preserving as .live.db.prev —
                    # the sealed file wins; plaintext residue must not linger.
                    for suffix in ("", "-wal", "-shm"):
                        _secure_wipe(self._live_path + suffix)
            self._write_live(plain)
            self._finish_unlock(state)
            self._tier = 'passphrase'  # B18: unlocked with the user's passphrase
            # S8b: reconcile the recovery copy — adopt it when the machine
            # secret is missing (the key-file-loss path), re-wrap when
            # missing/foreign/stale, leave untouched when it already matches.
            self._wrap_key = pqcrypto.wrap_key(passphrase, state)
            self._reconcile_wrap_row()
            return {"stale_live": stale}

    def lock(self):
        """Seal the live copy back to disk and drop the key from memory."""
        with self._lock:
            if self.crypto is None:
                raise ValueError("database is not unlocked")
            self._seal_now()  # S8: always flush deferred seals before locking
            # Audit F-016 (round B): securely wipe the plaintext live copy after sealing
            if self._live_path:
                import os; _secure_wipe(self._live_path) if os.path.exists(self._live_path) else None
            self._close_shared_conn()  # P2: the work copy is unlinked below
            Path(self._live_path).unlink(missing_ok=True)
            for sc in (self._live_path + s for s in ("-wal", "-shm")):
                Path(sc).unlink(missing_ok=True)
            self.crypto = None
            self._wrap_key = None  # S8b: session key material dropped — the VPK1 row stays for next unlock

    def enable(self, passphrase: str):
        """Turn on encryption for a plain database (ends unlocked)."""
        with self._lock:
            if pqcrypto.is_sealed_file(self.db_path):
                raise ValueError("database is already encrypted")
            self._close_shared_conn()  # P2: db_path is renamed to the work copy below
            raw = open(self.db_path, "rb").read()
            state = pqcrypto.new_state(passphrase)
            os.replace(self.db_path, self._live_path)  # plain DB becomes the work copy
            blob = pqcrypto.seal(raw, state)
            tmp = self.db_path + ".tmp"
            with open(tmp, "wb") as f:
                f.write(blob)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.db_path)
            self.crypto = state
            self._tier = 'passphrase'  # B18
            # S8b: Tier 2 exists from here — create the recovery copy so the
            # passphrase backs up the machine secret from day one.
            self._wrap_key = pqcrypto.wrap_key(passphrase, state)
            self._write_wrap_row(self._machine_secret or _load_machine_secret(self.db_path))

    def disable(self):
        """Turn user-passphrase encryption off. With an S8 machine key present
        this re-seals under Tier 1 and STAYS unlocked; only a missing key file
        falls back to legacy plain mode. Must be unlocked."""
        with self._lock:
            if self.crypto is None or not pqcrypto.is_sealed_file(self.db_path):
                raise ValueError("database is not encrypted")
            self._close_shared_conn()  # P2: the plain fallback unlinks the work copy
            # S8b: the passphrase layer is going away — drop its wrapped copy of
            # the machine secret FIRST, so neither re-seal branch can carry it.
            self._drop_wrap_row()
            self._wrap_key = None
            raw = open(self._live_path, "rb").read()
            sec = self._machine_secret or _load_machine_secret(self.db_path)
            tmp = self.db_path + ".tmp"
            if sec:
                # S8: re-seal under the machine key and STAY unlocked (Tier 1).
                # The DB is never left plaintext while a machine key exists.
                state = pqcrypto.new_state(sec)
                blob = pqcrypto.seal(raw, state)
                with open(tmp, "wb") as f:
                    f.write(blob)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, self.db_path)
                # NOTE: .live.db is KEPT — the store stays unlocked (Tier 1) and
                # needs its work copy; deleting it here broke change_passphrase.
                self._machine_secret = sec
                self.crypto = state
                self._tier = 'machine'  # B18: downgraded to Tier 1, still sealed
                return
            with open(tmp, "wb") as f:
                f.write(raw)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.db_path)
            Path(self._live_path).unlink(missing_ok=True)
            for sc in (self._live_path + s for s in ("-wal", "-shm")):
                Path(sc).unlink(missing_ok=True)
            self.crypto = None
            self._tier = None  # B18: legacy path — truly plain now (no machine key)

    def change_passphrase(self, new_passphrase: str):
        """Re-seal under a fresh passphrase (must be unlocked)."""
        with self._lock:
            if self.crypto is None:
                raise ValueError("database is not unlocked")
            state = pqcrypto.new_state(new_passphrase)
            self.crypto = state
            self._tier = 'passphrase'  # B18
            self._seal_now()  # re-encrypts payload AND writes the new envelope
            # S8b: the old wrap dies with the old salt — re-wrap under the new key.
            self._wrap_key = pqcrypto.wrap_key(new_passphrase, state)
            self._write_wrap_row(self._machine_secret or _load_machine_secret(self.db_path))

    def enable_or_upgrade(self, passphrase: str):
        """S8: first-time enable on a plain DB, or upgrade Tier 1 → Tier 2
        (re-seal under the user passphrase while unlocked)."""
        if pqcrypto.is_sealed_file(self.db_path):
            if self.crypto is None:
                raise ValueError("database is locked — unlock first")
            return self.change_passphrase(passphrase)
        return self.enable(passphrase)

    def swap_in_new_db(self, new_db: Path):
        """Atomically replace the live database (import / nuke).
        Caller must already hold self._lock."""
        if self.crypto is None and pqcrypto.is_sealed_file(self.db_path):
            raise ValueError("database is locked — unlock first")
        self._close_shared_conn()  # P2: the live file is replaced below
        target = Path(self.live_db_path)
        for sc in (target.parent / (target.name + s) for s in ("-wal", "-shm")):
            sc.unlink(missing_ok=True)
        pre = target.parent / (target.name + ".pre-import")
        pre.unlink(missing_ok=True)
        os.replace(target, pre)
        shutil.move(str(new_db), str(target))
        with self._conn() as c:  # forward-migrate old exports (commits on exit)
            c.executescript(SCHEMA)
            self._migrate(c)
            # B22 (v0.4.43): machine-local settings must NOT ride along in a
            # restore. Consent (__privacy), the UA identity (__netid) and the
            # auto-run preference (__autostart) are about THIS machine — the
            # promise the Settings pages make ("never carried by backups") is
            # only true if the import strips them: a restore lands un-consented
            # and re-picks its identity, same as a fresh install. __meta is
            # deliberately KEPT: the seeded_default_v1 flag is load-bearing for
            # the never-resurrect contract (an imported DB whose 'default' was
            # deleted must not re-seed it on next start) and the setup flags
            # are bookkeeping, not machine state. Keep this tuple in sync with
            # the machine-local keys in server.py (PRIV_KEY / NETID_KEY /
            # AUTOSTART_KEY).
            c.execute("DELETE FROM config WHERE platform IN (?,?,?,?)",
                      ("__privacy", "__netid", "__autostart", "__backup"))
            self._migrate_vault(c)  # S8: wrap imported plaintext config rows
            # S8b: an imported database may carry ANOTHER machine's recovery
            # copy (or none) — drop it, then re-wrap the local secret with this
            # session's key so the copy always describes THIS machine.
            c.execute("DELETE FROM config WHERE platform=?", (_WRAP_PLATFORM,))
            if self._wrap_key is not None:
                sec = self._machine_secret or _load_machine_secret(self.db_path)
                if sec:
                    c.execute("INSERT OR REPLACE INTO config(platform, profile, data)"
                              " VALUES(?, 'default', ?)",
                              (_WRAP_PLATFORM, _wrap_enc(sec, self._wrap_key)))
        pre.unlink(missing_ok=True)  # drop the one-generation safety copy
        if self.crypto is not None:
            self._seal_now()

    # -- profiles -------------------------------------------------------------
    def list_profiles(self) -> list[dict]:
        with self._lock, self._conn() as c:
            rows = c.execute("SELECT * FROM profiles ORDER BY created_at, name").fetchall()
        return [dict(r) for r in rows]

    def create_profile(self, name: str, label: str = "") -> dict:
        name = (name or "").strip().lower()
        if not PROFILE_RE.match(name):
            raise ValueError("profile name: lowercase letters/digits/-/_ , max 32 chars")
        with self._lock, self._conn() as c:
            if c.execute("SELECT 1 FROM profiles WHERE name=?", (name,)).fetchone():
                raise ValueError(f"profile {name!r} exists")
            c.execute("INSERT INTO profiles(name, label, created_at) VALUES(?,?,?)", (name, label or name.title(), _now()))
        return self.get_profile(name)

    def get_profile(self, name: str) -> dict | None:
        with self._lock, self._conn() as c:
            row = c.execute("SELECT * FROM profiles WHERE name=?", (name,)).fetchone()
        return dict(row) if row else None

    def pristine(self) -> bool:
        """True when this database has NEVER been used: the only profile is the
        seeded 'default' and there are no user rows anywhere. The hard-gate
        middleware (server.py) keys on this.

        Why this exact shape (owner decisions, 2026-12-22):
          * an install with ANY data under 'default' — every existing user —
            is never gated (the gate is for fresh databases only);
          * internal bookkeeping rows (config platforms starting '__': __meta,
            __vaultkey, …) never lift the gate, so answering the encryption
            prompt first does not skip the wizard;
          * the gate lives in the API layer only — migrations, restore and the
            CLI keep working against a pristine database.
        """
        with self._lock, self._conn() as c:
            names = {r[0] for r in c.execute("SELECT name FROM profiles").fetchall()}
            if names - {"default"}:
                return False
            for tbl in ("items", "history", "jobs", "runs", "brokers",
                        "footprint", "net_devices"):
                if c.execute(f"SELECT 1 FROM {tbl} LIMIT 1").fetchone():
                    return False
            row = c.execute("SELECT 1 FROM config "
                            "WHERE platform NOT LIKE '\\_\\_%' ESCAPE '\\' LIMIT 1").fetchone()
            return row is None

    def rename_profile(self, name: str, label: str) -> dict:
        with self._lock, self._conn() as c:
            n = c.execute("UPDATE profiles SET label=? WHERE name=?", (label or name.title(), name)).rowcount
        if not n:
            raise ValueError(f"no such profile {name!r}")
        return self.get_profile(name)

    def delete_profile(self, name: str, footprint_queries: list[str] | set[str] | None = None) -> dict:
        """B3 FULL DELETE (decision D2): remove a profile and EVERYTHING stored
        under it — config (logins/identity/automations), items, jobs, history,
        runs AND the profiles row. Nothing profile-related remains in the DB;
        the on-disk half (archive bundles + media) is purged by the caller via
        profile_export.purge_profile_files() with this profile's job ids, which
        must be collected BEFORE this runs (the jobs rows go away here).

        `footprint_queries` (B4): rows are now attributed exactly by the
        footprint.profile column; the query-value match (email/phone/name/
        handles — what scan_identity searches) remains as a sweep for LEGACY
        rows still filed under 'default' (scanned before attribution existed,
        or owned by two profiles at once) so a full delete truly leaves
        nothing behind. Values shorter than 2 chars are ignored (noise).

        The last remaining profile is protected (the app always needs one).
        Returns per-table deletion counts."""
        with self._lock, self._conn() as c:
            left = c.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]
            if left <= 1:
                raise ValueError("the last remaining profile can't be deleted")
            if not c.execute("SELECT 1 FROM profiles WHERE name=?", (name,)).fetchone():
                raise ValueError(f"no such profile {name!r}")
            counts: dict[str, int] = {}
            for table, col in (("config", "profile"), ("items", "account"),
                               ("jobs", "account"), ("history", "account"),
                               ("runs", "profile")):
                counts[table] = c.execute(f"DELETE FROM {table} WHERE {col}=?", (name,)).rowcount
            counts["footprint"] = 0
            qs = sorted({str(q).strip() for q in (footprint_queries or ()) if len(str(q).strip()) >= 2})
            if qs:
                qm = ",".join("?" * len(qs))
                # B4: exact by profile, plus the UNATTRIBUTED legacy band only
                # (rows still filed on 'default'). Other profiles' attributed
                # rows are never touched — a shared identity value (family
                # email) must not let deleting X wipe Y's rows.
                counts["footprint"] = c.execute(
                    f"DELETE FROM footprint WHERE profile=? OR (profile='default' AND query IN ({qm}))",
                    [name, *qs]).rowcount
            else:
                counts["footprint"] = c.execute(
                    "DELETE FROM footprint WHERE profile=?", (name,)).rowcount
            counts["profiles"] = c.execute("DELETE FROM profiles WHERE name=?", (name,)).rowcount
        return counts

    # -- config --------------------------------------------------------------
    def get_config(self, platform: str, profile: str = "default") -> dict | None:
        with self._lock, self._conn() as c:
            row = c.execute("SELECT data FROM config WHERE platform=? AND profile=?", (platform, profile)).fetchone()
        if not row:
            return None
        data = row["data"]
        if data.startswith(_VAULT_MAGIC):  # S8 vault: decrypt credential blob
            data = _vault_try_dec(data, self.db_path)
            if data is None:
                return None  # foreign machine key — treat as absent, never crash
        return json.loads(data)

    def set_config(self, platform: str, data: dict, profile: str = "default"):
        with self._lock, self._conn() as c:
            c.execute(
                "INSERT INTO config(platform, profile, data) VALUES(?, ?, ?)"
                "ON CONFLICT(platform, profile) DO UPDATE SET data=excluded.data",
                (platform, profile, _vault_enc(json.dumps(data), self.db_path)),
            )

    def delete_config(self, platform: str, profile: str = "default"):
        with self._lock, self._conn() as c:
            c.execute("DELETE FROM config WHERE platform=? AND profile=?", (platform, profile))

    # -- items ---------------------------------------------------------------
    def upsert_items(self, platform: str, account: str, rows: list[dict]) -> int:
        """rows: [{kind, remote_id, text, created_at, url, extra}] — returns count."""
        if not rows:
            return 0
        now = _now()
        params = [(platform, account, r["kind"], str(r["remote_id"]),
                   (r.get("text") or "")[:2000], r.get("created_at"),
                   r.get("url", ""), json.dumps(r.get("extra") or {}), now, now)
                  for r in rows]
        with self._lock, self._conn() as c:
            # P2: one executemany instead of one execute() per row — same SQL,
            # same per-row values (prepared once, bound in C).
            c.executemany(
                """
                INSERT INTO items(platform, account, kind, remote_id, text, created_at, url, extra_json, first_seen, last_seen)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(platform, account, kind, remote_id) DO UPDATE SET
                    last_seen=excluded.last_seen,
                    text=excluded.text,
                    url=excluded.url,
                    -- B9: refresh on re-scan — stale media URLs break reverse-image
                    -- search/archiving and stale created_at skews date filters.
                    -- Keep the stored extras when a connector re-sends an empty dict.
                    created_at=COALESCE(excluded.created_at, items.created_at),
                    extra_json=CASE WHEN excluded.extra_json NOT IN ('', '{}')
                                    THEN excluded.extra_json ELSE items.extra_json END
                """,
                params,
            )
        return len(rows)

    def query_items(self, platform: str, status: str | None = None, kind: str | None = None,
                    limit: int = 200, offset: int = 0, account: str = "default") -> list[dict]:
        sql = "SELECT * FROM items WHERE platform=? AND account=?"
        args: list = [platform, account]
        if status:
            sql += " AND status=?"
            args.append(status)
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        sql += " ORDER BY COALESCE(created_at, first_seen) DESC LIMIT ? OFFSET ?"
        args += [limit, offset]
        with self._lock, self._conn() as c:
            rows = c.execute(sql, args).fetchall()
        return [self._item_row(r) for r in rows]

    def query_image_items(self, account: str = "default", limit: int = 500) -> list[dict]:
        """Every stored item that carries at least one media URL, any status
        (present, removed or archived) — powers the Reverse Image Search page
        (v0.4.29). media_urls are lifted onto the row by _item_row()."""
        sql = ("SELECT * FROM items WHERE account=? "
               "AND extra_json LIKE '%\"media_urls\"%' "
               "ORDER BY COALESCE(created_at, first_seen) DESC LIMIT ?")
        with self._lock, self._conn() as c:
            rows = c.execute(sql, [account, max(0, min(limit, 1000))]).fetchall()
        return [self._item_row(r) for r in rows]

    def mark_items_deleted(self, platform: str, remote_ids: list[str], kind: str | None = None,
                           account: str = "default", status: str = "DELETED") -> int:
        if not remote_ids:
            return 0
        qmarks = ",".join("?" * len(remote_ids))
        sql = f"UPDATE items SET status=? WHERE platform=? AND account=? AND remote_id IN ({qmarks})"
        args: list = [status, platform, account, *remote_ids]
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        with self._lock, self._conn() as c:
            return c.execute(sql, args).rowcount

    def item_counts(self, platform: str, account: str = "default") -> dict:
        with self._lock, self._conn() as c:
            # P2: one conditional-aggregation query instead of four COUNT scans
            # (the pattern overall_counts already used) + the kind breakdown.
            r = c.execute(
                "SELECT COUNT(*) total,"
                " COALESCE(SUM(status='PRESENT'),0) present,"
                " COALESCE(SUM(status='DELETED'),0) deleted,"
                " COALESCE(SUM(status='EDITED'),0) edited"
                " FROM items WHERE platform=? AND account=?",
                (platform, account)).fetchone()
            by_kind: dict[str, int] = {}
            for row in c.execute("SELECT kind, COUNT(*) n FROM items WHERE platform=? AND account=? GROUP BY kind",
                                 (platform, account)):
                by_kind[row["kind"]] = row["n"]
        return {"total": r["total"], "present": r["present"], "deleted": r["deleted"],
                "edited": r["edited"], "by_kind": by_kind}

    def overall_counts(self) -> dict:
        """Item totals across every platform and profile — Home dashboard."""
        with self._lock, self._conn() as c:
            r = c.execute(
                "SELECT COUNT(*) total,"
                " COALESCE(SUM(status='PRESENT'),0) present,"
                " COALESCE(SUM(status='DELETED'),0) deleted,"
                " COALESCE(SUM(status='EDITED'),0) edited FROM items"
            ).fetchone()
        return {"total": r["total"], "present": r["present"], "deleted": r["deleted"], "edited": r["edited"]}

    def recent_items(self, limit: int = 12) -> list[dict]:
        """Newest stored items across platforms — the dashboard's 'recently found' feed."""
        with self._lock, self._conn() as c:
            rows = c.execute(
                "SELECT platform, account, kind, text, url, first_seen FROM items ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def latest_run(self, profile: str = "default") -> dict:
        with self._lock, self._conn() as c:
            r = c.execute("SELECT COUNT(*) n, MAX(last_run_at) last FROM runs WHERE profile=?", (profile,)).fetchone()
        return {"rules": r["n"], "last_run_at": r["last"]}

    @staticmethod
    def _item_row(r: sqlite3.Row) -> dict:
        d = dict(r)
        try:
            d["extra"] = json.loads(d.pop("extra_json") or "{}")
        except (ValueError, TypeError):
            d["extra"] = {}
        # lift media URLs to the top level — same shape as Item.to_dict(), so the UI
        # reads it.media_urls for both preview and stored items
        mu = d["extra"].get("media_urls")
        if isinstance(mu, list):
            urls = [u for u in mu if isinstance(u, str)]
            if urls:
                d["media_urls"] = urls
        return d

    # -- history -------------------------------------------------------------
    def add_history(self, platform: str, item, status: str, error: str = "", account: str = "default"):
        with self._lock, self._conn() as c:
            c.execute(
                "INSERT INTO history(platform, account, item_id, kind, text_snippet, created_at_platform, deleted_at, status, error)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (platform, account, item.id, item.kind, (item.text or "")[:200],
                 item.created_at.isoformat() if item.created_at else None, _now(), status, error),
            )

    def add_history_batch(self, platform: str, entries: list, account: str = "default"):
        """P1: batched add_history — one connection + one executemany for a
        whole platform batch instead of one commit per item. In sealed mode
        every write connection also ticks the deferred-seal counter, so this
        cuts full-file re-seals ~10x for the same work.

        entries: [(item, status, error), ...] — the same values add_history
        would write, in order. deleted_at is shared across the batch (one
        _now() call); row order within the batch is preserved (id order).
        """
        if not entries:
            return 0
        now = _now()
        rows = [(platform, account, it.id, it.kind, (it.text or "")[:200],
                 it.created_at.isoformat() if it.created_at else None, now, status, error)
                for it, status, error in entries]
        with self._lock, self._conn() as c:
            c.executemany(
                "INSERT INTO history(platform, account, item_id, kind, text_snippet, created_at_platform, deleted_at, status, error)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                rows,
            )
        return len(rows)

    def recent_history(self, limit: int = 50, account: str | None = None) -> list[dict]:
        sql = "SELECT * FROM history"
        args: list = []
        if account:
            sql += " WHERE account=?"
            args.append(account)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self._lock, self._conn() as c:
            rows = c.execute(sql, args).fetchall()
        return [dict(r) for r in rows]

    def deletions_by_day(self, days: int = 30, account: str | None = None) -> list[dict]:
        """Cleanups per day — deletions and edits both count."""
        sql = ("SELECT substr(deleted_at,1,10) day, COUNT(*) n FROM history"
               " WHERE status IN ('deleted','edited') AND deleted_at >= date('now', ?)")
        args: list = [f"-{int(days)} days"]
        if account:
            sql += " AND account=?"
            args.append(account)
        sql += " GROUP BY day ORDER BY day"
        with self._lock, self._conn() as c:
            rows = c.execute(sql, args).fetchall()
        return [dict(r) for r in rows]

    # -- jobs ------------------------------------------------------------------
    def create_job(self, platform: str, filter_dict: dict, account: str = "default",
                   state: str = "running") -> int:
        # P4: jobs start as 'queued' and flip to 'running' only when a worker
        # actually starts them — the UI state stays honest while the pool is busy.
        with self._lock, self._conn() as c:
            cur = c.execute(
                "INSERT INTO jobs(platform, account, filter_json, state, started_at)"
                " VALUES(?,?,?, ?, ?)",
                (platform, account, json.dumps(filter_dict or {}), state, _now()),
            )
            return int(cur.lastrowid)

    def update_job(self, job_id: int, **kw):
        allowed = {"state", "total", "done", "errors", "finished_at"}
        sets = {k: v for k, v in kw.items() if k in allowed}
        if not sets:
            return
        clause = ", ".join(f"{k}=?" for k in sets)
        with self._lock, self._conn() as c:
            c.execute(f"UPDATE jobs SET {clause} WHERE id=?", [*sets.values(), job_id])

    # B2: cap on the per-job log so a long-running job cannot grow the row
    # unboundedly; oldest lines are dropped first, newest (most diagnostic) kept.
    _MAX_JOB_LOG = 120_000

    @staticmethod
    def _append_job_log_row(c, job_id: int, line: str):
        """B2 log rules (real-newline join, CRLF normalization, oldest-dropped
        cap) applied on an OPEN connection — the caller holds the lock. A
        missing job id is a no-op (no phantom jobs)."""
        line = str(line).replace("\r\n", "\n").replace("\r", "\n")
        row = c.execute("SELECT log FROM jobs WHERE id=?", (job_id,)).fetchone()
        if row is None:
            return
        log = row["log"] or ""
        log = f"{log}\n{line}" if log else line
        if len(log) > Store._MAX_JOB_LOG:
            marker = "[log truncated - oldest lines dropped]\n"
            log = marker + log[len(log) - (Store._MAX_JOB_LOG - len(marker)):]
        c.execute("UPDATE jobs SET log=? WHERE id=?", (log, job_id))

    def append_job_log(self, job_id: int, line: str):
        """Append one line to a job's log.

        B2 fix: joins with a REAL newline (the old code wrote the two-character
        literal sequence backslash+n), normalizes CRLF, and enforces the cap.
        """
        with self._lock, self._conn() as c:
            self._append_job_log_row(c, job_id, line)

    # E3: startup recovery. A job row still in state='running' when the app
    # (re)starts is an ORPHAN: the thread that owned it died with the previous
    # process (crash, restart, or a shutdown mid-job — daemon threads do not
    # get to finish). Left alone it shows phantom progress forever, so it is
    # marked 'interrupted': honest state, honest finish time, honest log line.
    # Items already processed stay processed — the per-item bookkeeping
    # (history, marks, log) survived up to the last checkpoint.
    _ORPHAN_LOG_LINE = ("interrupted: Lethean stopped while this job was running "
                        "(crash, restart or shutdown) — already-processed items stay processed")

    def normalize_legacy_ts(self) -> int:
        """Q1: one-shot normalization of legacy Z-suffixed timestamps to the
        canonical ISO-UTC +00:00 form used by _now(). Idempotent: rows already
        canonical (no trailing Z) are untouched. Returns the row count changed.
        Only the comparison/sort-facing columns are migrated; display-only
        values inside config JSON tolerate both forms (the UI parses via
        new Date(), which accepts either)."""
        changed = 0
        with self._lock, self._conn() as c:
            for table, col in (("runs", "last_run_at"), ("jobs", "finished_at"),
                               ("brokers", "last_attempt")):
                cur = c.execute(
                    f"UPDATE {table} SET {col} = replace({col}, 'Z', '+00:00')"
                    f" WHERE {col} LIKE '%Z'")
                changed += cur.rowcount
        return changed

    def reconcile_orphan_jobs(self) -> int:
        """E3+P4: mark every state='running'/'queued' job 'interrupted'; returns the count.

        Called at app startup (server `_lifespan`) and right after an unlock.
        No-op (0) while the DB is sealed-and-locked — nothing is readable yet
        (Tier-2 at boot): the unlock path calls this again once it can read.
        Single-owner assumption: the DB lock (S6) keeps a second process from
        running jobs against the same file, so a 'running' row at startup is
        always an orphan of THIS database, never of a live sibling server.
        """
        if self.crypto_enabled() and not self.is_unlocked():
            return 0
        n = 0
        with self._lock, self._conn() as c:
            ids = [int(r[0]) for r in c.execute(
                "SELECT id FROM jobs WHERE state IN ('running','queued') ORDER BY id")]
            for jid in ids:
                c.execute("UPDATE jobs SET state='interrupted', finished_at=? WHERE id=?",
                          (_now(), jid))
                self._append_job_log_row(c, jid, self._ORPHAN_LOG_LINE)
                n += 1
        return n

    def job_ids(self, account: str) -> list[int]:
        """E7/B3: every job id belonging to a profile — bundle attribution and
        the file purge need these while the jobs rows still exist."""
        with self._lock, self._conn() as c:
            return [int(r[0]) for r in c.execute("SELECT id FROM jobs WHERE account=?", (account,))]

    def get_job(self, job_id: int) -> dict | None:
        with self._lock, self._conn() as c:
            row = c.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        return dict(row) if row else None

    def list_jobs(self, limit: int = 20, account: str | None = None) -> list[dict]:
        # B2: `log` excluded on purpose — dashboard / list / stats payloads stay
        # small; consumers that need the log fetch get_job() (/api/jobs/{id}).
        sql = ("SELECT id, platform, account, filter_json, state, total, done, errors,"
               " started_at, finished_at FROM jobs")
        args: list = []
        if account:
            sql += " WHERE account=?"
            args.append(account)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self._lock, self._conn() as c:
            rows = c.execute(sql, args).fetchall()
        return [dict(r) for r in rows]

    # -- activity audit trail (round 49) ----------------------------------------
    # Written by server middleware after each state-changing call; read by
    # Settings > Logs (all) and the per-connector Logs tab (account-scoped).
    # Bodies/queries are never recorded — see the table comment in SCHEMA.
    def add_activity(self, account: str, method: str, path: str, status: int):
        try:
            with self._lock, self._conn() as c:
                c.execute("INSERT INTO activity(at, account, method, path, status)"
                          " VALUES(?,?,?,?,?)", (_now(), account, method, path, status))
                # Keep the trail bounded: the newest 5000 rows survive.
                c.execute("DELETE FROM activity WHERE id NOT IN"
                          " (SELECT id FROM activity ORDER BY id DESC LIMIT 5000)")
        except Exception:  # noqa: BLE001 — the audit trail must never break the app
            pass

    def list_activity(self, limit: int = 200, account: str | None = None,
                      platform: str | None = None) -> list[dict]:
        sql = "SELECT id, at, account, method, path, status FROM activity"
        args: list = []
        if account:
            sql += " WHERE account=?"
            args.append(account)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self._lock, self._conn() as c:
            rows = c.execute(sql, args).fetchall()
        out = [dict(r) for r in rows]
        if platform:
            # /api/{platform}/... routes (login, logout, scan, delete, capture,
            # handoff start/harvest/cancel are matched server-side below too).
            out = [r for r in out if f"/{platform}/" in r["path"]]
        return out

    # -- brokers -----------------------------------------------------------------
    def broker_states(self) -> dict:
        with self._lock, self._conn() as c:
            rows = c.execute("SELECT * FROM brokers").fetchall()
        return {r["key"]: dict(r) for r in rows}

    def set_broker(self, key: str, status: str | None = None, identity: dict | None = None,
                   last_attempt: str | None = None, note: str | None = None):
        cur = self.get_broker(key)
        row = {"status": status or (cur or {}).get("status", "pending"),
               "identity_json": json.dumps(identity if identity is not None else json.loads((cur or {}).get("identity_json") or "{}")),
               "last_attempt": last_attempt or (cur or {}).get("last_attempt"),
               "note": note if note is not None else (cur or {}).get("note", "")}
        with self._lock, self._conn() as c:
            c.execute(
                "INSERT INTO brokers(key, status, identity_json, last_attempt, note) VALUES(?,?,?,?,?)"
                " ON CONFLICT(key) DO UPDATE SET status=excluded.status, identity_json=excluded.identity_json,"
                " last_attempt=excluded.last_attempt, note=excluded.note",
                (key, row["status"], row["identity_json"], row["last_attempt"], row["note"]),
            )

    def get_broker(self, key: str) -> dict | None:
        with self._lock, self._conn() as c:
            row = c.execute("SELECT * FROM brokers WHERE key=?", (key,)).fetchone()
        return dict(row) if row else None

    # -- footprint -----------------------------------------------------------------
    # B4: every footprint operation is scoped to ONE profile — scans write their
    # own rows, removal marking only touches the scanning profile's rows, and
    # summaries/row lists can filter by profile (profile=None = whole machine).
    def upsert_footprint(self, rows: list[dict], profile: str = "default") -> int:
        """rows: [{source, query, url, title, snippet, domain}] — seen now under
        `profile`. Rows not re-seen in this call stay untouched; mark_removed
        handles them (scoped to the same profile)."""
        if not rows:
            return 0
        now = _now()
        params = [(profile, r["source"], r["query"], r["url"], r.get("title", "")[:300],
                   r.get("snippet", "")[:500], r.get("domain", ""), now, now)
                  for r in rows]
        with self._lock, self._conn() as c:
            # P2: one executemany instead of one execute() per row (same SQL).
            c.executemany(
                """INSERT INTO footprint(profile, source, query, url, title, snippet, domain, status, found_at, last_seen)
                   VALUES(?,?,?,?,?,?,?, 'present', ?, ?)
                   ON CONFLICT(profile, source, url) DO UPDATE SET
                       status='present',
                       title=CASE WHEN excluded.title != '' THEN excluded.title ELSE footprint.title END,
                       snippet=excluded.snippet,
                       domain=excluded.domain,
                       last_seen=excluded.last_seen""",
                params,
            )
        return len(rows)

    def mark_footprint_removed(self, seen_urls: set[tuple[str, str]], profile: str = "default"):
        """Mark THIS profile's present rows whose (source, url) is NOT in
        seen_urls as removed. Other profiles' rows are never touched — that was
        the B4 cross-profile corruption (scanning A falsely removed B's hits)."""
        with self._lock, self._conn() as c:
            # P2: one set-based UPDATE against a temp table of the seen URLs
            # instead of a per-row execute() loop. The temp table's PRIMARY KEY
            # indexes (src, url) so the NOT EXISTS probe stays cheap; the
            # finally-DROP keeps the shared connection clean between calls.
            c.execute("DROP TABLE IF EXISTS temp.seen_p2")
            c.execute("CREATE TEMP TABLE seen_p2(src TEXT NOT NULL, url TEXT NOT NULL,"
                      " PRIMARY KEY(src, url))")
            try:
                if seen_urls:
                    c.executemany("INSERT OR IGNORE INTO seen_p2(src, url) VALUES(?,?)",
                                  list(seen_urls))
                c.execute(
                    "UPDATE footprint SET status='removed'"
                    " WHERE status='present' AND profile=?"
                    " AND NOT EXISTS (SELECT 1 FROM seen_p2 s"
                    "                 WHERE s.src = footprint.source AND s.url = footprint.url)",
                    (profile,))
            finally:
                c.execute("DROP TABLE IF EXISTS temp.seen_p2")

    def footprint_rows(self, limit: int = 500, profile: str | None = None) -> list[dict]:
        with self._lock, self._conn() as c:
            if profile:
                rows = c.execute(
                    "SELECT * FROM footprint WHERE profile=?"
                    " ORDER BY CASE status WHEN 'present' THEN 0 ELSE 1 END, last_seen DESC LIMIT ?",
                    (profile, limit),
                ).fetchall()
            else:
                rows = c.execute(
                    "SELECT * FROM footprint ORDER BY CASE status WHEN 'present' THEN 0 ELSE 1 END, last_seen DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def footprint_summary(self, profile: str | None = None) -> dict:
        with self._lock, self._conn() as c:
            w, a = (" AND profile=?", (profile,)) if profile else ("", ())
            present = c.execute(
                f"SELECT COUNT(*) n FROM footprint WHERE status='present'{w}", a).fetchone()["n"]
            removed = c.execute(
                f"SELECT COUNT(*) n FROM footprint WHERE status='removed'{w}", a).fetchone()["n"]
            by_source = {r["source"]: r["n"] for r in c.execute(
                f"SELECT source, COUNT(*) n FROM footprint WHERE status='present'{w} GROUP BY source", a)}
        return {"present": present, "removed": removed, "by_source": by_source}

    # -- network scanner ---------------------------------------------------------
    def upsert_net_devices(self, devices: list[dict]) -> int:
        """Merge one scan's devices into the registry. Returns how many MACs are new."""
        if not devices:
            return 0
        now = _now()
        new = 0
        with self._lock, self._conn() as c:
            for d in devices:
                mac = d["mac"]
                old = c.execute("SELECT * FROM net_devices WHERE mac=?", (mac,)).fetchone()
                if old is None:
                    new += 1
                    c.execute(
                        "INSERT INTO net_devices(mac, ip, ips, vendor, device_guess, hostname, first_seen, last_seen, seen_count)"
                        " VALUES(?,?,?,?,?,?,?, ?,1)",
                        (mac, d.get("ip", ""), ",".join(d.get("ips", [])),
                         d.get("vendor", ""), d.get("device_guess", ""),
                         d.get("hostname", ""), now, now),
                    )
                else:
                    ips = sorted(set(old["ips"].split(",")) | set(d.get("ips", [])))
                    c.execute(
                        "UPDATE net_devices SET last_seen=?, seen_count=seen_count+1, ip=?, ips=?,"
                        " vendor=?, device_guess=?, hostname=? WHERE mac=?",
                        (now, d.get("ip", old["ip"]), ",".join(ips),
                         d.get("vendor") or old["vendor"], d.get("device_guess") or old["device_guess"],
                         d.get("hostname") or old["hostname"], mac),
                    )
        return new

    def net_devices(self) -> list[dict]:
        with self._lock, self._conn() as c:
            rows = c.execute("SELECT * FROM net_devices ORDER BY ip").fetchall()
        return [dict(r) for r in rows]

    def set_net_device_meta(self, mac: str, label: str = "", note: str = "") -> dict | None:
        with self._lock, self._conn() as c:
            c.execute("UPDATE net_devices SET label=?, note=? WHERE mac=?",
                      (label[:60], note[:400], mac))
            row = c.execute("SELECT * FROM net_devices WHERE mac=?", (mac,)).fetchone()
        return dict(row) if row else None

    # -- automation runs ---------------------------------------------------------
    def get_run(self, platform: str, rule_key: str = "disappearing", profile: str = "default") -> dict | None:
        with self._lock, self._conn() as c:
            row = c.execute("SELECT * FROM runs WHERE platform=? AND profile=? AND rule_key=?",
                            (platform, profile, rule_key)).fetchone()
        return dict(row) if row else None

    def set_run(self, platform: str, last_run_at: str, job_id: int | None, rule_key: str = "disappearing",
                profile: str = "default"):
        with self._lock, self._conn() as c:
            c.execute(
                "INSERT INTO runs(platform, profile, rule_key, last_run_at, last_job_id) VALUES(?,?,?,?,?)"
                "ON CONFLICT(platform, profile, rule_key) DO UPDATE SET last_run_at=excluded.last_run_at,"
                " last_job_id=excluded.last_job_id",
                (platform, profile, rule_key, last_run_at, job_id),
            )
