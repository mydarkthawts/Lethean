"""Post-quantum sealing of the database file at rest.

File format (SDPE1):

    MAGIC(6) | version(1) | kdf_id(1) | iters(4, big-endian) | salt(16)
             | ek(1184)   | ct_kem(1088) | x_pub(32)          <- envelope
             | db_nonce(12) | AES-256-GCM ciphertext (tag appended)

Key schedule (all derived from the passphrase):

    K        = PBKDF2-HMAC-SHA256(passphrase, salt, 1_000_000) -> 32 B
    kem_seed = HKDF(K, "lethean-mlkem-seed", 64)
    ek, dk   = ML-KEM-768.KeyPairFromSeed(kem_seed)          (FIPS 203)
    m_kem    = HKDF(K, "lethean-mlkem-m", 32)                   fixed randomness
    ss_kem, ct_kem = ML-KEM.Encaps(ek, m_kem)
    x_priv   = X25519 private key from HKDF(K, "lethean-x25519", 32)
    ss_x     = X25519(x_priv, x_pub)
    KEK      = HKDF(ss_kem || ss_x, "lethean-db-kek", 32)

The envelope (ek, ct_kem, x_pub) is deterministic in K, so it is computed once
per passphrase and reused for every re-seal — writing to the database then
costs only one AES-GCM pass.

Security note (honest threat model, Q7): that determinism means there is NO
fresh secret anywhere — kem_seed, m_kem and x_priv are all pure functions of
K = PBKDF2(passphrase, salt, 1M). Real security rests on the passphrase's
entropy + PBKDF2 + AES-256-GCM. The ML-KEM-768 / X25519 envelope adds
post-quantum ALGORITHMIC DIVERSITY — extra barriers should one of the other
primitives (KDF, AEAD) be broken or weakened — not independent hardness: an
attacker who recovers K recovers everything, and one who lacks K faces the
same PBKDF2 wall regardless of the KEMs. Two consequences are documented
rather than hidden: (1) the same passphrase + same file yields byte-identical
envelopes (a minor metadata-linkability leak); removing it would need a fresh
random m_kem sealed per file, i.e. a format-v2 envelope (D4: not
recommended). (2) The pure-Python ML-KEM implementation is NOT constant-time
— acceptable for local at-rest sealing, where the adversary is offline and
the inputs are not attacker-chosen, but noted for the record.

Only `cryptography` (already a dependency) is required beyond the stdlib.
"""
from __future__ import annotations

import hashlib
import os
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import mlkem

MAGIC = b"SDPE1\x00"
VERSION = 1
KDF_PBKDF2_SHA256 = 0
PBKDF2_ITERS = 1_000_000
SALT_LEN = 16

_HEADER_LEN = len(MAGIC) + 1 + 1 + 4 + SALT_LEN          # 29
_ENV_LEN = mlkem.EK_LEN + mlkem.CT_LEN + 32             # 2304


def _hkdf(key: bytes, info: str, length: int) -> bytes:
    return HKDF(hashes.SHA256(), length, salt=b"", info=info.encode()).derive(key)


def _derive_k(passphrase: str, iters: int, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iters, 32)


class SealedState:
    """Passphrase-derived material kept in memory while the DB is unlocked."""

    def __init__(self, iters: int, salt: bytes, env_prefix: bytes, kek: bytes):
        self.iters = iters
        self.salt = salt
        self.env_prefix = env_prefix   # ek || ct_kem || x_pub (deterministic in K)
        self.kek = kek                 # AES-256-GCM key for the DB payload

    def header(self) -> bytes:
        return (MAGIC + bytes([VERSION, KDF_PBKDF2_SHA256])
                + self.iters.to_bytes(4, "big") + self.salt)


def _build_envelope(k: bytes) -> tuple[bytes, bytes]:
    """Return (env_prefix, ss_kem || ss_x) for a derived key K."""
    kem_seed = _hkdf(k, "lethean-mlkem-seed", 64)
    ek, dk = mlkem.keypair_from_seed(kem_seed)
    m_kem = _hkdf(k, "lethean-mlkem-m", 32)
    ss_kem, ct_kem = mlkem.encaps(ek, m_kem)

    x_priv = X25519PrivateKey.from_private_bytes(_hkdf(k, "lethean-x25519", 32))
    x_pub = x_priv.public_key().public_bytes_raw()
    ss_x = x_priv.exchange(x_priv.public_key())

    env_prefix = ek + ct_kem + x_pub
    return env_prefix, ss_kem + ss_x


def new_state(passphrase: str) -> SealedState:
    """Fresh salt + envelope for a new passphrase (enable / change)."""
    if not passphrase:
        raise ValueError("passphrase required")
    salt = secrets.token_bytes(SALT_LEN)
    k = _derive_k(passphrase, PBKDF2_ITERS, salt)
    env_prefix, ss = _build_envelope(k)
    kek = _hkdf(ss, "lethean-db-kek", 32)
    return SealedState(PBKDF2_ITERS, salt, env_prefix, kek)


def is_sealed_file(path: str | os.PathLike) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(_HEADER_LEN)
    except OSError:
        return False
    return (len(head) == _HEADER_LEN and head[:len(MAGIC)] == MAGIC
            and head[len(MAGIC)] == VERSION and head[len(MAGIC) + 1] == KDF_PBKDF2_SHA256)


def seal(plain: bytes, state: SealedState) -> bytes:
    """Seal DB bytes under an existing state (fresh nonce each call)."""
    nonce = secrets.token_bytes(12)
    ct = AESGCM(state.kek).encrypt(nonce, plain, None)
    return state.header() + state.env_prefix + nonce + ct


def unseal(blob: bytes, passphrase: str) -> tuple[bytes, SealedState]:
    """Open a sealed file. Returns (db_bytes, state); ValueError on bad input."""
    if len(blob) < _HEADER_LEN + _ENV_LEN + 12 + 16 or blob[:len(MAGIC)] != MAGIC:
        raise ValueError("not a Lethean encrypted database")
    if blob[len(MAGIC)] != VERSION:
        raise ValueError(f"unsupported encryption version {blob[len(MAGIC)]}")
    if blob[len(MAGIC) + 1] != KDF_PBKDF2_SHA256:
        raise ValueError("unknown key-derivation function in file header")
    iters = int.from_bytes(blob[len(MAGIC) + 2:len(MAGIC) + 6], "big")
    salt = blob[len(MAGIC) + 6:_HEADER_LEN]
    env_prefix = blob[_HEADER_LEN:_HEADER_LEN + _ENV_LEN]
    db_nonce = blob[_HEADER_LEN + _ENV_LEN:_HEADER_LEN + _ENV_LEN + 12]
    ct = blob[_HEADER_LEN + _ENV_LEN + 12:]

    k = _derive_k(passphrase, iters, salt)
    ek_expect = env_prefix[:mlkem.EK_LEN]
    kem_seed = _hkdf(k, "lethean-mlkem-seed", 64)
    ek_check, _ = mlkem.keypair_from_seed(kem_seed)
    if ek_check != ek_expect:
        raise ValueError("wrong passphrase")

    _, ss = _build_envelope(k)
    kek = _hkdf(ss, "lethean-db-kek", 32)
    try:
        plain = AESGCM(kek).decrypt(db_nonce, ct, None)
    except Exception:
        raise ValueError("wrong passphrase (or file corrupted)") from None
    state = SealedState(iters, salt, env_prefix, kek)
    return plain, state


def wrap_key(passphrase: str, state: SealedState) -> bytes:
    """S8b: passphrase-derived key that wraps the machine secret for the
    in-database recovery copy (the VPK1 config row).

    Distinct HKDF info label from the DB KEK — key material is never reused
    across purposes. Costs one PBKDF2 pass, so callers must only invoke it on
    passphrase events (unlock / enable / change), never per request.
    """
    k = _derive_k(passphrase, state.iters, state.salt)
    return _hkdf(k, "lethean-vault-wrap-v1", 32)
