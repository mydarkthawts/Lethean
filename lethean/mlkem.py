"""ML-KEM-768 (FIPS 203) in pure Python — zero dependencies.

Only the ML-KEM-768 parameter set is implemented, which is all Lethean
needs for sealing the database file at rest (see pqcrypto.py).

The implementation follows FIPS 203 (NIST, May 2024) directly:
  * G(c) = SHA3-512(c), H(s) = SHA3-256(s), J(s) = SHAKE256(s, 256 bits)
  * XOF / SampleNTT use SHAKE128 over (seed || byte(i) || byte(j))
  * PRF_eta(sigma, N) = first 64*eta bytes of SHAKE256(sigma || byte(N))
  * Decapsulation uses implicit rejection: fallback key J(z || c)

Correctness is validated in tools/smoke_test.py against the official NIST
ACVP known-answer tests (KeyPairFromSeed and Decaps vectors for ML-KEM-768).
Speed is not a goal — this runs once per unlock/re-seal, not per item.
"""
from __future__ import annotations

import secrets
from hashlib import sha3_256, sha3_512, shake_128, shake_256

# ---------------------------------------------------------------- constants
N = 256            # polynomial degree
Q = 3329           # prime modulus (2^8 * 13 + 1)
K = 3              # ML-KEM-768: k = 3
ETA1 = 2           # eta_1 — sampling width for s, e and r
ETA2 = 2           # eta_2 — sampling width for encryption errors
DU = 10            # du — compression bits for ciphertext u
DV = 4             # dv — compression bits for ciphertext v

EK_LEN = 384 * K + 32          # 1184 — encapsulation key
DK_LEN = 768 * K + 96          # 2400 — decapsulation key (dkPKE||ek||H(ek)||z)
CT_LEN = 32 * (DU * K + DV)    # 1088 — ciphertext
SS_LEN = 32                    # shared secret

_ZETA = [pow(17, int(f"{i:07b}"[::-1], 2), Q) for i in range(128)]
# FIPS 203 Appendix A, table 1: zeta ** BitRev7(i) mod q (NTT + NTT_INV)
_ZETA2 = [pow(17, 2 * int(f"{i:07b}"[::-1], 2) + 1, Q) for i in range(128)]
# FIPS 203 Appendix A, table 2: zeta ** (2*BitRev7(i)+1) mod q (Algorithm 11)


def _bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


# ---------------------------------------------------------------- NTT domain
def _ntt(f: list[int]) -> list[int]:
    """FIPS 203 Algorithm 9."""
    fh = f[:]
    i = 1
    for length in (128, 64, 32, 16, 8, 4, 2):
        for start in range(0, N, 2 * length):
            zeta = _ZETA[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * fh[j + length]) % Q
                fh[j + length] = (fh[j] - t) % Q
                fh[j] = (fh[j] + t) % Q
    return fh


def _ntt_inv(fh: list[int]) -> list[int]:
    """FIPS 203 Algorithm 10 (final scale 3303 == 128^-1 mod q)."""
    f = fh[:]
    i = 127
    for length in (2, 4, 8, 16, 32, 64, 128):
        for start in range(0, N, 2 * length):
            zeta = _ZETA[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = ((f[j + length] - t) * zeta) % Q
    return [(x * 3303) % Q for x in f]


def _poly_mul_ntt(fh: list[int], gh: list[int]) -> list[int]:
    """FIPS 203 Algorithms 11 + 12 (pointwise multiply in T_q)."""
    h = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = fh[2 * i], fh[2 * i + 1], gh[2 * i], gh[2 * i + 1]
        g = _ZETA2[i]
        h[2 * i] = (a0 * b0 + a1 * b1 * g) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _poly_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


# ---------------------------------------------------------------- sampling
def _sample_ntt(b: bytes) -> list[int]:
    """FIPS 203 Algorithm 7 — rejection-sample a T_q element from SHAKE128.

    `b` is the 34-byte array (32-byte seed || byte(i) || byte(j)).
    """
    if len(b) != 34:
        raise ValueError("SampleNTT input must be 34 bytes")
    out = [0] * N
    j = 0
    buf = b""
    i = 0
    while j < N:
        if i >= len(buf):
            # SHAKE output is prefix-consistent — extend as needed
            buf += shake_128(b).digest(672 + (i // 672) * 345)
        c = buf[i:i + 3]
        d1 = c[0] + 256 * (c[1] % 16)
        d2 = (c[1] // 16) + 16 * c[2]
        i += 3
        if d1 < Q:
            out[j] = d1
            j += 1
        if d2 < Q and j < N:
            out[j] = d2
            j += 1
    return out


def _prf(eta: int, sigma: bytes, n: int) -> bytes:
    """FIPS 203 PRF_eta: first 64*eta bytes of SHAKE256(sigma || byte(N))."""
    return shake_256(sigma + bytes([n])).digest(64 * eta)


def _cbd(eta: int, b: bytes) -> list[int]:
    """FIPS 203 Algorithm 8 — centered binomial distribution CBD_eta."""
    v = int.from_bytes(b, "little")
    f = [0] * N
    for i in range(N):
        x = y = 0
        base = 2 * i * eta
        for j in range(eta):
            x += (v >> (base + j)) & 1
            y += (v >> (base + eta + j)) & 1
        f[i] = x - y
    return f


# ---------------------------------------------------------------- hashes
def _g(msg: bytes) -> tuple[bytes, bytes]:
    """G(c) := SHA3-512(c) split into two 32-byte halves (FIPS 203 eq. 4.5)."""
    d = sha3_512(msg).digest()
    return d[:32], d[32:]


def _h(msg: bytes) -> bytes:
    """H(s) := SHA3-256(s)."""
    return sha3_256(msg).digest()


def _j(msg: bytes) -> bytes:
    """J(s) := SHAKE256(s, 8*32)."""
    return shake_256(msg).digest(32)


# ---------------------------------------------------------------- encoding
def _compress(d: int, poly: list[int]) -> list[int]:
    """FIPS 203 Algorithm 5 — Compress_d(x) = floor((2^d x + q/2)/q) mod 2^d."""
    m = 1 << d
    return [(((x * (1 << (d + 1)) + Q) // (2 * Q)) % m) for x in poly]


def _decompress(d: int, y: list[int]) -> list[int]:
    """FIPS 203 Algorithm 6 — Decompress_d(y) = floor((q y + 2^(d-1))/2^d) mod q."""
    shift = 1 << (d - 1)
    return [(((Q * v + shift) >> d) % Q) for v in y]


def _byte_encode(d: int, coeffs: list[int]) -> bytes:
    """FIPS 203 Algorithms 3+5 — pack 256 d-bit coefficients, little-endian bits."""
    if len(coeffs) != N:
        raise ValueError("expected 256 coefficients")
    v = 0
    for i, c in enumerate(coeffs):
        v |= (c & ((1 << d) - 1)) << (i * d)
    return v.to_bytes((N * d + 7) // 8, "little")


def _byte_decode(d: int, b: bytes) -> list[int]:
    """FIPS 203 Algorithms 4+6 — unpack 256 d-bit coefficients."""
    v = int.from_bytes(b, "little")
    m = (1 << d) - 1
    return [(v >> (i * d)) & m for i in range(N)]


# ---------------------------------------------------------------- K-PKE
def _gen_matrix(rho: bytes) -> list[list[list[int]]]:
    """Regenerate the k x k NTT-domain matrix from its 32-byte seed.

    Entry [i][j] = SampleNTT(SHAKE128(rho || byte(i) || byte(j))) — this is the
    ENCRYPTION form (A^T in the C reference's gen_matrix(transposed=1)).
    Keygen needs the other orientation, so it indexes as M[j][i] below.
    """
    return [[_sample_ntt(rho + bytes([i, j])) for j in range(K)] for i in range(K)]


def _kpke_keygen(d: bytes) -> tuple[bytes, bytes]:
    """FIPS 203 Algorithm 13 (K-PKE.KeyGen) — d is the 32-byte seed.

    Note the two spec quirks that trip up re-implementations:
      * (rho, sigma) = G(d || byte(k))   — k appended for domain separation
      * A[i][j] = SampleNTT(rho || j || i) — indices swapped vs. encryption
    """
    rho, sigma = _g(d + bytes([K]))
    A = _gen_matrix(rho)
    s = [_cbd(ETA1, _prf(ETA1, sigma, i)) for i in range(K)]
    e = [_cbd(ETA1, _prf(ETA1, sigma, K + i)) for i in range(K)]
    sh = [_ntt(p) for p in s]
    eh = [_ntt(p) for p in e]
    t = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _poly_add(acc, _poly_mul_ntt(A[j][i], sh[j]))  # keygen uses A^T orientation
        t.append(_poly_add(acc, eh[i]))
    ek = b"".join(_byte_encode(12, p) for p in t) + rho
    dk_pke = b"".join(_byte_encode(12, p) for p in sh)
    return ek, dk_pke


def _kpke_encrypt(ek: bytes, m: bytes, r: bytes) -> bytes:
    """FIPS 203 Algorithm 16 (K-PKE.Encrypt)."""
    t = [_byte_decode(12, ek[i * 384:(i + 1) * 384]) for i in range(K)]
    rho = ek[384 * K:]
    A = _gen_matrix(rho)
    rr = [_cbd(ETA1, _prf(ETA1, r, i)) for i in range(K)]
    e1 = [_cbd(ETA2, _prf(ETA2, r, K + i)) for i in range(K)]
    e2 = _cbd(ETA2, _prf(ETA2, r, 2 * K))
    rrh = [_ntt(p) for p in rr]

    c1 = b""
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _poly_add(acc, _poly_mul_ntt(A[i][j], rrh[j]))  # at[i][j] * r_j (encryption form)
        u = _ntt_inv(acc)
        c1 += _byte_encode(DU, _compress(DU, _poly_add(u, e1[i])))

    acc = [0] * N
    for i in range(K):
        acc = _poly_add(acc, _poly_mul_ntt(t[i], rrh[i]))         # <t, r>
    v = _ntt_inv(acc)
    v = _poly_add(v, e2)
    v = _poly_add(v, _decompress(1, _byte_decode(1, m)))
    return c1 + _byte_encode(DV, _compress(DV, v))


def _kpke_decrypt(dk_pke: bytes, c: bytes) -> bytes:
    """FIPS 203 Algorithm 17 (K-PKE.Decrypt)."""
    c1_len = DU * K * N // 8
    u = [_decompress(DU, _byte_decode(DU, c[i * 320:(i + 1) * 320])) for i in range(K)]
    v = _decompress(DV, _byte_decode(DV, c[c1_len:]))
    sh = [_byte_decode(12, dk_pke[i * 384:(i + 1) * 384]) for i in range(K)]
    uh = [_ntt(p) for p in u]
    acc = [0] * N
    for i in range(K):
        acc = _poly_add(acc, _poly_mul_ntt(sh[i], uh[i]))
    w = _ntt_inv(acc)
    return _byte_encode(1, _compress(1, [(x - y) % Q for x, y in zip(v, w)]))


# ---------------------------------------------------------------- ML-KEM
def keypair_from_seed(D: bytes) -> tuple[bytes, bytes]:
    """FIPS 203 KeyPairFromSeed — D is the 64-byte seed d||z."""
    if len(D) != 64:
        raise ValueError("seed must be 64 bytes")
    ek, dk_pke = _kpke_keygen(D[:32])
    dk = dk_pke + ek + _h(ek) + D[32:]
    return ek, dk


def keypair() -> tuple[bytes, bytes]:
    """ML-KEM.KeyGen with fresh randomness."""
    return keypair_from_seed(secrets.token_bytes(64))


def encaps(ek: bytes, m: bytes | None = None) -> tuple[bytes, bytes]:
    """ML-KEM.Encaps. Pass `m` (32 bytes) to fix the randomness (KATs)."""
    if len(ek) != EK_LEN:
        raise ValueError(f"encapsulation key must be {EK_LEN} bytes")
    m = secrets.token_bytes(32) if m is None else bytes(m)
    K, r = _g(m + _h(ek))
    return K, _kpke_encrypt(ek, m, r)


def decaps(dk: bytes, c: bytes) -> bytes:
    """ML-KEM.Decaps with implicit rejection (FIPS 203 Algorithm 19)."""
    if len(dk) != DK_LEN:
        raise ValueError(f"decapsulation key must be {DK_LEN} bytes")
    if len(c) != CT_LEN:
        raise ValueError(f"ciphertext must be {CT_LEN} bytes")
    dk_pke = dk[:384 * K]
    ek = dk[384 * K:768 * K + 32]
    hbar = dk[768 * K + 32:768 * K + 64]
    z = dk[768 * K + 64:768 * K + 96]
    m = _kpke_decrypt(dk_pke, c)
    Kp, rp = _g(m + hbar)
    Kf = _j(z + c)
    cp = _kpke_encrypt(ek, m, rp)
    return Kp if cp == c else Kf
