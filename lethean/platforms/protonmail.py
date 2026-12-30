"""Proton Mail connector — talks to the same web API the mail.proton.me client uses.

Why not IMAP? Proton's IMAP/SMTP access goes through their Bridge app, which as of
2026 requires a paid plan. So this connector does what the logged-in web app
does: log in with your email + password using Proton's SRP zero-knowledge handshake
(password never leaves the machine in cleartext), then list/delete messages over
the `mail/v4` HTTP API. The SRP math below is a from-scratch reimplementation of
Proton's published protocol (PMHash = 4x-SHA512, bcrypt-based password verifier).

Dependencies: `bcrypt` (small C extension, wheels for every OS). Optional:
`python-gnupg` + `proton-client` to cryptographically verify the signature on the
SRP modulus Proton sends (without them we still extract it, just unverified).
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import time
from datetime import datetime, timezone

import httpx

from ..filters import Filter
from .base import Connector, Item

BASE = "https://mail.proton.me/api"
from ..browser import user_agent  # shared browser identity for outbound requests
UA = user_agent()
APP_VERSION = "web-mail@5.0.121.4"  # Proton wants this header on every call
SRP_LEN = 256          # bytes (Proton's 2048-bit group)
SALT_LEN = 10
PM_VERSION = 4

# ---------------------------------------------------------------------------
# PMHash — Proton's custom 2048-bit hash: SHA512(b|0)||SHA512(b|1)||SHA512(b|2)||SHA512(b|3)
# ---------------------------------------------------------------------------
def pmhash(data: bytes) -> bytes:
    out = b""
    for i in range(4):
        out += hashlib.sha512(data + bytes([i])).digest()
    return out


_BCRYPT_STD = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_BCRYPT_SET = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def _bcrypt_b64_encode(s: bytes) -> bytes:
    return base64.b64encode(s).translate(bytes.maketrans(_BCRYPT_STD, _BCRYPT_SET))


def _derive_x(password: str, salt: bytes, modulus_le: bytes) -> int:
    """Proton's SRP private key x = PMHash(bcrypt(password, salt') || N)."""
    import bcrypt as _bcrypt  # optional dependency
    s16 = (salt + b"proton")[:16]
    bsalt = b"$2y$10$" + _bcrypt_b64_encode(s16)[:22]
    hashed = _bcrypt.hashpw(password.encode()[:72], bsalt)
    return int.from_bytes(pmhash(hashed + modulus_le), "little")


# ---------------------------------------------------------------------------
# SRP-6a client side (Proton variant)
# ---------------------------------------------------------------------------
class _SrpUser:
    def __init__(self, password: str, modulus: bytes):
        self.N = int.from_bytes(modulus, "little")
        self.g = 2
        self.k = int.from_bytes(pmhash(self.g.to_bytes(SRP_LEN, "little") + modulus), "little")
        self.password = password
        a = secrets.randbits(256) | (1 << 255)
        self.a = a
        self.A = pow(self.g, a, self.N)
        self.K: bytes | None = None
        self._expected_m2: bytes | None = None

    @property
    def client_ephemeral(self) -> bytes:
        return self.A.to_bytes(SRP_LEN, "little")

    def process_challenge(self, salt: bytes, B_b64: bytes) -> bytes | None:
        B = int.from_bytes(B_b64, "little")
        if B % self.N == 0:
            return None
        u = int.from_bytes(pmhash(self.A.to_bytes(SRP_LEN, "little") + B.to_bytes(SRP_LEN, "little")), "little")
        if u == 0:
            return None
        x = _derive_x(self.password, salt, self.N.to_bytes(SRP_LEN, "little"))
        v = pow(self.g, x, self.N)
        S = pow(B - self.k * v, self.a + u * x, self.N)
        self.K = S.to_bytes(SRP_LEN, "little")
        M = pmhash(self.A.to_bytes(SRP_LEN, "little") + B.to_bytes(SRP_LEN, "little") + self.K)
        self._expected_m2 = pmhash(self.A.to_bytes(SRP_LEN, "little") + M + self.K)
        return M

    def verify_session(self, server_proof: bytes) -> bool:
        return self._expected_m2 is not None and server_proof == self._expected_m2


# ---------------------------------------------------------------------------
# Signed-modulus extraction. Proton sends the SRP group as an armored
# GPG-signed message; with python-gnupg installed we verify the signature,
# otherwise we extract the modulus text directly.
# ---------------------------------------------------------------------------
def _extract_modulus(armored: str) -> bytes:
    """Pull the raw SRP modulus out of Proton's armored signed message.

    Proton's layout: a `PGP SIGNED MESSAGE` block whose literal body is the
    modulus as base64 *text*, followed by a detached `PGP SIGNATURE` block.
    (With python-gnupg installed we verify that signature first.)
    """
    lines = []
    in_block = False
    for line in armored.splitlines():
        s = line.strip()
        if s.startswith("-----BEGIN PGP SIGNED MESSAGE"):
            in_block = True
            continue
        if in_block and s.startswith("-----"):
            break
        if in_block and s and not s.startswith("Hash:"):
            lines.append(s)
    raw = base64.b64decode("".join(lines))
    if len(raw) != SRP_LEN:
        raise ValueError(f"modulus decoded to {len(raw)} bytes, expected {SRP_LEN}")
    return raw


def _modulus_from_signed(armored: str) -> bytes:
    try:
        import gnupg  # type: ignore
        from proton.constants import SRP_MODULUS_KEY  # type: ignore
        gpg = gnupg.GPG()
        gpg.import_keys(SRP_MODULUS_KEY)
        dec = gpg.decrypt(armored)
        if not getattr(dec, "valid", False):
            raise RuntimeError("SRP modulus signature invalid")
        return base64.b64decode(dec.data.strip())
    except ImportError:
        pass
    return _extract_modulus(armored)


# ---------------------------------------------------------------------------
class ProtonConnector(Connector):
    name = "proton"
    display_name = "Proton Mail"
    kinds = ["email"]
    delete_delay = 0.25
    login_hint = (
        "Your Proton email + account password. Login uses Proton's SRP handshake, so the "
        "password is only verified, never transmitted. (Accounts with TOTP 2FA need a one-time "
        "manual web login first — see README.)"
    )
    auth_fields = [
        ("email", "Proton email address"),
        ("password", "Account password"),
    ]

    # -- session -------------------------------------------------------------
    def _session(self) -> tuple[str, str]:
        """Return (uid, access_token), re-logging in via SRP when missing/expired."""
        cfg = self.config()
        if cfg.get("uid") and cfg.get("access_token"):
            return cfg["uid"], cfg["access_token"]
        return self._srp_login(cfg)

    def _srp_login(self, cfg: dict) -> tuple[str, str]:
        email = (cfg.get("email") or "").strip()
        password = cfg.get("password") or ""
        if not email or not password:
            raise RuntimeError("Email + password not set")
        username = email.split("@")[0]
        with httpx.Client(base_url=BASE,
                          headers={"User-Agent": UA, "x-pm-appversion": APP_VERSION},
                          follow_redirects=False, timeout=30) as client:
            r = client.post("/core/v4/auth/info", json={"Username": username})
            if r.status_code != 200:
                raise RuntimeError(f"auth/info: HTTP {r.status_code}")
            info = r.json()
            modulus = _modulus_from_signed(info["Modulus"])
            user = _SrpUser(password, modulus)
            M = user.process_challenge(base64.b64decode(info["Salt"]),
                                       base64.b64decode(info["ServerEphemeral"]))
            if M is None:
                raise RuntimeError("SRP safety check failed (bad server ephemeral)")
            r = client.post("/core/v4/auth", json={
                "Username": username,
                "ClientProof": base64.b64encode(M).decode(),
                "ClientEphemeral": base64.b64encode(user.client_ephemeral).decode(),
                "SRPSession": info["SRPSession"],
            })
            if r.status_code != 200:
                try:
                    err = r.json()
                except Exception:  # noqa: BLE001
                    err = {}
                if err.get("Code") == 9001:
                    raise RuntimeError(
                        "Proton wants a CAPTCHA for this login — open mail.proton.me in your "
                        "browser once, solve it, then retry here")
                if err.get("Code") in (1002, 1003, 8002):
                    raise RuntimeError("Wrong email or password")
                raise RuntimeError(f"auth: HTTP {r.status_code} — {r.text[:160]}")
            data = r.json()
            if data.get("Code") != 1000:
                raise RuntimeError(f"auth rejected: {str(data)[:160]}")
            uid = data["UID"]
            if not user.verify_session(base64.b64decode(data["ServerProof"])):
                raise RuntimeError("SRP server proof mismatch")
            access = client.cookies.get(f"AUTH-{uid}") or data.get("AccessToken", "")
            refresh = client.cookies.get(f"REFRESH-{uid}") or data.get("RefreshToken", "")
            if not access:
                raise RuntimeError("login OK but no access token issued")
            cfg2 = dict(cfg)
            cfg2.update({"uid": uid, "access_token": access, "refresh_token": refresh})
            self.save_config(cfg2)
            return uid, access

    def _client(self) -> httpx.Client:
        uid, token = self._session()
        return httpx.Client(base_url=BASE,
                            headers={"Authorization": f"Bearer {token}", "x-pm-uid": uid,
                                     "User-Agent": UA, "x-pm-appversion": APP_VERSION},
                            timeout=30)

    def _api(self, client: httpx.Client, method: str, path: str, **kw) -> dict:
        r = client.request(method, path, **kw)
        if r.status_code == 401:
            # token expired — drop cached session and SRP-login again
            cfg = self.config()
            cfg.pop("access_token", None)
            cfg.pop("uid", None)
            self.save_config(cfg)
            uid, token = self._session()
            client.headers["Authorization"] = f"Bearer {token}"
            client.headers["x-pm-uid"] = uid
            r = client.request(method, path, **kw)
        if r.status_code not in (200, 201):
            raise RuntimeError(f"{path}: HTTP {r.status_code} — {r.text[:160]}")
        return r.json() if r.content else {}

    # -- status -----------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("email") or not cfg.get("password"):
            return {"authenticated": False, "who": "", "detail": "No credentials set"}
        try:
            with self._client() as c:
                data = self._api(c, "GET", "/mail/v4/messages?Page=0&PageSize=1")
            return {"authenticated": True, "who": cfg["email"],
                    "detail": f"{data.get('Total', '?')} messages on file"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": cfg.get("email", ""), "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        with self._client() as c:
            page = 0
            while True:
                params = {"Page": page, "PageSize": 150}
                if f.keywords:
                    # Proton's server-side keyword search (subject/sender). We still
                    # re-check all keywords locally below.
                    params["Keyword"] = f.keywords[0]
                data = self._api(c, "GET", "/mail/v4/messages", params=params)
                msgs = data.get("Messages", [])
                if not msgs:
                    break
                for m in msgs:
                    ts = datetime.fromtimestamp(int(m.get("Time", 0)), tz=timezone.utc)
                    sender = m.get("SenderAddress") or ""
                    subject = m.get("Subject") or ""
                    item = Item(
                        id=m["ID"],
                        platform=self.name,
                        kind="email",
                        text=f"From: {sender}\nSubject: {subject}"[:1000],
                        created_at=ts,
                        url="",
                        extra={},
                    )
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                    if f.can_stop(ts):
                        return
                total = int(data.get("Total", 0))
                if (page + 1) * 150 >= total or len(msgs) < 150:
                    break
                page += 1
                time.sleep(0.2)

    # -- deletion -------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        from urllib.parse import quote
        safe_id = quote(item.id, safe="-_=+/")
        with self._client() as c:
            try:
                self._api(c, "POST", f"/mail/v4/messages/{safe_id}/actions/delete")
            except RuntimeError as e:
                if "404" not in str(e):
                    # fall back to trash (Proton auto-empties it after 30 days)
                    self._api(c, "POST", f"/mail/v4/messages/{safe_id}/actions/trash")
                    return
                raise