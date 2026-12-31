"""Platform connector interface.

Each connector wraps one service (Discord, X, Reddit, ...). The connector
talks straight to the platform with a session that lives on your machine —
nothing routes through a middle server.
"""
from __future__ import annotations

import abc
import base64
import hashlib
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import parse_qs, urlparse


def pkce_pair() -> tuple[str, str]:
    """RFC 7636 PKCE: (code_verifier, S256 code_challenge). For Spotify/SoundCloud/DeviantArt-style OAuth."""
    verifier = secrets.token_urlsafe(48)[:96]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def redirect_base() -> str:
    """B7: base URL for OAuth redirects, derived at call time.

    Precedence: LTHEAN_PUBLIC_BASE (explicit — reverse proxy / LAN access) >
    http://localhost:$PORT (run.py supports `PORT=9000 python run.py`) >
    http://localhost:$DEFAULT_PORT (the single constant in lethean/__init__.py,
    4040 since v0.6.18). The URI users must register with their provider is
    redirect_base() + '/auth/<platform>'; the Connect dialog's login hint shows
    the live value, so hints and token exchanges can never disagree.
    """
    from .. import DEFAULT_PORT  # single defining port constant
    base = (os.environ.get("LTHEAN_PUBLIC_BASE") or "").strip().rstrip("/")
    if not base:
        port = (os.environ.get("PORT") or "").strip() or str(DEFAULT_PORT)
        base = f"http://localhost:{port}"
    return base


def redirect_uri(path: str) -> str:
    """redirect_base() + path — e.g. redirect_uri("/auth/spotify")."""
    return f"{redirect_base()}{path}"


def meta_rate_limited(r) -> bool:
    """Meta/Graph-style rate limit: HTTP 429, or error code 1/17 ('try again later')."""
    if r.status_code == 429:
        return True
    try:
        code = (r.json().get("error") or {}).get("code")
    except Exception:  # noqa: BLE001 — non-JSON body, not a rate limit
        return False
    return code in (1, 17)


def request_with_ratelimit(c, method: str, path: str, *, params=None,
                           retries: int = 1, wait: float = 5.0):
    """Issue a request; on a Meta-style rate limit, back off exponentially
    (5s, 10s, 20s … capped at 60s) and honour a sane Retry-After header (E2)."""
    r = None
    for attempt in range(retries + 1):
        r = c.request(method, path, params=params)
        if r.status_code == 200 or not meta_rate_limited(r) or attempt >= retries:
            return r
        w = min(60.0, wait * (2 ** attempt))
        try:
            ra = float(r.headers.get("Retry-After") or 0)
            if 0 < ra <= 3600:
                w = max(w, ra)
        except (TypeError, ValueError, AttributeError):
            pass
        time.sleep(w)
    return r


# ------------------------------------------------- E2: adaptive rate-limit backoff

class RateLimited(Exception):
    """A platform refused a call as rate-limited. Connectors may raise this
    (or wrap the platform's error in it) to opt into the adaptive backoff."""


_THROTTLE_MARKERS = ("429", "rate limit", "rate-limited", "rate limited",
                     "too many requests", "throttl", "try again later")


def is_rate_limited(ex: BaseException) -> bool:
    """True when `ex` looks like a platform rate limit.

    Recognises: RateLimited; an httpx-style `.response` with status 429 or a
    Meta/Graph error code 1/17 in its JSON body; rate-limit wording in the
    message (the pragmatic path across the 51 connectors, which raise plain
    RuntimeError/HTTPStatusError carrying the platform's own text). A false
    positive only triggers a cooldown — the safe direction; a false negative
    keeps today's behaviour.
    """
    if isinstance(ex, RateLimited):
        return True
    r = getattr(ex, "response", None)
    status = getattr(r, "status_code", None)
    if status == 429:
        return True
    if status is not None:
        try:
            body = r.json()
            code = (body.get("error") or {}).get("code") if isinstance(body, dict) else None
            if code in (1, 17):
                return True
        except Exception:  # noqa: BLE001 — non-JSON body, not a Meta limit
            pass
    s = str(ex).lower()
    return any(m in s for m in _THROTTLE_MARKERS)


def retry_after_of(ex: BaseException) -> float | None:
    """Retry-After seconds from an exception's response, when sane (≤ 1 h)."""
    hdrs = getattr(getattr(ex, "response", None), "headers", None)
    if not hdrs:
        return None
    try:
        v = float(hdrs.get("Retry-After") or 0)
    except (TypeError, ValueError, AttributeError):
        return None
    return v if 0 < v <= 3600 else None


_THROTTLE_LOCK = threading.Lock()
# "platform:account" -> {"streak": int, "until": monotonic deadline}
_THROTTLE_STATE: dict[str, dict] = {}


def _tkey(platform: str, account: str) -> str:
    return f"{platform}:{account or 'default'}"


def note_rate_limited(platform: str, account: str = "default",
                      retry_after: float | None = None) -> float:
    """Record one throttle hit and return the cooldown (seconds) to observe.
    Consecutive hits grow exponentially (2s, 4s, 8s … capped at 120s); a sane
    Retry-After wins over the computed wait."""
    with _THROTTLE_LOCK:
        st = _THROTTLE_STATE.setdefault(_tkey(platform, account),
                                        {"streak": 0, "until": 0.0})
        st["streak"] += 1
        wait = min(120.0, 2.0 * (2 ** (st["streak"] - 1)))
        if retry_after:
            wait = max(wait, min(3600.0, retry_after))
        st["until"] = time.monotonic() + wait
        return wait


def note_success(platform: str, account: str = "default"):
    """A clean batch: reset the streak so the next throttle starts at 2s, and
    clear any pending cooldown — a successful response proves the platform is
    answering again."""
    with _THROTTLE_LOCK:
        st = _THROTTLE_STATE.get(_tkey(platform, account))
        if st:
            st["streak"] = 0
            st["until"] = 0.0


def throttle_wait(platform: str, account: str = "default") -> float:
    """Cooldown seconds remaining before this platform may be touched (0 = clear)."""
    with _THROTTLE_LOCK:
        st = _THROTTLE_STATE.get(_tkey(platform, account))
        return max(0.0, st["until"] - time.monotonic()) if st else 0.0


def paging_next(next_url: str | None, extra: dict | None = None) -> tuple[str, dict] | None:
    """Turn a Graph-API-style `paging.next` URL into an httpx-safe (target, params).

    httpx silently drops the query string of the URL you pass when you *also*
    pass `params` — so a cursor-bearing next-URL would loop on page one. We fold
    the URL's own query plus any extra params into one explicit dict instead.
    Returns None when there is no next page.
    """
    if not next_url:
        return None
    p = urlparse(next_url)
    params = {k: v[0] for k, v in parse_qs(p.query, keep_blank_values=True).items()}
    params.update({k: str(v) for k, v in (extra or {}).items()})
    target = f"{p.scheme}://{p.netloc}{p.path}" if p.netloc else p.path
    return target, params


@dataclass
class Item:
    """One piece of your content on a platform."""

    id: str
    platform: str
    kind: str            # "post" | "comment" | "message" | "media" | "link" | ... (platform-specific)
    text: str
    created_at: datetime  # UTC
    url: str = ""
    extra: dict = field(default_factory=dict)  # platform-specific data needed for deletion

    def to_dict(self) -> dict:
        d = {
            "id": self.id,
            "platform": self.platform,
            "kind": self.kind,
            "text": (self.text or "")[:500],
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "url": self.url,
            "extra": {k: v for k, v in self.extra.items() if isinstance(v, (str, int, float, bool))},
        }
        # media URLs are lists — the scalar filter above drops them, but the UI's
        # reverse-image search and thumbnails need them, so carry them explicitly
        mu = self.extra.get("media_urls")
        if isinstance(mu, list):
            urls = [u for u in mu if isinstance(u, str)]
            if urls:
                d["media_urls"] = urls
        return d


class Connector(abc.ABC):
    name = "?"
    display_name = "?"
    kinds: list[str] = []          # content types the UI can filter on
    login_hint = ""
    auth_fields: list[tuple[str, str]] = []  # (config key, label) for the login modal
    # Round 25 (2026-12-24): cookie-auth connectors that are not webflow get a
    # handoff entry point — the page the owner opens in the visible handoff
    # window and logs into, so the session cookies can be harvested into the
    # `cookie` config field the paste path fills. Empty = handoff not offered.
    handoff_url: str = ""
    # Round 45: session door — for connectors whose auth is a live web session
    # but that declare no handoff_url today. {"url": login wall, "mode":
    # "cookies" | "cookies_named" | "localstorage", plus mode-specific keys}.
    # The handoff window opens here and whatever the connector needs is picked
    # up automatically: the full cookie header, named session cookies into
    # their config fields, or localStorage keys (Discord's token). Empty = no
    # door — API/OAuth/password connectors stay setup-only by platform design.
    door: dict = {}
    batch_size: int = 1            # items per delete_batch call (1 = one at a time)
    delete_delay: float = 0.2      # seconds between single deletes (rate-limit pacing)

    def __init__(self, store, account: str = "default"):
        self.store = store
        self.account = account or "default"

    # -- config helpers ------------------------------------------------------
    def config(self) -> dict:
        return self.store.get_config(self.name, self.account) or {}

    def save_config(self, cfg: dict):
        self.store.set_config(self.name, cfg, self.account)

    # -- interface ------------------------------------------------------------
    @abc.abstractmethod
    def status(self) -> dict:
        """Return {'authenticated': bool, 'who': str, 'detail': str}."""

    @abc.abstractmethod
    def list_items(self, f, progress=None):
        """Yield Item objects matching filter `f`, newest first.

        Implementations should stop early once items are older than f.since
        (see Filter.can_stop) and honor f.max_items.
        """

    @abc.abstractmethod
    def delete_item(self, item: Item) -> None:
        """Delete one item. Raise on failure; a 404 (already gone) is fine to swallow."""

    def delete_batch(self, items: list[Item]) -> list[bool]:
        """Delete several items at once. Return one bool per item, in order
        (True = deleted/edited ok). Default: loop delete_item."""
        out: list[bool] = []
        for it in items:
            try:
                self.delete_item(it)
                out.append(True)
            except Exception:
                out.append(False)
            if len(items) > 1:
                time.sleep(self.delete_delay)
        return out

    # -- edit (anonymize in place) -------------------------------------------------
    supports_edit = False           # True when the platform can overwrite content in place
    edit_kinds: list[str] | None = None  # None = every kind; otherwise only these kinds

    def can_edit(self, item: Item) -> bool:
        """Can this specific item be edited (vs deleted)?"""
        if not self.supports_edit:
            return False
        if self.edit_kinds is not None and item.kind not in self.edit_kinds:
            return False
        return True

    def edit_item(self, item: Item, text: str) -> None:
        """Overwrite one item's content with `text`. Raise on failure; a 404 (already gone) is fine to swallow."""
        raise NotImplementedError(f"{self.name}: no in-place edit support")

    def edit_batch(self, items: list[Item], text: str) -> list[bool]:
        """Edit several items at once. Return one bool per item, in order
        (True = edited ok). Default: loop edit_item."""
        out: list[bool] = []
        for it in items:
            try:
                self.edit_item(it, text)
                out.append(True)
            except Exception:
                out.append(False)
            if len(items) > 1:
                time.sleep(self.delete_delay)
        return out

    def login(self, payload: dict) -> dict:
        """Store credentials from the UI modal and verify them. Override to add checks."""
        cfg = self.config()
        cfg.update({k: (v or "").strip() for k, v in payload.items() if isinstance(v, str)})
        self.save_config(cfg)
        return self.status()

    def logout(self):
        self.store.delete_config(self.name, self.account)
