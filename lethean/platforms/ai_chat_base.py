"""Shared base for AI-chat connectors (ChatGPT, Claude, Grok, Perplexity).

All four platforms are logged into through a normal browser session and expose
a private web API on the same origin. We just replay your session: paste the
full `Cookie` header from DevTools and the
connector talks to the platform directly — no OAuth apps, no middle server.
"""
from __future__ import annotations

import abc
import time
from datetime import datetime, timezone

import httpx

from .base import Connector, Item  # noqa: F401  (re-exported for convenience)

from ..browser import user_agent  # shared browser identity for outbound requests
UA = user_agent()

COOKIE_HINT = (
    "Log in to the site normally. Then open DevTools (F12) → Network tab, refresh the page, "
    "click any request to your own account's data (e.g. the page's main API call), and copy the "
    "full value of its `cookie` request header. Paste it below — one long string with many name=value pairs."
)


def parse_ts(value) -> datetime | None:
    """Best-effort timestamp parse: epoch seconds/millis (int/float/str) or ISO-8601.

    Private APIs are inconsistent about this; anything unparseable returns None so
    callers can fall back to a sibling field instead of crashing the whole scan.
    """
    if value in (None, "", 0):
        return None
    try:
        if isinstance(value, (int, float)):
            v = float(value)
        else:
            s = str(value).strip()
            if not s:
                return None
            # ISO-8601 first (handles "2026-07-23T12:34:56Z" / offsets)
            try:
                dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
            v = float(s)  # epoch as a string
        if v > 1e12:      # milliseconds
            v /= 1000.0
        return datetime.fromtimestamp(v, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


class CookieConnector(Connector, abc.ABC):
    """A platform whose web API is reached with a pasted browser Cookie header."""

    base_url = ""
    auth_fields = [("cookie", "Cookie header (full value)")]
    login_hint = COOKIE_HINT
    kinds = ["chat"]
    delete_delay = 1.0

    # -- http helpers ---------------------------------------------------------
    def _client(self) -> httpx.Client:
        cookie = (self.config().get("cookie") or "").strip()
        if not cookie:
            raise RuntimeError("No cookie set — paste it in the Connect dialog")
        headers = {
            "User-Agent": UA,
            "Cookie": cookie,
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
            "Referer": self.base_url + "/",
            "Origin": self.base_url,
        }
        return httpx.Client(base_url=self.base_url, headers=headers, timeout=30, follow_redirects=False)

    @staticmethod
    def _ensure_json(r: httpx.Response, what: str) -> dict | list:
        """Raise a friendly error for auth/challenge failures; return parsed JSON."""
        ctype = r.headers.get("content-type", "")
        if r.status_code in (401, 403):
            raise RuntimeError(f"session expired or cookie incomplete ({what}) — re-paste the cookie header")
        if r.status_code == 404:
            raise LookupError(f"not found ({what})")
        if r.status_code >= 400:
            raise RuntimeError(f"HTTP {r.status_code} ({what}): {r.text[:160]}")
        if "json" not in ctype and r.text.lstrip()[:1] in ("<", "!"):
            # Bounced to an HTML login/challenge page — the cookie is stale or Cloudflare-gated.
            raise RuntimeError(f"session expired / challenge page ({what}) — re-paste the cookie header")
        try:
            return r.json()
        except Exception as e:  # noqa: BLE001
            raise RuntimeError(f"bad JSON from {what}: {e}") from e

    def _get_json(self, c: httpx.Client, path: str, params: dict | None = None) -> dict | list:
        r = c.get(path, params=params)
        if r.status_code == 429:
            time.sleep(3)
            r = c.get(path, params=params)
        return self._ensure_json(r, path)

    # -- status ---------------------------------------------------------------
    @abc.abstractmethod
    def _check_session(self, c: httpx.Client) -> tuple[str, str]:
        """Verify the cookie; return (who, detail). Raise if not authenticated."""

    def status(self) -> dict:
        cfg = self.config()
        if not (cfg.get("cookie") or "").strip():
            return {"authenticated": False, "who": "", "detail": "No cookie set"}
        try:
            with self._client() as c:
                who, detail = self._check_session(c)
                return {"authenticated": True, "who": who, "detail": detail}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}
