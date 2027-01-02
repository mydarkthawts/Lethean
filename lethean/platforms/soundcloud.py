"""SoundCloud connector.

Official API with your own free app: soundcloud.com → You → Apps (or
developers.soundcloud.com) → create an app, add the redirect URI
<base>/auth/soundcloud (base = LTHEAN_PUBLIC_BASE or PORT; default port 4040), and copy its client id + secret.
Uses the OAuth 2.1 PKCE authorization-code flow; tokens are refreshed
automatically from the stored refresh token (single-use).

Enumerates your uploads, liked tracks and comments; deletes each outright.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from urllib.parse import urlencode

import httpx

from ..browser import user_agent
from ..filters import Filter
from .base import Connector, Item, pkce_pair, redirect_base, redirect_uri

AUTH = "https://secure.soundcloud.com/authorize"
TOKEN = "https://secure.soundcloud.com/oauth/token"
API = "https://api.soundcloud.com"
SCOPES = ["non-commercial"]
_LINK_RE = re.compile(r'<([^>]+)>; rel="next"')


class SoundCloudConnector(Connector):
    name = "soundcloud"
    display_name = "SoundCloud"
    kinds = ["track", "liked_track", "comment"]
    delete_delay = 0.4
    login_hint = (
        "Create a free app at soundcloud.com → You → Apps (developers.soundcloud.com) with redirect URI "
        f"{redirect_base()}/auth/soundcloud, then paste its client id + secret here and click Authorize."
    )
    auth_fields = [
        ("client_id", "App client id"),
        ("client_secret", "App client secret"),
    ]

    # -- oauth -------------------------------------------------------------------
    def auth_url(self, state: str) -> str:
        cfg = self.config()
        verifier, challenge = pkce_pair()
        cfg.update({"oauth_state": state, "code_verifier": verifier})
        self.save_config(cfg)
        params = {
            "client_id": cfg["client_id"],
            "redirect_uri": redirect_uri("/auth/soundcloud"),
            "response_type": "code",
            "scope": " ".join(SCOPES),
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        return f"{AUTH}?{urlencode(params)}"

    def handle_callback(self, params: dict) -> dict:
        cfg = self.config()
        if params.get("error"):
            raise RuntimeError(f"{params['error']}: {params.get('error_description', '')}")
        code = (params.get("code") or "").strip()
        state = (params.get("state") or "").strip()
        if not code:
            raise RuntimeError("no authorization code in callback")
        if cfg.get("oauth_state") and state and cfg["oauth_state"] != state:
            raise RuntimeError("state mismatch — try again")
        r = httpx.post(TOKEN, data={
            "grant_type": "authorization_code",
            "client_id": cfg["client_id"],
            "client_secret": cfg.get("client_secret", ""),
            "redirect_uri": redirect_uri("/auth/soundcloud"),
            "code": code,
            "code_verifier": cfg.get("code_verifier", ""),
        }, headers={"User-Agent": user_agent()}, timeout=30)
        r.raise_for_status()
        d = r.json()
        self._store_tokens(d)
        return self.status()

    def _store_tokens(self, d: dict) -> None:
        cfg = self.config()
        cfg.update({"access_token": d["access_token"],
                    "refresh_token": d.get("refresh_token", ""),
                    "token_expires": int(time.time()) + int(d.get("expires_in", 3600))})
        self.save_config(cfg)

    def _headers(self) -> dict:
        cfg = self.config()
        tok = (cfg.get("access_token") or "").strip()
        if not tok:
            raise RuntimeError("not authorized yet — click Authorize first")
        # auto-refresh once when the ~1 h token lapses
        if int(cfg.get("token_expires") or 0) < time.time() + 60 and cfg.get("refresh_token"):
            r = httpx.post(TOKEN, data={
                "grant_type": "refresh_token",
                "client_id": cfg["client_id"],
                "client_secret": cfg.get("client_secret", ""),
                "refresh_token": cfg["refresh_token"],
            }, headers={"User-Agent": user_agent()}, timeout=30)
            if r.status_code == 200:
                self._store_tokens(r.json())
                tok = r.json()["access_token"]
            else:
                raise RuntimeError("SoundCloud token refresh failed — click Authorize again")
        return {"Authorization": f"OAuth {tok}", "User-Agent": user_agent()}

    # -- status ---------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("access_token"):
            return {"authenticated": False, "who": "", "detail": "no token yet — click Authorize"}
        try:
            r = httpx.get(f"{API}/me", headers=self._headers(), timeout=30)
            if r.status_code == 401:
                return {"authenticated": False, "who": "", "detail": "token expired — click Authorize again"}
            r.raise_for_status()
            me = r.json()
            return {"authenticated": True, "who": me.get("username") or me.get("name", "?"), "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    @staticmethod
    def _next(r) -> str | None:
        m = _LINK_RE.search(r.headers.get("link", ""))
        return m.group(1) if m else None

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        c = httpx.Client(timeout=30)
        try:
            def track_item(t: dict, kind: str) -> Item:
                ts = None
                if t.get("created_at"):
                    try:
                        ts = datetime.fromisoformat(t["created_at"].replace("Z", "+00:00"))
                    except ValueError:
                        pass
                owner = (t.get("user") or {}).get("username", "?")
                return Item(
                    id=f"{kind}:{t['id']}",
                    platform=self.name,
                    kind=kind,
                    text=(f"{'Liked track' if kind == 'liked_track' else 'Track'}: {t.get('title', '?')} "
                          f"by {owner} — {(t.get('description') or '').strip()}").strip()[:1000],
                    created_at=ts or datetime.now(timezone.utc),
                    url=t.get("permalink", ""),
                    extra={"track_id": t["id"], **({"owner_id": (t.get('user') or {}).get('id')} if kind == "liked_track" else {})},
                )

            # own uploads (Link-header paging, newest first)
            url, params = f"{API}/me/tracks", {"limit": 50}
            while url:
                r = c.get(url, params=params, headers=self._headers())
                if r.status_code == 401:
                    raise RuntimeError("SoundCloud token expired — click Authorize again")
                r.raise_for_status()
                for t in r.json().get("collection") or []:
                    item = track_item(t, "track")
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                    if item.created_at and f.can_stop(item.created_at):
                        return
                url, params = self._next(r), {}
                time.sleep(0.2)

            # liked tracks
            url, params = f"{API}/me/tracks/likes", {"limit": 50}
            while url:
                r = c.get(url, params=params, headers=self._headers())
                if r.status_code in (403, 404):
                    break  # scope doesn't expose likes — skip gracefully
                r.raise_for_status()
                for t in r.json().get("collection") or []:
                    item = track_item(t, "liked_track")
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                    if item.created_at and f.can_stop(item.created_at):
                        return
                url, params = self._next(r), {}
                time.sleep(0.2)

            # comments you wrote
            url, params = f"{API}/me/comments", {"limit": 30}
            while url:
                r = c.get(url, params=params, headers=self._headers())
                if r.status_code in (403, 404):
                    break
                r.raise_for_status()
                for cm in r.json().get("collection") or []:
                    ts = None
                    if cm.get("created_at"):
                        try:
                            ts = datetime.fromisoformat(cm["created_at"].replace("Z", "+00:00"))
                        except ValueError:
                            pass
                    tr = cm.get("track") or {}
                    item = Item(
                        id=f"comment:{cm['id']}",
                        platform=self.name,
                        kind="comment",
                        text=(f"Comment on {tr.get('title', '?')}: {(cm.get('body') or '').strip()}").strip()[:1000],
                        created_at=ts or datetime.now(timezone.utc),
                        url=cm.get("permalink", ""),
                        extra={"comment_id": cm["id"]},
                    )
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                    if ts and f.can_stop(ts):
                        return
                url, params = self._next(r), {}
                time.sleep(0.2)
        finally:
            c.close()

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        rid = str(item.extra.get("track_id") or item.extra.get("comment_id") or item.id.split(":", 1)[1])
        if item.kind == "comment":
            r = httpx.delete(f"{API}/comments/{rid}", headers=self._headers(), timeout=30)
        elif item.kind == "liked_track":
            owner = str(item.extra.get("owner_id", "me"))
            r = httpx.delete(f"{API}/users/{owner}/tracks/likes/{rid}", headers=self._headers(), timeout=30)
        else:
            r = httpx.delete(f"{API}/tracks/{rid}", headers=self._headers(), timeout=30)
        if r.status_code in (200, 204):
            return
        if r.status_code == 404:
            return  # already gone
        raise RuntimeError(f"SoundCloud delete failed ({r.status_code}): {r.text[:150]}")
