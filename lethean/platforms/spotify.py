"""Spotify connector.

Official Web API with your own free app (developer.spotify.com → Dashboard →
Create app; no client secret needed — we use the PKCE public-client flow).
Redirect URI must be exactly <base>/auth/spotify (base = LTHEAN_PUBLIC_BASE or
PORT; default port 4040 — see platforms.base.redirect_base).

Enumerates what you've accumulated in your library and deletes it:
  * liked tracks      (GET /v1/me/tracks)          -> un-like
  * playlists         (GET /v1/me/playlists)       -> delete playlist
  * followed artists  (GET /v1/me/following)       -> unfollow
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

AUTH = "https://accounts.spotify.com/authorize"
TOKEN = "https://accounts.spotify.com/api/token"
API = "https://api.spotify.com/v1"
SCOPES = ["user-library-read", "user-library-edit",
          "playlist-read-private", "playlist-modify-private", "playlist-modify-public",
          "follow-read", "follow-modify"]
_LINK_RE = re.compile(r'<([^>]+)>; rel="next"')


class SpotifyConnector(Connector):
    name = "spotify"
    display_name = "Spotify"
    kinds = ["liked_track", "playlist", "follow"]
    delete_delay = 0.4
    login_hint = (
        "Create a free app at developer.spotify.com → Dashboard → Create app (any redirect, then edit it to "
        f"{redirect_base()}/auth/spotify) and paste its Client ID here — no client secret needed (PKCE flow). "
        "After saving, click Authorize. Tokens last ~1 h; re-authorize when the status says expired."
    )
    auth_fields = [("client_id", "Spotify app Client ID")]

    # -- oauth -------------------------------------------------------------------
    def auth_url(self, state: str) -> str:
        cfg = self.config()
        verifier, challenge = pkce_pair()
        cfg.update({"oauth_state": state, "code_verifier": verifier})
        self.save_config(cfg)
        params = {
            "client_id": cfg["client_id"],
            "response_type": "code",
            "redirect_uri": redirect_uri("/auth/spotify"),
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
            "code": code,
            "redirect_uri": redirect_uri("/auth/spotify"),
            "client_id": cfg["client_id"],
            "code_verifier": cfg.get("code_verifier", ""),
        }, headers={"User-Agent": user_agent()}, timeout=30)
        r.raise_for_status()
        d = r.json()
        cfg.update({"access_token": d["access_token"],
                    "token_expires": int(time.time()) + int(d.get("expires_in", 3600))})
        self.save_config(cfg)
        return self.status()

    # -- config helpers -----------------------------------------------------------
    def _headers(self) -> dict:
        cfg = self.config()
        tok = (cfg.get("access_token") or "").strip()
        if not tok:
            raise RuntimeError("not authorized yet — click Authorize first")
        return {"Authorization": f"Bearer {tok}", "User-Agent": user_agent()}

    def _need(self, c: httpx.Client, r) -> dict:
        if r.status_code == 401:
            raise RuntimeError("Spotify token expired — click Authorize again")
        r.raise_for_status()
        return r.json()

    # -- status ---------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("access_token"):
            return {"authenticated": False, "who": "", "detail": "no token yet — click Authorize"}
        try:
            me = self._need(httpx.Client(timeout=30),
                            httpx.get(f"{API}/me", headers=self._headers()))
            return {"authenticated": True, "who": me.get("display_name") or me.get("id", "?"), "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        c = httpx.Client(timeout=30)
        try:
            # liked tracks (Link-header paging)
            url, params = f"{API}/me/tracks", {"limit": 50}
            while url:
                r = c.get(url, params=params, headers=self._headers())
                data = self._need(c, r)
                for t in data.get("items") or []:
                    tr = t.get("track") or {}
                    ts = datetime.fromtimestamp(int(time.time()), tz=timezone.utc)  # Spotify gives no per-track date
                    item = Item(
                        id=f"liked_track:{tr.get('id')}",
                        platform=self.name,
                        kind="liked_track",
                        text=f"Liked: {tr.get('name', '?')} — {', '.join(a.get('name', '') for a in (tr.get('artists') or [])[:3])}"[:1000],
                        created_at=ts,
                        url=tr.get("external_urls", {}).get("spotify", ""),
                        extra={"track_id": tr.get("id")},
                    )
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                url, params = None, {}
                m = _LINK_RE.search(r.headers.get("link", ""))
                if m:
                    url, params = m.group(1), {}
                time.sleep(0.2)

            # playlists
            r = c.get(f"{API}/me/playlists", params={"limit": 100}, headers=self._headers())
            data = self._need(c, r)
            for p in data.get("items") or []:
                ts = datetime.fromisoformat(p["created_at"].replace("Z", "+00:00")) if p.get("created_at") else None
                item = Item(
                    id=f"playlist:{p['id']}",
                    platform=self.name,
                    kind="playlist",
                    text=f"Playlist: {p.get('name', '?')} ({p.get('tracks', {}).get('total', 0)} tracks)"[:1000],
                    created_at=ts or datetime.now(timezone.utc),
                    url=p.get("external_urls", {}).get("spotify", ""),
                    extra={"playlist_id": p["id"]},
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

            # followed artists (Link-header paging)
            url, params = f"{API}/me/following", {"type": "artist", "limit": 200}
            while url:
                r = c.get(url, params=params, headers=self._headers())
                data = self._need(c, r)
                for a in (data.get("artists") or {}).get("items") or []:
                    item = Item(
                        id=f"follow:{a['id']}",
                        platform=self.name,
                        kind="follow",
                        text=f"Following artist: {a.get('name', '?')}"[:1000],
                        created_at=datetime.now(timezone.utc),  # Spotify gives no follow date
                        url=a.get("external_urls", {}).get("spotify", ""),
                        extra={"artist_id": a["id"]},
                    )
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                url, params = None, {}
                m = _LINK_RE.search(r.headers.get("link", ""))
                if m:
                    url, params = m.group(1), {}
                time.sleep(0.2)
        finally:
            c.close()

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        kind, _, rid = item.id.partition(":")
        r = httpx.request(
            {"liked_track": "DELETE", "playlist": "DELETE", "follow": "PUT"}[kind],
            {"liked_track": f"{API}/me/tracks",
             "playlist": f"{API}/playlists/{rid}",
             "follow": f"{API}/me/following"}[kind],
            params={"ids": rid} if kind == "liked_track"
                   else ({"type": "artist", "ids": rid} if kind == "follow" else None),
            headers=self._headers(), timeout=30,
        )
        if r.status_code in (200, 202, 204):
            return
        if r.status_code == 404:
            return  # already gone
        raise RuntimeError(f"Spotify delete failed ({r.status_code}): {r.text[:150]}")
