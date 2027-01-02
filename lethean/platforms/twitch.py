"""Twitch connector.

OAuth2 with your own free Twitch app (dev.twitch.tv → Console → New App → "Other",
redirect <base>/auth/twitch — base = LTHEAN_PUBLIC_BASE or PORT, default port 4040). Lists your clips, past broadcasts
(VODs) and follows; deletes each outright. Talks to the official Helix API.
"""
from __future__ import annotations

import time
from datetime import datetime
from urllib.parse import urlencode

import httpx

from ..browser import user_agent
from ..filters import Filter
from .base import Connector, Item, redirect_base, redirect_uri

AUTH = "https://id.twitch.tv/oauth2/authorize"
TOKEN = "https://id.twitch.tv/oauth2/token"
HELIX = "https://api.twitch.tv/helix"
SCOPES = ["view_clips", "video_edit", "user_follows_read", "user_follows_edit"]


class TwitchConnector(Connector):
    name = "twitch"
    display_name = "Twitch"
    kinds = ["clip", "vod", "follow"]
    login_hint = (
        "Create a free app at dev.twitch.tv → Console → New App (type 'Other', redirect "
        f"{redirect_base()}/auth/twitch) and paste its Client ID + Secret here. After "
        "saving, click Authorize to open the consent page."
    )
    auth_fields = [
        ("client_id", "Client ID"),
        ("client_secret", "Client secret"),
    ]

    # -- oauth -------------------------------------------------------------------
    def auth_url(self, state: str) -> str:
        cfg = self.config()
        params = {
            "response_type": "code",
            "client_id": cfg["client_id"],
            "redirect_uri": redirect_uri("/auth/twitch"),
            "state": state,
            "scope": " ".join(SCOPES),
        }
        return f"{AUTH}?{urlencode(params)}"

    def handle_callback(self, params: dict) -> dict:
        cfg = self.config()
        if params.get("error"):
            raise RuntimeError(params["error"])
        code = (params.get("code") or "").strip()
        state = (params.get("state") or "").strip()
        if not code:
            raise RuntimeError("no authorization code in callback")
        if cfg.get("oauth_state") and state and cfg["oauth_state"] != state:
            raise RuntimeError("state mismatch — try again")
        return self._exchange({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri("/auth/twitch"),
            "client_id": cfg["client_id"],
            "client_secret": cfg.get("client_secret", ""),
        })

    def _exchange(self, data: dict) -> dict:
        r = httpx.post(TOKEN, data=data, headers={"User-Agent": user_agent()}, timeout=30)
        r.raise_for_status()
        d = r.json()
        cfg = self.config()
        cfg.update({
            "access_token": d["access_token"],
            "expires_at": time.time() + int(d.get("expires_in", 3600)),
            "refresh_token": d.get("refresh_token", cfg.get("refresh_token", "")),
        })
        self.save_config(cfg)
        return self.status()

    def _token(self) -> str:
        cfg = self.config()
        tok = cfg.get("access_token")
        if not tok:
            raise RuntimeError("Not authorized yet — click Authorize")
        if time.time() > float(cfg.get("expires_at", 0)) and cfg.get("refresh_token"):
            self._exchange({
                "grant_type": "refresh_token",
                "refresh_token": cfg["refresh_token"],
                "client_id": cfg["client_id"],
            })
            tok = self.config().get("access_token", tok)
        return tok

    def _headers(self) -> dict:
        cfg = self.config()
        return {"Client-Id": cfg["client_id"], "Authorization": f"Bearer {self._token()}",
                "User-Agent": user_agent()}

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("client_id"):
            return {"authenticated": False, "who": "", "detail": "No client id set"}
        if not cfg.get("access_token"):
            return {"authenticated": False, "who": "", "detail": "Credentials saved — click Authorize"}
        try:
            r = httpx.get(f"{HELIX}/users", headers=self._headers(), timeout=30)
            if r.status_code == 401:
                return {"authenticated": False, "who": "", "detail": "Token expired and refresh failed — re-authorize"}
            r.raise_for_status()
            me = (r.json().get("data") or [{}])[0]
            return {"authenticated": True, "who": f"@{me.get('login', '?')}", "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    def _me(self, c: httpx.Client) -> dict:
        r = c.get(f"{HELIX}/users", headers=self._headers())
        r.raise_for_status()
        return (r.json().get("data") or [{}])[0]

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        wanted = f.types or set(self.kinds)
        emitted = 0
        with httpx.Client(timeout=30) as c:
            me = self._me(c)
            me_id = str(me.get("id"))
            if "clip" in wanted:
                for item in self._clips(c, me_id, f):
                    emitted += 1
                    yield item
                    if progress:
                        progress(emitted)
                    if f.max_items and emitted >= f.max_items:
                        return
            if "vod" in wanted:
                for item in self._vods(c, me_id, f):
                    emitted += 1
                    yield item
                    if progress:
                        progress(emitted)
                    if f.max_items and emitted >= f.max_items:
                        return
            if "follow" in wanted:
                for item in self._follows(c, me_id, f):
                    emitted += 1
                    yield item
                    if progress:
                        progress(emitted)
                    if f.max_items and emitted >= f.max_items:
                        return

    def _clips(self, c: httpx.Client, me_id: str, f: Filter):
        cursor = None
        while True:
            params = {"user_id": me_id, "first": 100}
            if cursor:
                params["after"] = cursor
            r = c.get(f"{HELIX}/clips", params=params, headers=self._headers())
            r.raise_for_status()
            data = r.json()
            for cl in data.get("data") or []:
                ts = datetime.fromisoformat(cl["created_at"].replace("Z", "+00:00"))
                item = Item(
                    id=cl["id"],
                    platform=self.name,
                    kind="clip",
                    text=f"{cl.get('title') or ''}\nbroadcast: {cl.get('broadcast_title') or ''}".strip()[:1000],
                    created_at=ts,
                    url=cl.get("url", ""),
                    extra={"broadcaster": cl.get("broadcaster_name", "")},
                )
                if f.matches(item):
                    yield item
                if f.can_stop(ts):
                    return
            cursor = data.get("pagination", {}).get("cursor")
            if not cursor:
                break
            time.sleep(0.3)

    def _vods(self, c: httpx.Client, me_id: str, f: Filter):
        cursor = None
        while True:
            params = {"user_id": me_id, "first": 100, "sort": "desc", "type": "archive"}
            if cursor:
                params["after"] = cursor
            r = c.get(f"{HELIX}/videos", params=params, headers=self._headers())
            r.raise_for_status()
            data = r.json()
            for v in data.get("data") or []:
                ts = datetime.fromisoformat(v["created_at"].replace("Z", "+00:00"))
                item = Item(
                    id=v["id"],
                    platform=self.name,
                    kind="vod",
                    text=f"{v.get('title') or ''}\n{(v.get('description') or '').strip()}".strip()[:1000],
                    created_at=ts,
                    url=v.get("url", ""),
                    extra={"duration": v.get("duration", "")},
                )
                if f.matches(item):
                    yield item
                if f.can_stop(ts):
                    return
            cursor = data.get("pagination", {}).get("cursor")
            if not cursor:
                break
            time.sleep(0.3)

    def _follows(self, c: httpx.Client, me_id: str, f: Filter):
        cursor = None
        while True:
            params = {"from_id": me_id, "first": 100}
            if cursor:
                params["after"] = cursor
            r = c.get(f"{HELIX}/follows", params=params, headers=self._headers())
            r.raise_for_status()
            data = r.json()
            for fl in data.get("data") or []:
                ts = datetime.fromisoformat(fl["created_at"].replace("Z", "+00:00"))
                item = Item(
                    id=fl["target_id"],
                    platform=self.name,
                    kind="follow",
                    text=f"following @{fl.get('target_login', '?')}",
                    created_at=ts,
                    url=f"https://twitch.tv/{fl.get('target_login', '')}",
                    extra={"target_id": fl["target_id"]},
                )
                if f.matches(item):
                    yield item
                if f.can_stop(ts):
                    return
            cursor = data.get("pagination", {}).get("cursor")
            if not cursor:
                break
            time.sleep(0.3)

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        with httpx.Client(timeout=30) as c:
            if item.kind == "clip":
                r = c.delete(f"{HELIX}/clips", params={"id": item.id}, headers=self._headers())
            elif item.kind == "vod":
                r = c.delete(f"{HELIX}/videos", params={"id": item.id}, headers=self._headers())
            else:  # follow
                me = self._me(c)
                r = c.delete(
                    f"{HELIX}/follows",
                    params={"from_id": str(me["id"]), "to_id": item.extra["target_id"]},
                    headers=self._headers(),
                )
        if r.status_code == 404:
            return  # already gone
        r.raise_for_status()
