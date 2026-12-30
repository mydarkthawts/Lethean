"""Strava connector.

Official API v3 with your own free app (strava.com/settings/api — create an
application, set the callback domain to your server's host:port — default port 4040,
or LTHEAN_PUBLIC_BASE/PORT if you run elsewhere). Lists your activities
and the athletes you follow; deletes each outright.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from urllib.parse import urlencode

import httpx

from ..browser import user_agent
from ..filters import Filter
from .base import Connector, Item, redirect_base, redirect_uri

AUTH = "https://www.strava.com/oauth/authorize"
TOKEN = "https://www.strava.com/oauth/token"
API = "https://api.strava.com/api/v3"
SCOPES = ["read", "write"]


class StravaConnector(Connector):
    name = "strava"
    display_name = "Strava"
    kinds = ["activity", "follow"]
    delete_delay = 0.5
    login_hint = (
        f"Create a free app at strava.com/settings/api (name it anything, callback domain '{redirect_base().split('://')[-1]}') and "
        "paste its Client ID + Secret here. After saving, click Authorize to sign in once."
    )
    auth_fields = [
        ("client_id", "App Client ID"),
        ("client_secret", "App Client Secret"),
    ]

    # -- oauth -------------------------------------------------------------------
    def auth_url(self, state: str) -> str:
        cfg = self.config()
        params = {
            "response_type": "code",
            "client_id": cfg["client_id"],
            "redirect_uri": redirect_uri("/auth/strava"),
            "state": state,
            "approval_prompt": "auto",
            "scope": ",".join(SCOPES),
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
        r = httpx.post(TOKEN, data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": cfg["client_id"],
            "client_secret": cfg.get("client_secret", ""),
        }, headers={"User-Agent": user_agent()}, timeout=30)
        r.raise_for_status()
        d = r.json()
        cfg.update({"access_token": d["access_token"]})
        self.save_config(cfg)
        return self.status()

    # -- config helpers -----------------------------------------------------------
    def _headers(self) -> dict:
        tok = (self.config().get("access_token") or "").strip()
        if not tok:
            raise RuntimeError("not authorized yet — click Authorize first")
        return {"Authorization": f"Bearer {tok}", "User-Agent": user_agent()}

    # -- status ---------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("access_token"):
            return {"authenticated": False, "who": "", "detail": "no token yet — click Authorize"}
        try:
            r = httpx.get(f"{API}/athlete", headers=self._headers(), timeout=30)
            if r.status_code == 401:
                return {"authenticated": False, "who": "", "detail": "token expired — re-authorize"}
            r.raise_for_status()
            a = r.json()
            who = f"{a.get('username', '?')} ({a.get('athlete_type') or 'athlete'})"
            return {"authenticated": True, "who": who, "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        c = httpx.Client(timeout=30)
        try:
            # activities (page until an empty page comes back)
            page = 1
            while True:
                r = c.get(f"{API}/athlete/activities",
                          params={"per_page": 100, "page": page}, headers=self._headers())
                if r.status_code == 401:
                    raise RuntimeError("Strava token expired — re-authorize")
                r.raise_for_status()
                acts = r.json()
                for a in acts:
                    ts = datetime.fromisoformat(a["start_date_local"].replace("Z", "+00:00")) \
                        if a.get("start_date_local") else None
                    if ts is None and a.get("start_date"):
                        ts = datetime.fromtimestamp(int(a["start_date"]), tz=timezone.utc)
                    item = Item(
                        id=f"activity:{a['id']}",
                        platform=self.name,
                        kind="activity",
                        text=(f"{a.get('name', 'Untitled activity')} [{a.get('type', '?')}] "
                              f"{(a.get('description') or '').strip()}" ).strip()[:1000],
                        created_at=ts or datetime.now(timezone.utc),
                        url=f"https://www.strava.com/activities/{a['id']}",
                        extra={"activity_id": a["id"], "distance_km": round((a.get("distance") or 0) / 1000, 2)},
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
                if len(acts) < 100:  # last page (Strava may also return short pages — keep going only when full)
                    break
                page += 1
                time.sleep(0.3)

            # followed athletes
            r = c.get(f"{API}/athletes/following", params={"per_page": 50}, headers=self._headers())
            r.raise_for_status()
            for a in r.json():
                item = Item(
                    id=f"follow:{a['id']}",
                    platform=self.name,
                    kind="follow",
                    text=f"Following athlete: {a.get('display_name', '?')} (@{a.get('username', '?')})"[:1000],
                    created_at=datetime.now(timezone.utc),  # Strava gives no follow date
                    url=f"https://www.strava.com/athletes/{a['id']}",
                    extra={"athlete_id": a["id"]},
                )
                if f.matches(item):
                    emitted += 1
                    yield item
                    if progress:
                        progress(emitted)
                    if f.max_items and emitted >= f.max_items:
                        return
        finally:
            c.close()

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        kind, _, rid = item.id.partition(":")
        url = {"activity": f"{API}/activities/{rid}", "follow": f"{API}/athletes/{rid}/follower"}[kind]
        r = httpx.delete(url, headers=self._headers(), timeout=30)
        if r.status_code in (200, 204):
            return
        if r.status_code == 404:
            return  # already gone
        raise RuntimeError(f"Strava delete failed ({r.status_code}): {r.text[:150]}")
