"""DeviantArt connector.

Official API v1 with your own free app (deviantart.com/developers/register —
register as a *Public* app, add redirect URI <base>/auth/deviantart (base = LTHEAN_PUBLIC_BASE or PORT; default port 4040);
no client secret needed — PKCE flow). Lists your deviations, journals and the
art you've favourited; deletes each outright. Optionally also scans comments
you wrote on your own deviations (toggle in the Connect dialog).
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from urllib.parse import urlencode

import httpx

from ..browser import user_agent
from ..filters import Filter
from .base import Connector, Item, pkce_pair, redirect_base, redirect_uri

AUTH = "https://www.deviantart.com/oauth2/authorize"
TOKEN = "https://www.deviantart.com/oauth2/token"
API = "https://www.deviantart.com/developers/api/v1/oauth2"
SCOPES = ["basic", "deviations", "journals", "favorites", "deviation_comments"]


class DeviantArtConnector(Connector):
    name = "deviantart"
    display_name = "DeviantArt"
    kinds = ["deviation", "journal", "favorite", "comment"]
    delete_delay = 0.5
    login_hint = (
        "Register a free app at deviantart.com/developers/register (type 'Public', redirect URI "
        f"{redirect_base()}/auth/deviantart) and paste its client id here — no secret needed (PKCE). "
        "After saving, click Authorize. Tokens last 1 h; they auto-refresh from the stored refresh token."
    )
    auth_fields = [
        ("client_id", "App client id"),
        ("scan_comments", "Also scan comments you wrote on your deviations (slow — one request per deviation)"),
    ]

    # -- oauth -------------------------------------------------------------------
    def auth_url(self, state: str) -> str:
        cfg = self.config()
        verifier, challenge = pkce_pair()
        cfg.update({"oauth_state": state, "code_verifier": verifier})
        self.save_config(cfg)
        params = {
            "response_type": "code",
            "client_id": cfg["client_id"],
            "redirect_uri": redirect_uri("/auth/deviantart"),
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
            "redirect_uri": redirect_uri("/auth/deviantart"),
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
        if int(cfg.get("token_expires") or 0) < time.time() + 60 and cfg.get("refresh_token"):
            r = httpx.post(TOKEN, data={
                "grant_type": "refresh_token",
                "client_id": cfg["client_id"],
                "refresh_token": cfg["refresh_token"],
            }, headers={"User-Agent": user_agent()}, timeout=30)
            if r.status_code == 200:
                self._store_tokens(r.json())
                tok = r.json()["access_token"]
            else:
                raise RuntimeError("DeviantArt token refresh failed — click Authorize again")
        return {"Authorization": f"Bearer {tok}", "User-Agent": user_agent()}

    # -- status ---------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("access_token"):
            return {"authenticated": False, "who": "", "detail": "no token yet — click Authorize"}
        try:
            r = httpx.get(f"{API}/user", headers=self._headers(), timeout=30)
            if r.status_code == 401:
                return {"authenticated": False, "who": "", "detail": "token expired — click Authorize again"}
            r.raise_for_status()
            me = r.json()
            return {"authenticated": True, "who": me.get("username", "?"), "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    @staticmethod
    def _ts_ms(v) -> datetime | None:
        try:
            return datetime.fromtimestamp(int(v) / 1000, tz=timezone.utc)
        except (TypeError, ValueError):
            return None

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        me_username = None
        c = httpx.Client(timeout=30)
        try:
            r = c.get(f"{API}/user", headers=self._headers())
            if r.status_code == 401:
                raise RuntimeError("DeviantArt token expired — click Authorize again")
            r.raise_for_status()
            me_username = r.json().get("username")

            def paged(path: str, key: str):
                """Yield (entry, has_more) pages for an offset-paginated list endpoint."""
                offset = 0
                while True:
                    rr = c.get(f"{API}{path}", params={"limit": 24, "offset": offset}, headers=self._headers())
                    if rr.status_code == 401:
                        raise RuntimeError("DeviantArt token expired — click Authorize again")
                    rr.raise_for_status()
                    d = rr.json()
                    items = d.get(key) or []
                    for e in items:
                        yield e
                    offset += len(items)
                    if not d.get("hasMore") or not items:
                        return
                    time.sleep(0.3)

            # deviations
            for dv in paged("/user/deviations", "deviations"):
                ts = self._ts_ms(dv.get("deviatedAt"))
                item = Item(
                    id=f"deviation:{dv['id']}",
                    platform=self.name,
                    kind="deviation",
                    text=(f"Deviation: {dv.get('title', '?')}\n{(dv.get('description') or '').strip()}").strip()[:1000],
                    created_at=ts or datetime.now(timezone.utc),
                    url=dv.get("deviationUrl") or f"https://deviantart.com/{me_username}/art/{dv['id']}",
                    extra={"deviation_id": dv["id"]},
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

            # journals
            for j in paged("/user/journals", "journals"):
                ts = None
                dp = j.get("datePosted")
                if isinstance(dp, str):
                    try:
                        ts = datetime.fromisoformat(dp.replace("Z", "+00:00"))
                    except ValueError:
                        pass
                item = Item(
                    id=f"journal:{j['id']}",
                    platform=self.name,
                    kind="journal",
                    text=(f"Journal: {j.get('title', '?')}\n{(j.get('description') or '').strip()}").strip()[:1000],
                    created_at=ts or datetime.now(timezone.utc),
                    url=j.get("url", ""),
                    extra={"journal_id": j["id"]},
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

            # favourites (art you've favourited — newest first)
            for fv in paged("/user/favorites", "favorites"):
                dv = fv.get("deviation") or {}
                ts = self._ts_ms(dv.get("deviatedAt"))
                item = Item(
                    id=f"favorite:{dv.get('id')}",
                    platform=self.name,
                    kind="favorite",
                    text=f"Favourited art: {dv.get('title', '?')} by {(dv.get('user') or {}).get('username', '?')}"[:1000],
                    created_at=ts or datetime.now(timezone.utc),
                    url=dv.get("deviationUrl", ""),
                    extra={"deviation_id": dv.get("id")},
                )
                if f.matches(item):
                    emitted += 1
                    yield item
                    if progress:
                        progress(emitted)
                    if f.max_items and emitted >= f.max_items:
                        return

            # comments you wrote on your own deviations (opt-in: one request per deviation)
            if str(self.config().get("scan_comments") or "").lower() in ("1", "true", "yes", "on"):
                for dv in paged("/user/deviations", "deviations"):
                    rr = c.get(f"{API}/deviation/{dv['id']}/comments",
                               params={"limit": 24}, headers=self._headers())
                    if rr.status_code != 200:
                        continue
                    for cm in (rr.json().get("comments") or []):
                        author = ((cm.get("user") or {}).get("username") or "").lower()
                        if me_username and author != me_username.lower():
                            continue
                        ts = self._ts_ms(cm.get("createdAt"))
                        item = Item(
                            id=f"comment:{cm['id']}",
                            platform=self.name,
                            kind="comment",
                            text=(f"Comment on {dv.get('title', '?')}: {(cm.get('body') or '').strip()}").strip()[:1000],
                            created_at=ts or datetime.now(timezone.utc),
                            url=f"https://deviantart.com/{me_username}/art/{dv['id']}",
                            extra={"comment_id": cm["id"]},
                        )
                        if f.matches(item):
                            emitted += 1
                            yield item
                            if progress:
                                progress(emitted)
                            if f.max_items and emitted >= f.max_items:
                                return
                    time.sleep(0.3)
        finally:
            c.close()

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        rid = str(item.extra.get("deviation_id") or item.extra.get("journal_id")
                  or item.extra.get("comment_id") or item.id.split(":", 1)[1])
        path = {"deviation": f"/deviation/{rid}",
                "journal": f"/journal/{rid}",
                "favorite": f"/user/favorites/{rid}",
                "comment": f"/comment/{rid}"}[item.kind]
        r = httpx.delete(f"{API}{path}", headers=self._headers(), timeout=30)
        if r.status_code in (200, 204):
            return
        if r.status_code == 404:
            return  # already gone
        raise RuntimeError(f"DeviantArt delete failed ({r.status_code}): {r.text[:150]}")
