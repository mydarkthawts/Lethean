"""Instagram (instagram.com) connector — Meta's Instagram Graph API, Facebook Login path.

Same token family as the Facebook/Threads connectors: one user access token from a free
developers.facebook.com app, no subscription. The token needs the `instagram_basic` and
`pages_show_list` permissions.

Why Facebook Login (and not the newer "Instagram Login" at graph.instagram.com)? Of Meta's
two API paths, only this one can DELETE your media (`DELETE /{media-id}`) — Instagram Login
is read/publish-only. It does mean your IG account must be a Creator or Business account
linked to a Facebook Page (free switch: Instagram app → Settings → Account type and tools
→ Switch to professional account → Creator).

Setup steps (one time):
  1. Switch the IG account to Creator/Business if it's personal (free, in-app, reversible).
  2. Link that IG account to any Facebook Page you own (Instagram app → Settings →
     Connections/Linked pages, or Meta Business Suite).
  3. developers.facebook.com → Create App (type: Other) → add the *Facebook Login* product.
  4. Open the OAuth dialog once:
       https://www.facebook.com/v23.0/dialog/oauth?client_id=<APP_ID>&redirect_uri=https://developers.facebook.com/tools/explorer&scope=instagram_basic,pages_show_list
     (log in, allow). The redirect page shows an *access token* — copy it.
  5. Paste token (+ app id/secret) into the Login form here. On Connect we auto-upgrade a
     short-lived token to a 60-day long-lived one and resolve your IG account id by walking
     /me/accounts for a Page with a linked Instagram account.

What gets deleted:
  * **Posts you published** — photos, reels and carousel albums (the `media` edge; the API
    exposes up to ~10k most-recent items). DELETE /{media-id}.

Not covered:
  * Comments you left on other people's posts — the old Basic Display `/me/comments` edge was
    sunset in 2025 and the current Graph API only exposes comments *on your own* posts
    (other people's words), not "my comments everywhere".
  * Stories — they expire after 24 h anyway.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

from ..browser import api_headers  # shared browser identity for outbound requests
from ..filters import Filter
from .base import Connector, Item, paging_next, request_with_ratelimit

API = "https://graph.facebook.com/v23.0"
MEDIA_FIELDS = "id,caption,media_type,permalink,timestamp"


def _parse_ts(s: str) -> datetime:
    # '2024-06-01T15:04:05+0000'
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S%z").astimezone(timezone.utc)


class InstagramConnector(Connector):
    name = "instagram"
    display_name = "Instagram"
    kinds = ["post"]
    delete_delay = 0.5
    login_hint = (
        "Token with instagram_basic + pages_show_list scopes (see README for the 2-minute setup). "
        "Your IG account must be Creator/Business and linked to a Facebook Page — Connect walks "
        "/me/accounts to find it automatically. App id/secret upgrade short-lived tokens to 60-day ones."
    )
    auth_fields = [
        ("access_token", "User access token (instagram_basic, pages_show_list)"),
        ("app_id", "App ID (optional — enables 60-day token refresh)"),
        ("app_secret", "App secret (optional)"),
    ]

    # -- setup -----------------------------------------------------------------
    def login(self, payload: dict) -> dict:
        cfg = self.config()
        cfg.update({k: (v or "").strip() for k, v in payload.items() if isinstance(v, str)})
        tok = cfg.get("access_token", "")
        app_id, app_secret = cfg.get("app_id", ""), cfg.get("app_secret", "")
        if tok and app_id and app_secret:
            try:
                r = httpx.get(f"{API}/oauth/access_token", params={
                    "grant_type": "fb_exchange_token",
                    "client_id": app_id,
                    "client_secret": app_secret,
                    "fb_exchange_token": tok,
                }, headers=api_headers(), timeout=30)
                data = r.json()
                if data.get("access_token"):
                    cfg["access_token"] = data["access_token"]
            except Exception:  # noqa: BLE001 — exchange failed; keep the token as-is
                pass
        tok = cfg.get("access_token", "")
        if tok and not cfg.get("ig_user_id"):
            ig = self._resolve_ig_user(tok)
            if ig:
                cfg["ig_user_id"] = ig["id"]
        self.save_config(cfg)
        return self.status()

    def _client(self) -> httpx.Client:
        tok = (self.config().get("access_token") or "").strip()
        if not tok:
            raise RuntimeError("No access token set")
        return httpx.Client(base_url=API, params={"access_token": tok},
                            headers=api_headers(), timeout=30)

    def _resolve_ig_user(self, tok: str) -> dict | None:
        """Walk /me/accounts and return the first Page's linked IG account ({id, username})."""
        with httpx.Client(base_url=API, params={"access_token": tok},
                          headers=api_headers(), timeout=30) as c:
            r = c.get("/me/accounts")
            if r.status_code != 200:
                return None
            for page in (r.json().get("data") or []):
                pid = page.get("id")
                if not pid:
                    continue
                try:
                    rr = c.get(f"/{pid}", params={"fields": "instagram_business_account"})
                except Exception:  # noqa: BLE001 — one page failing shouldn't kill the walk
                    continue
                if rr.status_code != 200:
                    continue
                ig = (rr.json() or {}).get("instagram_business_account") or {}
                if ig.get("id"):
                    return {"id": ig["id"], "username": ""}
        return None

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        tok = (cfg.get("access_token") or "").strip()
        if not tok:
            return {"authenticated": False, "who": "", "detail": "No access token set"}
        ig_id = (cfg.get("ig_user_id") or "").strip()
        try:
            with self._client() as c:
                if not ig_id:
                    ig = self._resolve_ig_user(tok)
                    if not ig:
                        return {"authenticated": False, "who": "", "detail": (
                            "Token OK, but no Facebook Page with a linked Instagram account was found — "
                            "make your IG account Creator/Business, link it to a Facebook Page, then Connect again")}
                    ig_id = ig["id"]
                    cfg["ig_user_id"] = ig_id
                    self.save_config(cfg)
                r = c.get(f"/{ig_id}", params={"fields": "id,username,name"})
                if r.status_code != 200:
                    err = r.json()
                    msg = (err.get("error") or {}).get("message", r.text[:120])
                    return {"authenticated": False, "who": "", "detail": msg[:200]}
                me = r.json()
                uname = me.get("username", "")
                who = f"@{uname}" if uname else (me.get("name") or "")
                return {"authenticated": True, "who": who, "detail": f"ig id {me.get('id', '')}"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        ig_id = (self.config().get("ig_user_id") or "").strip()
        if not ig_id:
            raise RuntimeError("Instagram account not resolved — Connect first")
        target, params = f"/{ig_id}/media", {"limit": 100, "fields": MEDIA_FIELDS}
        with self._client() as c:
            while True:
                r = request_with_ratelimit(c, "GET", target, params=params)
                if r.status_code != 200:
                    err = r.json()
                    raise RuntimeError((err.get("error") or {}).get("message", f"HTTP {r.status_code}"))
                data = r.json()
                for p in data.get("data", []):
                    ts_raw = p.get("timestamp")
                    if not ts_raw:
                        continue
                    ts = _parse_ts(ts_raw)
                    item = Item(
                        id=p["id"],
                        platform=self.name,
                        kind="post",
                        text=(p.get("caption") or "")[:1000],
                        created_at=ts,
                        url=p.get("permalink", ""),
                        extra={"media_type": p.get("media_type", "")},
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
                nxt = paging_next((data.get("paging") or {}).get("next"),
                                  {"limit": 100, "fields": MEDIA_FIELDS})
                if nxt:
                    target, params = nxt
                else:
                    # Newer Graph versions sometimes omit the full next URL — fall back to the raw cursor.
                    after = ((data.get("paging") or {}).get("cursors") or {}).get("after")
                    if not after:
                        break
                    params = {**params, "after": after}
                time.sleep(0.3)

    # -- deletion -------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        with self._client() as c:
            r = request_with_ratelimit(c, "DELETE", f"/{item.id}")
            if r.status_code == 200 and (r.json() or {}).get("success"):
                return
            if r.status_code == 404:
                return  # already gone
            try:
                msg = ((r.json() or {}).get("error") or {}).get("message", f"HTTP {r.status_code}")
            except Exception:  # noqa: BLE001
                msg = f"HTTP {r.status_code}: {r.text[:120]}"
            if r.status_code == 400 and ("not a valid" in msg.lower() or "already deleted" in msg.lower()):
                return  # already gone, reported as 400 by some API versions
            raise RuntimeError(msg[:200])
