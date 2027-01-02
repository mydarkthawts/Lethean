"""Facebook connector — Graph API with your own user access token.

No subscription: you create a free app at developers.facebook.com
(2 minutes), authorize it once for the `user_posts` permission, and paste the
resulting token here. If you also paste the app id + secret, this connector
auto-exchanges a short-lived (1 hour) token into a long-lived (60 day) one on
login — same trick the official SDKs use.

Setup steps (one time):
  1. developers.facebook.com → "Create App" → type: Other (or Business).
  2. Note the App ID + App Secret from Settings → Basic.
  3. Open the OAuth dialog once in your browser:
       https://www.facebook.com/v23.0/dialog/oauth?client_id=<APP_ID>&redirect_uri=https://developers.facebook.com/tools/explorer&scope=user_posts
     (log in, allow). The redirect lands on a page showing an *access token* — copy it.
  4. Paste token + app id + secret into the Login form here.

Scans your own timeline posts (`/me/feed`) and the comments you left on
other people's posts (`/me/comments`). Group posts and Page posts you
manage are separate Graph nodes — add them later if you need them.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

from ..browser import api_headers  # shared browser identity for outbound requests
from ..filters import Filter
from .base import Connector, Item, paging_next, request_with_ratelimit

API = "https://graph.facebook.com/v23.0"


def _parse_ts(s: str) -> datetime:
    # '2023-01-01T12:00:00+0000'
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S%z").astimezone(timezone.utc)


class FacebookConnector(Connector):
    name = "facebook"
    display_name = "Facebook"
    kinds = ["post", "comment"]
    delete_delay = 0.5
    login_hint = (
        "Paste a user access token with the user_posts permission (see README for the 2-minute "
        "setup). If you paste the app id + secret too, short-lived tokens are upgraded to "
        "60-day long-lived tokens automatically."
    )
    auth_fields = [
        ("access_token", "User access token"),
        ("app_id", "App ID (optional — enables token refresh)"),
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
                    cfg["token_expires"] = data.get("expires_in", "")
            except Exception:  # noqa: BLE001 — exchange failed; keep the token as-is
                pass
        self.save_config(cfg)
        return self.status()

    def _client(self) -> httpx.Client:
        tok = self.config().get("access_token", "")
        if not tok:
            raise RuntimeError("No access token set")
        return httpx.Client(base_url=API, params={"access_token": tok},
                            headers=api_headers(), timeout=30)

    # -- status -----------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("access_token"):
            return {"authenticated": False, "who": "", "detail": "No access token set"}
        try:
            with self._client() as c:
                r = c.get("/me", params={"fields": "id,name"})
                if r.status_code != 200:
                    err = r.json()
                    msg = (err.get("error") or {}).get("message", r.text[:120])
                    return {"authenticated": False, "who": "", "detail": f"{msg}"}
                me = r.json()
                return {"authenticated": True, "who": me.get("name", ""), "detail": f"fb id {me.get('id', '')}"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        wanted = f.types or {"post", "comment"}
        if "post" in wanted:
            yield from self._list_posts(f, progress)
        if "comment" in wanted:
            yield from self._list_comments(f, progress)

    def _list_posts(self, f: Filter, progress=None):
        emitted = 0
        target, params = "/me/feed", {
            "limit": 50,
            "fields": "id,created_time,message,permalink_url,type",
        }
        with self._client() as c:
            while True:
                r = request_with_ratelimit(c, "GET", target, params=params)
                if r.status_code != 200:
                    err = r.json()
                    raise RuntimeError((err.get("error") or {}).get("message", f"HTTP {r.status_code}"))
                data = r.json()
                posts = data.get("data", [])
                for p in posts:
                    if not p.get("created_time"):
                        continue
                    ts = _parse_ts(p["created_time"])
                    item = Item(
                        id=p["id"],
                        platform=self.name,
                        kind="post",
                        text=(p.get("message") or "")[:1000],
                        created_at=ts,
                        url=p.get("permalink_url", ""),
                        extra={"type": p.get("type", "")},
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
                nxt = paging_next((data.get("paging") or {}).get("next"), {
                    "limit": 50,
                    "fields": "id,created_time,message,permalink_url,type",
                })
                if not nxt:
                    break
                target, params = nxt
                time.sleep(0.3)

    def _list_comments(self, f: Filter, progress=None):
        """Comments you left on other people's posts — GET /me/comments.

        Same user_posts permission as the feed; comment ids look like
        '123456789_987654321' (postid_commentid) and delete via the same
        DELETE /{id} call as posts.
        """
        emitted = 0
        target, params = "/me/comments", {
            "limit": 100,
            "fields": "id,message,created_time,from,post{id,permalink_url}",
        }
        with self._client() as c:
            while True:
                r = request_with_ratelimit(c, "GET", target, params=params)
                if r.status_code != 200:
                    err = r.json()
                    raise RuntimeError((err.get("error") or {}).get("message", f"HTTP {r.status_code}"))
                data = r.json()
                for cm in data.get("data", []):
                    if not cm.get("created_time"):
                        continue
                    ts = _parse_ts(cm["created_time"])
                    post = cm.get("post") or {}
                    item = Item(
                        id=cm["id"],
                        platform=self.name,
                        kind="comment",
                        text=(cm.get("message") or "")[:1000],
                        created_at=ts,
                        url=post.get("permalink_url", ""),
                        extra={"post_id": post.get("id", "")},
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
                nxt = paging_next((data.get("paging") or {}).get("next"), {
                    "limit": 100,
                    "fields": "id,message,created_time,from,post{id,permalink_url}",
                })
                if not nxt:
                    break
                target, params = nxt
                time.sleep(0.3)

    # -- deletion -------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        with self._client() as c:
            r = request_with_ratelimit(c, "DELETE", f"/{item.id}")
            if r.status_code == 200 and r.json().get("success"):
                return
            if r.status_code == 404:
                return  # already gone
            err = r.json()
            msg = (err.get("error") or {}).get("message", f"HTTP {r.status_code}")
            raise RuntimeError(msg[:200])

    # -- edit (anonymize in place) -------------------------------------------------
    supports_edit = True  # posts and comments both take a new `message`

    def edit_item(self, item: Item, text: str) -> None:
        with self._client() as c:
            r = request_with_ratelimit(c, "POST", f"/{item.id}", params={"message": text})
            if r.status_code == 200 and (r.json().get("success") or r.json().get("id")):
                return
            if r.status_code == 404:
                return  # already gone
            err = r.json()
            msg = (err.get("error") or {}).get("message", f"HTTP {r.status_code}")
            raise RuntimeError(msg[:200])