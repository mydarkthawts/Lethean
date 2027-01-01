"""Facebook Pages (Business) connector — posts made *as a Page*, via Graph API.

The regular Facebook connector covers your personal timeline and the comments
you leave. This one covers the other half of your Meta footprint: everything
published under a Page you manage (business, brand, team, fan page).

Setup (same 2-minute app as the Facebook connector):
  1. Use the same user access token you use for the Facebook connector — it
     must also have `pages_read_engagement` + `pages_manage_posts` (add both
     to the OAuth scope; existing tokens can be re-authorized in Graph API
     Explorer). If you'd rather paste a *Page* token directly, that works too.
  2. Paste your Page's ID or @username. Leave it empty and the connector will
     list the Pages your token manages and pick the first one (status shows
     which; re-login with a different page_id to switch).

Enumeration reads `/{page}/feed` (posts published as the Page); deletion is
the same `DELETE /{post_id}` call as personal posts, which works because the
token acts on behalf of the Page.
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


class FacebookPagesConnector(Connector):
    name = "facebookpages"
    display_name = "Facebook Pages"
    kinds = ["post"]
    delete_delay = 0.5
    login_hint = (
        "Paste the same user access token as your Facebook connector (it needs pages_read_engagement + "
        "pages_manage_posts) plus your Page ID or @username — leave the page field empty to auto-detect "
        "the first Page your token manages. A Page token works too."
    )
    auth_fields = [
        ("access_token", "User access token (same one as the Facebook connector)"),
        ("page_id", "Page ID or @username (optional — auto-detected if left empty)"),
    ]

    # -- setup -----------------------------------------------------------------
    def login(self, payload: dict) -> dict:
        cfg = self.config()
        cfg.update({k: (v or "").strip() for k, v in payload.items() if isinstance(v, str)})
        tok = cfg.get("access_token", "")
        app_id, app_secret = cfg.get("app_id", ""), cfg.get("app_secret", "")
        if tok and app_id and app_secret:
            try:
                with httpx.Client(headers=api_headers(), timeout=30) as c:
                    r = c.get(f"{API}/oauth/access_token", params={
                        "grant_type": "fb_exchange_token",
                        "client_id": app_id,
                        "client_secret": app_secret,
                        "fb_exchange_token": tok,
                    })
                data = r.json()
                if data.get("access_token"):
                    cfg["access_token"] = data["access_token"]
            except Exception:  # noqa: BLE001 — exchange failed; keep the token as-is
                pass
        # auto-detect a page when none was given
        if tok and not cfg.get("page_id"):
            try:
                with httpx.Client(base_url=API, params={"access_token": tok},
                                  headers=api_headers(), timeout=30) as c:
                    r = c.get("/me", params={"fields": "pages.limit(25){id,name,category}"})
                pages = ((r.json() or {}).get("pages") or {}).get("data") or [] if r.status_code == 200 else []
                if pages:
                    cfg["page_id"] = pages[0]["id"]
                    cfg["page_name"] = pages[0].get("name", "")
            except Exception:  # noqa: BLE001 — no pages permission; user must paste a page id
                pass
        self.save_config(cfg)
        return self.status()

    def _client(self) -> httpx.Client:
        tok = self.config().get("access_token", "")
        if not tok:
            raise RuntimeError("No access token set")
        return httpx.Client(base_url=API, params={"access_token": tok},
                            headers=api_headers(), timeout=30)

    def _page(self) -> str:
        pid = (self.config().get("page_id") or "").strip()
        if not pid:
            raise RuntimeError(
                "No Page set — re-login with your Page ID/@username, or make sure the token has "
                "pages_read_engagement so Pages can be auto-detected"
            )
        return pid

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
                    return {"authenticated": False, "who": "", "detail": msg}
                me = r.json()
            pid = (cfg.get("page_id") or "").strip()
            if not pid:
                # try to find one now
                with self._client() as c:
                    r = c.get("/me", params={"fields": "pages.limit(25){id,name,category}"})
                pages = ((r.json() or {}).get("pages") or {}).get("data") or [] if r.status_code == 200 else []
                if not pages:
                    return {"authenticated": False, "who": me.get("name", ""),
                            "detail": f"Token OK ({me.get('name', '')}) but no Pages found — paste a Page ID/@username"}
                pid = pages[0]["id"]
                cfg["page_id"] = pid
                cfg["page_name"] = pages[0].get("name", "")
                self.save_config(cfg)
            with self._client() as c:
                r = c.get(f"/{pid}", params={"fields": "id,name,category"})
            if r.status_code != 200:
                err = r.json()
                msg = (err.get("error") or {}).get("message", f"HTTP {r.status_code}")
                return {"authenticated": False, "who": me.get("name", ""),
                        "detail": f"Page lookup failed: {msg[:150]}"}
            page = r.json()
            who = page.get("name", pid)
            return {"authenticated": True, "who": who,
                    "detail": f"Posting as Page \"{who}\" (managed by {me.get('name', 'you')})"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        wanted = f.types or {"post"}
        if "post" not in wanted:
            return
        emitted = 0
        target, params = f"/{self._page()}/feed", {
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
    supports_edit = True

    def edit_item(self, item: Item, text: str) -> None:
        with self._client() as c:
            r = request_with_ratelimit(c, "POST", f"/{item.id}", params={"message": text})
            if r.status_code == 200 and (r.json().get("success") or r.json().get("id")):
                return
            if r.status_code == 404:
                return
            err = r.json()
            msg = (err.get("error") or {}).get("message", f"HTTP {r.status_code}")
            raise RuntimeError(msg[:200])
