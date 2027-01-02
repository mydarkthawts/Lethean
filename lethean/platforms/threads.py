"""Threads (threads.net) connector — Meta's official Threads Graph API.

Same family as the Facebook connector: one user access token, no subscription.
The token needs the `threads_basic` + `threads_delete` permissions, so if your
existing Facebook token was minted with only `user_posts`, re-run the OAuth
dialog once with scope=user_posts,threads_basic,threads_delete (see login hint).
If you leave the token blank here, we fall back to the token stored for the
Facebook connector — which works when it already carries the Threads scopes.

Endpoints (official, free):
  * GET    /me/threads?fields=…&limit=100   — your top-level posts, cursor-paginated
  * GET    /me/replies?fields=…&limit=100   — replies you posted on other people's threads
  * DELETE /{media_id}                      — hard delete ({"success": true}); works on both

Caveats:
  * Delete rate limit is 100/day per account (Meta, shared across posts and replies)
    — delete_delay paces to ~80/h.
  * Replies to your own posts (other people's words) are a different edge
    (/me/threads → has_replies) — not covered here.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

from ..browser import api_headers  # shared browser identity for outbound requests
from ..filters import Filter
from .base import Connector, Item, paging_next, request_with_ratelimit

API = "https://graph.threads.com/v23.0"
FIELDS = "id,media_type,text,permalink,timestamp,shortcode"


def _parse_ts(s: str) -> datetime:
    # '2023-10-17T05:42:03+0000'
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S%z").astimezone(timezone.utc)


class ThreadsConnector(Connector):
    name = "threads"
    display_name = "Threads"
    kinds = ["post", "reply"]
    delete_delay = 0.8
    login_hint = (
        "Same flow as the Facebook connector, but request scope=user_posts,threads_basic,threads_delete in the "
        "OAuth dialog (one time). If your Facebook token already has those scopes, leave this field blank — we'll "
        "reuse the token stored for Facebook."
    )
    auth_fields = [
        ("access_token", "User access token (blank = reuse Facebook's)"),
        ("app_id", "App ID (optional — enables 60-day token refresh)"),
        ("app_secret", "App secret (optional)"),
    ]

    # -- setup -----------------------------------------------------------------
    def _token(self) -> str:
        cfg = self.config()
        tok = (cfg.get("access_token") or "").strip()
        if tok:
            return tok
        fb = self.store.get_config("facebook", self.account) or {}
        return (fb.get("access_token") or "").strip()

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
            except Exception:  # noqa: BLE001 — keep token as-is
                pass
        self.save_config(cfg)
        return self.status()

    def _client(self) -> httpx.Client:
        tok = self._token()
        if not tok:
            raise RuntimeError("No access token set (here or in the Facebook connector)")
        return httpx.Client(base_url=API, params={"access_token": tok},
                            headers=api_headers(), timeout=30)

    # -- status -----------------------------------------------------------------
    def status(self) -> dict:
        if not self._token():
            return {"authenticated": False, "who": "", "detail": "No access token set (here or in Facebook)"}
        try:
            with self._client() as c:
                r = c.get("/me", params={"fields": "id,username"})
                if r.status_code != 200:
                    err = r.json()
                    msg = (err.get("error") or {}).get("message", r.text[:120])
                    if "permission" in msg.lower() or "scope" in msg.lower():
                        msg += " — re-run the OAuth dialog with scope=user_posts,threads_basic,threads_delete"
                    return {"authenticated": False, "who": "", "detail": msg[:200]}
                me = r.json()
                return {"authenticated": True, "who": f"@{me.get('username', '')}".strip("@") or me.get("id", ""),
                        "detail": f"threads id {me.get('id', '')}"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def _iter_edge(self, c: httpx.Client, path: str):
        """Yield raw media dicts from a cursor-paginated /me edge, newest first."""
        target, params = path, {"limit": 100, "fields": FIELDS}
        while True:
            r = request_with_ratelimit(c, "GET", target, params=params)
            if r.status_code != 200:
                err = r.json()
                raise RuntimeError((err.get("error") or {}).get("message", f"HTTP {r.status_code}"))
            data = r.json()
            for p in data.get("data", []):
                yield p
            nxt = paging_next((data.get("paging") or {}).get("next"), {"limit": 100, "fields": FIELDS})
            if not nxt:
                break
            target, params = nxt
            time.sleep(0.3)

    def list_items(self, f: Filter, progress=None):
        emitted = 0
        want_post = not f.types or "post" in f.types
        want_reply = not f.types or "reply" in f.types
        with self._client() as c:
            for edge, kind in (("/me/threads", "post"), ("/me/replies", "reply")):
                if (kind == "post" and not want_post) or (kind == "reply" and not want_reply):
                    continue
                for p in self._iter_edge(c, edge):
                    ts_raw = p.get("timestamp")
                    if not ts_raw:
                        continue
                    ts = _parse_ts(ts_raw)
                    item = Item(
                        id=p["id"],
                        platform=self.name,
                        kind=kind,
                        text=(p.get("text") or "")[:1000],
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
                        break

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
    supports_edit = True  # posts and replies both take a new `message`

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
