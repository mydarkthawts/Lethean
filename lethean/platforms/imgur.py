"""Imgur connector.

Official API v3 with a user access token: create a client at
api.imgur.com/oauth2/add-client (type 'private', no redirect needed), then in
your browser open  https://api.imgur.com/oauth2/authorize?client_id=<your id>&response_type=token
— the page shows your access token; paste it here. Lists every image and
caption you posted (plus your comments) and deletes them outright.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

from ..browser import user_agent
from ..filters import Filter
from .base import Connector, Item

API = "https://api.imgur.com/3"
UA = user_agent()


class ImgurConnector(Connector):
    name = "imgur"
    display_name = "Imgur"
    kinds = ["image", "comment"]
    delete_delay = 0.4
    login_hint = (
        "Create a client at api.imgur.com/oauth2/add-client (type 'private'), then open "
        "https://api.imgur.com/oauth2/authorize?client_id=<your client id>&response_type=token in your browser — "
        "the resulting page shows an access token; paste it here. If the auto account lookup fails, also paste your Imgur username."
    )
    auth_fields = [
        ("token", "User access token"),
        ("username", "Imgur username (optional — auto-detected from the token)"),
    ]

    # -- config helpers -----------------------------------------------------------
    def _headers(self) -> dict:
        tok = (self.config().get("token") or "").strip()
        if not tok:
            raise RuntimeError("No access token set")
        return {"Authorization": f"Bearer {tok}", "User-Agent": UA}

    def _username(self, c: httpx.Client) -> str:
        cfg = self.config()
        if cfg.get("username"):
            return cfg["username"].strip().lstrip("@")
        r = c.get(f"{API}/me", headers=self._headers())  # undocumented but live endpoint
        if r.status_code == 200:
            try:
                name = (r.json().get("data") or {}).get("name") or (r.json().get("data") or {}).get("username")
            except Exception:  # noqa: BLE001
                name = None
            if name:
                cfg["username"] = name
                self.save_config(cfg)
                return name
        raise RuntimeError(
            "could not detect your Imgur username from the token — paste it in the Connect dialog and retry"
        )

    # -- status ---------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("token"):
            return {"authenticated": False, "who": "", "detail": "No access token set"}
        try:
            with httpx.Client(timeout=30) as c:
                name = self._username(c)
                r = c.get(f"{API}/account/{name}", headers=self._headers())
                if r.status_code == 403:
                    return {"authenticated": False, "who": name, "detail": "token rejected (403) — re-authorize the client"}
                r.raise_for_status()
                d = (r.json().get("data") or {})
                who = f"{name} ({d.get('reputation', '?')} rep)"
                return {"authenticated": True, "who": who, "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        c = httpx.Client(timeout=30)
        try:
            user = self._username(c)

            # images (newest first; page until empty)
            page = 1
            while True:
                r = c.get(f"{API}/account/{user}/images",
                          params={"sort": "time", "page": page}, headers=self._headers())
                if r.status_code == 403:
                    raise RuntimeError("Imgur token rejected (403) — re-authorize the client")
                r.raise_for_status()
                imgs = (r.json().get("data") or [])
                for im in imgs:
                    ts = datetime.fromtimestamp(int(im["datetime"]), tz=timezone.utc) if im.get("datetime") else None
                    item = Item(
                        id=f"image:{im['id']}",
                        platform=self.name,
                        kind="image",
                        text=(f"Image: {im.get('title') or ''} {(im.get('caption') or '').strip()}"
                              f" [{(im.get('album') or {}).get('title', '') if isinstance(im.get('album'), dict) else im.get('album') or ''}]").strip()[:1000],
                        created_at=ts or datetime.now(timezone.utc),
                        url=im.get("link") or f"https://imgur.com/{im['id']}",
                        extra={"image_id": im["id"]},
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
                if len(imgs) < 50:
                    break
                page += 1
                time.sleep(0.3)

            # comments
            page = 1
            while True:
                r = c.get(f"{API}/account/{user}/comments",
                          params={"page": page}, headers=self._headers())
                r.raise_for_status()
                coms = (r.json().get("data") or [])
                for cm in coms:
                    ts = datetime.fromtimestamp(int(cm["datetime"]), tz=timezone.utc) if cm.get("datetime") else None
                    body = cm.get("text") or cm.get("caption") or ""
                    item = Item(
                        id=f"comment:{cm['id']}",
                        platform=self.name,
                        kind="comment",
                        text=f"Comment: {body}".strip()[:1000],
                        created_at=ts or datetime.now(timezone.utc),
                        url=cm.get("url") or f"https://imgur.com/comments/{cm['id']}",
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
                if len(coms) < 25:
                    break
                page += 1
                time.sleep(0.3)
        finally:
            c.close()

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        kind, _, rid = item.id.partition(":")
        r = httpx.delete(f"{API}/{kind}/{rid}", headers=self._headers(), timeout=30)
        if r.status_code in (200, 204):
            return
        if r.status_code == 404:
            return  # already gone
        raise RuntimeError(f"Imgur delete failed ({r.status_code}): {r.text[:150]}")
