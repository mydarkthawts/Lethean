"""Bluesky connector.

Uses the AT Protocol's official xrpc API (bsky.social) with your handle + an
app-specific password (Settings → App passwords — these never expire). Your
posts are listed straight from your own repository and deleted by rkey.
"""
from __future__ import annotations

import time
from datetime import datetime

import httpx

from ..filters import Filter
from .base import Connector, Item

XRPC = "https://bsky.social/xrpc"
POST_COLLECTION = "app.bsky.feed.post"
LIKE_COLLECTION = "app.bsky.feed.like"
MEDIA_EMBEDS = {
    "app.bsky.embed.image",
    "app.bsky.embed.images",
    "app.bsky.embed.video",
    "app.bsky.embed.videos",
}


class BlueskyConnector(Connector):
    name = "bluesky"
    display_name = "Bluesky"
    kinds = ["post", "media", "reply", "like"]
    login_hint = (
        "Your Bluesky handle and an app-specific password "
        "(bsky.app → Settings → Security & Privacy → App passwords). An app password is preferred; your main password works too."
    )
    auth_fields = [
        ("handle", "Handle (e.g. you.bsky.social)"),
        ("password", "App-specific password"),
    ]

    def _session(self) -> tuple[str, str]:
        """Return (access_jwt, did). Access JWTs are short-lived, so we mint a fresh one per call."""
        cfg = self.config()
        if not cfg.get("handle") or not cfg.get("password"):
            raise RuntimeError("Handle and app password not configured")
        r = httpx.post(
            f"{XRPC}/com.atproto.server.createSession",
            json={"identifier": cfg["handle"], "password": cfg["password"]},
            timeout=30,
        )
        r.raise_for_status()
        data = r.json()
        return data["accessJwt"], data["did"]

    def _headers(self) -> tuple[dict, str]:
        from ..browser import api_headers
        jwt, did = self._session()
        return {**api_headers(), "Authorization": f"Bearer {jwt}"}, did

    # -- status -----------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("handle") or not cfg.get("password"):
            return {"authenticated": False, "who": "", "detail": "No handle/password set"}
        try:
            jwt, did = self._session()
            return {"authenticated": True, "who": cfg["handle"], "detail": f"did:plc:{did.split(':')[-1][:8]}…"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        wanted = f.types or {"post", "media", "reply", "like"}
        if not wanted.isdisjoint({"post", "media", "reply"}):
            yield from self._list_posts(f, progress)
        if "like" in wanted:
            yield from self._list_likes(f, progress)

    def _list_posts(self, f: Filter, progress=None):
        cfg = self.config()
        headers, did = self._headers()
        emitted = 0
        cursor = None
        with httpx.Client(timeout=30) as c:
            while True:
                body: dict = {"repo": did, "collection": POST_COLLECTION, "limit": 100}
                if cursor:
                    body["cursor"] = cursor
                r = c.post(f"{XRPC}/com.atproto.repo.listRecords", json=body, headers=headers)
                r.raise_for_status()
                data = r.json()
                records = data.get("records") or []
                for rec in records:
                    val = rec.get("value") or {}
                    if val.get("$type") != POST_COLLECTION:
                        continue
                    ts_raw = val.get("createdAt")
                    try:
                        ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                    except (ValueError, AttributeError):
                        continue
                    text = (val.get("text") or "").strip()
                    has_media = any(
                        isinstance(e, dict) and e.get("$type") in MEDIA_EMBEDS
                        for e in (val.get("embeds") or [val.get("embed")]) if e
                    )
                    kind = "reply" if val.get("reply") else ("media" if has_media else "post")
                    item = Item(
                        id=rec.get("uri", ""),
                        platform=self.name,
                        kind=kind,
                        text=text[:1000],
                        created_at=ts,
                        url=f"https://bsky.app/profile/{cfg['handle']}?r={rec.get('rkey', '')}",
                        extra={"did": did, "collection": POST_COLLECTION, "rkey": rec.get("rkey", "")},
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
                cursor = data.get("cursor")
                if not cursor or not records:
                    break
                time.sleep(0.2)

    def _list_likes(self, f: Filter, progress=None):
        """Likes you gave — your own repo's app.bsky.feed.like records (official xrpc)."""
        headers, did = self._headers()
        emitted = 0
        cursor = None
        with httpx.Client(timeout=30) as c:
            while True:
                body: dict = {"repo": did, "collection": LIKE_COLLECTION, "limit": 100}
                if cursor:
                    body["cursor"] = cursor
                r = c.post(f"{XRPC}/com.atproto.repo.listRecords", json=body, headers=headers)
                r.raise_for_status()
                data = r.json()
                records = data.get("records") or []
                for rec in records:
                    val = rec.get("value") or {}
                    if val.get("$type") != LIKE_COLLECTION:
                        continue
                    ts_raw = val.get("indexedAt") or ""
                    try:
                        ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                    except ValueError:
                        continue
                    subject = val.get("subject") or {}
                    sub_uri = subject.get("uri") or ""
                    author_did, _, post_rkey = sub_uri.rpartition("/app.bsky.feed.post/")
                    url = (f"https://bsky.app/profile/{author_did}/post/{post_rkey}"
                           if author_did and post_rkey else "")
                    item = Item(
                        id=rec.get("uri", ""),
                        platform=self.name,
                        kind="like",
                        text=f"liked: {sub_uri[:120]}",
                        created_at=ts,
                        url=url,
                        extra={"did": did, "collection": LIKE_COLLECTION,
                               "rkey": rec.get("rkey", "")},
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
                cursor = data.get("cursor")
                if not cursor or not records:
                    break
                time.sleep(0.2)

    # -- deletion -------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        headers, _ = self._headers()
        r = httpx.post(
            f"{XRPC}/com.atproto.repo.deleteRecord",
            json={
                "repo": item.extra.get("did"),
                "collection": item.extra.get("collection", POST_COLLECTION),
                "rkey": item.extra.get("rkey") or item.id.rsplit("/", 1)[-1],
            },
            headers=headers,
            timeout=30,
        )
        if r.status_code == 200:
            return
        if r.status_code == 400 and "not found" in r.text.lower():
            return  # already gone
        raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
