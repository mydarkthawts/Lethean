"""YouTube (youtube.com) connector — official YouTube Data API v3 with a free API key.

Setup (one time, ~2 minutes):
  1. console.cloud.google.com → new project → "APIs & Services" → enable *YouTube Data API v3*.
  2. Credentials → Create credentials → API key → copy it and paste below.
    (No OAuth consent screen needed — the free quota is 10,000 units/day and a
    full scan of uploads+comments costs a handful.)

What we delete:
  * **Videos you uploaded** — `videos?mine=true`, deleted via DELETE /videos/{id}.
  * **Comments you posted anywhere on YouTube** — `commentThreads?allMine=true`,
    deleted via DELETE /comments/{commentId}. This is usually the big privacy win:
    every public comment you've ever left, on any channel.

Not covered (would need an OAuth token instead of a plain key): likes and
subscriptions. Both are one endpoint away if you ever want them.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

from ..filters import Filter
from .ai_chat_base import parse_ts  # shared tolerant timestamp parser
from ..browser import api_headers  # shared browser identity for outbound requests
from .base import Connector, Item

API = "https://www.googleapis.com/youtube/v3"
PAGE_SIZE = 50


class YouTubeConnector(Connector):
    name = "youtube"
    display_name = "YouTube"
    kinds = ["video", "comment"]
    delete_delay = 0.4
    login_hint = (
        "Free API key: console.cloud.google.com → enable 'YouTube Data API v3' → Credentials → "
        "Create credentials → API key. No OAuth, no consent screen."
    )
    auth_fields = [("api_key", "API key")]

    # -- client -----------------------------------------------------------------
    def _client(self) -> httpx.Client:
        key = (self.config().get("api_key") or "").strip()
        if not key:
            raise RuntimeError("No API key set")
        return httpx.Client(base_url=API, params={"key": key},
                            headers=api_headers(), timeout=30)

    @staticmethod
    def _yt_error(r: httpx.Response) -> str:
        try:
            err = r.json().get("error", {})
            reasons = [e.get("reason", "") for e in err.get("errors", [])]
            if "quotaExceeded" in reasons:
                return ("YouTube daily quota exhausted for this API key — "
                        "try again tomorrow (quota resets at midnight PT)")
            return f"{err.get('message', '')} (code {r.status_code})"
        except Exception:  # noqa: BLE001
            return f"HTTP {r.status_code}: {r.text[:120]}"

    # -- status -----------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not (cfg.get("api_key") or "").strip():
            return {"authenticated": False, "who": "", "detail": "No API key set"}
        try:
            with self._client() as c:
                r = c.get("/channels", params={"part": "snippet", "mine": "true"})
                if r.status_code != 200:
                    return {"authenticated": False, "who": "", "detail": self._yt_error(r)[:200]}
                data = r.json()
                items = data.get("items") or []
                if not items:
                    return {"authenticated": False, "who": "", "detail": "no channel found for this key"}
                sn = items[0].get("snippet", {})
                return {"authenticated": True, "who": sn.get("title", ""),
                        "detail": f"channel {items[0].get('id', '')}"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def _iter_videos(self, c: httpx.Client):
        page_token = None
        while True:
            params = {"part": "snippet,status", "mine": "true", "maxResults": PAGE_SIZE,
                      "order": "date"}
            if page_token:
                params["pageToken"] = page_token
            r = c.get("/videos", params=params)
            if r.status_code != 200:
                raise RuntimeError(self._yt_error(r))
            data = r.json()
            for v in data.get("items", []):
                sn = v.get("snippet", {})
                yield {
                    "id": v["id"],
                    "title": sn.get("title", ""),
                    "description": sn.get("description", ""),
                    "published_at": sn.get("publishedAt"),
                }
            page_token = data.get("nextPageToken")
            if not page_token:
                break
            time.sleep(0.2)

    def _iter_comments(self, c: httpx.Client):
        page_token = None
        while True:
            params = {"part": "snippet", "allMine": "true", "maxResults": PAGE_SIZE,
                      "order": "time"}
            if page_token:
                params["pageToken"] = page_token
            r = c.get("/commentThreads", params=params)
            if r.status_code != 200:
                raise RuntimeError(self._yt_error(r))
            data = r.json()
            for th in data.get("items", []):
                top = ((th.get("snippet") or {}).get("topLevelComment") or {})
                cs = top.get("snippet") or {}
                comment = cs.get("comment") or {}
                yield {
                    "id": top.get("id", ""),
                    "text": comment.get("textDisplay", ""),
                    "video_title": cs.get("videoTitle", ""),
                    "video_id": cs.get("videoId", ""),
                    "published_at": cs.get("publishedAt"),
                }
            page_token = data.get("nextPageToken")
            if not page_token:
                break
            time.sleep(0.2)

    def list_items(self, f: Filter, progress=None):
        emitted = 0
        want_video = not f.types or "video" in f.types
        want_comment = not f.types or "comment" in f.types
        with self._client() as c:
            if want_video:
                for v in self._iter_videos(c):
                    ts = parse_ts(v["published_at"]) or datetime.now(timezone.utc)
                    item = Item(
                        id=v["id"],
                        platform=self.name,
                        kind="video",
                        text=f"{v['title']}\n{v['description']}".strip()[:1000],
                        created_at=ts,
                        url=f"https://youtu.be/{v['id']}",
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
            if want_comment:
                for cm in self._iter_comments(c):
                    ts = parse_ts(cm["published_at"]) or datetime.now(timezone.utc)
                    text = f"{cm['text']}  [on: {cm['video_title']}]".strip()
                    item = Item(
                        id=cm["id"],
                        platform=self.name,
                        kind="comment",
                        text=text[:1000],
                        created_at=ts,
                        url=f"https://www.youtube.com/watch?v={cm['video_id']}",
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
            path = "/videos" if item.kind == "video" else "/comments"
            r = c.delete(f"{path}/{item.id}")
            if r.status_code in (200, 204):
                return
            if r.status_code == 404:
                return  # already gone
            raise RuntimeError(self._yt_error(r))
