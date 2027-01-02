"""Hacker News connector.

Enumeration uses the official Algolia search API (no auth needed) — every story
you submitted and comment you wrote. Deletion uses HN's "hide" link with your
news.ycombinator.com session cookie: a hidden item is invisible to everyone but
you. (HN only allows *true* deletion within 2 hours of posting and only when the
item has no replies — hiding is the durable option, which is what this does.)
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

import httpx

from ..browser import user_agent
from ..filters import Filter
from .base import Connector, Item

SITE = "https://news.ycombinator.com"
ALGOLIA = "https://hn.algolia.com/api/v1"
UA = user_agent()
_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"[ \t]*\n[ \t]*")


def _strip_html(s: str) -> str:
    """Algolia returns comment_text as HTML (<p>, <a>, <i>...). Flatten to text."""
    s = re.sub(r"<br\s*/?>", "\n", s or "")
    s = _TAG_RE.sub("", s)
    s = s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
    s = s.replace("&#x27;", "'").replace("&quot;", '"').replace("&nbsp;", " ")
    return _WS_RE.sub("\n", s).strip()


class HackerNewsConnector(Connector):
    name = "hackernews"
    display_name = "Hacker News"
    handoff_url = "https://news.ycombinator.com/login"  # round 25: the login form itself, no navigation needed
    kinds = ["story", "comment"]
    login_hint = (
        "Enter your HN username. For deletion, paste your news.ycombinator.com session "
        "cookie: log in on Hacker News, DevTools (F12) → Application → Cookies → copy the "
        "full value of the `comment` cookie (or paste the whole Cookie header). Scanning works "
        "without the cookie; deleting needs it. Note: HN's 'hide' makes items invisible to "
        "everyone but you — true deletion is only possible within 2 hours of posting."
    )
    auth_fields = [
        ("username", "Hacker News username"),
        ("cookie", "news.ycombinator.com session cookie"),
    ]

    def _cfg(self):
        cfg = self.config()
        user = (cfg.get("username") or "").strip()
        if not user:
            raise RuntimeError("No username set")
        return user, (cfg.get("cookie") or "").strip()

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        user = (cfg.get("username") or "").strip()
        if not user:
            return {"authenticated": False, "who": "", "detail": "No username set"}
        try:
            r = httpx.get(f"{ALGOLIA}/users/{user}", headers={"User-Agent": UA}, timeout=30)
            if r.status_code != 200 or not r.json():
                return {"authenticated": False, "who": "", "detail": f"No HN user named '{user}'"}
            me = r.json()
            detail = ""
            if not cfg.get("cookie"):
                detail = "no session cookie — scanning works, deleting needs the cookie"
            return {"authenticated": True, "who": f"@{user} (karma {me.get('karma', '?')})", "detail": detail}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        user, _ = self._cfg()
        wanted = f.types or set(self.kinds)
        emitted = 0
        with httpx.Client(timeout=30) as c:
            for kind in ("story", "comment"):  # fixed order: stories then comments
                if kind not in wanted:
                    continue
                page, batch = 0, True
                while batch:
                    r = c.get(
                        f"{ALGOLIA}/search_by_date",
                        params={"tags": f"{kind},author_{user}", "hitsPerPage": 100, "page": page},
                        headers={"User-Agent": UA},
                    )
                    r.raise_for_status()
                    data = r.json()
                    hits = data.get("hits") or []
                    if not hits:
                        break
                    for h in hits:
                        ts = datetime.fromtimestamp(int(h["created_at_i"]), tz=timezone.utc)
                        if kind == "story":
                            text = (h.get("title") or "").strip()
                            if h.get("url"):
                                text += f"\n{h['url']}"
                        else:
                            text = _strip_html(h.get("comment_text") or "")
                        item = Item(
                            id=str(h["objectID"]),
                            platform=self.name,
                            kind=kind,
                            text=text[:1000],
                            created_at=ts,
                            url=f"{SITE}/item?id={h['objectID']}",
                            extra={"created_at_i": int(h["created_at_i"]),
                                   **({"story_title": h.get("story_title")} if kind == "comment" else {})},
                        )
                        if f.matches(item):
                            emitted += 1
                            yield item
                            if progress:
                                progress(emitted)
                            if f.max_items and emitted >= f.max_items:
                                return
                    batch = len(hits) == 100
                    page += 1
                    time.sleep(0.4)
                    if f.since and float(hits[-1]["created_at_i"]) < f._parse(f.since).timestamp():
                        break

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        user, cookie = self._cfg()
        if not cookie:
            raise RuntimeError("No session cookie set — cannot hide items")
        r = httpx.get(
            f"{SITE}/r",
            params={"asg": 1, "item": item.id, "time": item.extra.get("created_at_i", "")},
            headers={"User-Agent": UA, "Cookie": cookie, "Referer": item.url or SITE},
            timeout=30,
            follow_redirects=False,
        )
        # success: 302 back to the item page. Not logged in: 302 to /login.
        loc = r.headers.get("location", "")
        if r.status_code == 302 and "/login" in loc:
            raise RuntimeError("Session cookie not recognized — HN thinks you're logged out")
        if r.status_code >= 400:
            if r.status_code == 404:
                return  # already gone
            raise RuntimeError(f"HN hide failed: HTTP {r.status_code}")
