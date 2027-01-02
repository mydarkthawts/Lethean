"""Medium connector — articles you publish.

No developer app: reading uses Medium's public per-author RSS feed, deletion
uses the same GraphQL endpoint the medium.com web app calls, authenticated
with your session cookie.

Setup:
  * username — your @handle (no @ needed).
  * cookie   — log in to medium.com, DevTools (F12) → Network → reload → click
    any request to medium.com → Request Headers → copy the full `Cookie` value.

Note: the public RSS feed only exposes your recent posts (~20), so very old
articles may need a manual pass; everything it does expose is deletable here.
"""
from __future__ import annotations

import email.utils
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

import httpx

from ..browser import api_headers  # shared browser identity for outbound requests
from ..filters import Filter
from .base import Connector, Item

FEED = "https://medium.com/feed/@{user}"
GRAPHQL = "https://medium.com/_/graphql"


def _parse_rfc822(s: str) -> datetime:
    try:
        dt = email.utils.parsedate_to_datetime((s or "").strip())
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:  # noqa: BLE001
        return datetime.now(timezone.utc)


def _post_id(url: str) -> str:
    # Medium canonical URLs end with the 12-hex post id inside the slug:
    # https://medium.com/@user/some-title-abc123def456?source=rss-...  →  abc123def456
    u = (url or "").split("?")[0].rstrip("/")
    slug = u.split("/")[-1]
    m = re.search(r"([0-9a-f]{12})$", slug)
    return m.group(1) if m else slug


class MediumConnector(Connector):
    name = "medium"
    display_name = "Medium"
    handoff_url = "https://medium.com/me/settings"  # round 25: authenticated page; login wall precedes it
    kinds = ["article"]
    delete_delay = 0.5
    login_hint = (
        "Enter your @handle and paste the full Cookie header from a logged-in "
        "medium.com session (DevTools → Network → Request Headers → Cookie)."
    )
    auth_fields = [
        ("username", "Medium @handle (without @)"),
        ("cookie", "Full Cookie header value (for deletion)"),
    ]

    # -- helpers ------------------------------------------------------------------
    def _headers(self, with_cookie: bool = True) -> dict:
        h = {**api_headers(), "Accept": "application/rss+xml, application/json"}
        if with_cookie and self.config().get("cookie"):
            h["Cookie"] = self.config()["cookie"].strip()
        return h

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        user = (cfg.get("username") or "").strip().lstrip("@")
        if not user:
            return {"authenticated": False, "who": "", "detail": "No handle set"}
        try:
            r = httpx.get(FEED.format(user=user), headers=self._headers(False), timeout=30)
            if r.status_code != 200 or b"<item>" not in r.content:
                return {"authenticated": False, "who": "",
                        "detail": f"No public feed found for @{user}"}
            n = r.content.count(b"<item>")
            detail = f"{n} recent posts on the public feed"
            if not cfg.get("cookie"):
                detail += " — add Cookie header to enable deletion"
            return {"authenticated": True, "who": f"@{user}", "detail": detail}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        if "article" not in (f.types or {"article"}):
            return
        user = (self.config().get("username") or "").strip().lstrip("@")
        try:
            r = httpx.get(FEED.format(user=user), headers=self._headers(False), timeout=30)
            root = ET.fromstring(r.content)
        except Exception as e:  # noqa: BLE001
            if progress:
                progress(f"medium: feed fetch failed: {str(e)[:80]}")
            return
        for item_el in root.iter("item"):
            title = (item_el.findtext("title") or "").strip()
            link = (item_el.findtext("link") or "").strip()
            desc = (item_el.findtext("description") or "").strip()[:2000]
            created = _parse_rfc822(item_el.findtext("pubDate") or "")
            it = Item(
                id=_post_id(link),
                platform=self.name,
                kind="article",
                text=f"{title} — {desc[:300]}",
                created_at=created,
                url=link,
                extra={"title": title},
            )
            if f.matches(it):
                yield it
                if progress:
                    progress(f"medium: +1 ({it.id})")

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        if not self.config().get("cookie"):
            raise RuntimeError("No Cookie header set — add it in the login form to enable deletion")
        payload = {
            "query": "mutation($postId: ID!) { deletePost(postId: $postId) { id } }",
            "variables": {"postId": item.id},
        }
        r = httpx.post(GRAPHQL, json=payload, headers=self._headers(), timeout=30)
        try:
            j = r.json()
        except Exception:  # noqa: BLE001
            raise RuntimeError(f"Medium delete failed ({item.id}): HTTP {r.status_code} {r.text[:100]}")
        if j.get("errors"):
            msg = j["errors"][0].get("message", "unknown error")
            raise RuntimeError(f"Medium delete failed ({item.id}): {msg[:150]}")
