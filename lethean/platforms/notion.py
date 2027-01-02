"""Notion connector.

Uses a Notion integration token (notion.so/profile/integrations, or inside a
workspace: Settings → Connections → New). The integration must be *connected to*
each page you want it to see (page … menu → Connections) — that's how Notion's
official API works. Lists pages and the comments on them; deletes by removing
the block/comment.
"""
from __future__ import annotations

import time
from datetime import datetime

import httpx

from ..browser import api_headers
from ..filters import Filter
from .base import Connector, Item

API = "https://api.notion.com/v1"
VERSION = "2022-06-28"
MAX_PAGES = 2000  # comment lookup is one call per page; cap the walk


def _page_title(page: dict) -> str:
    props = page.get("properties") or {}
    for v in props.values():
        if v.get("type") == "title":
            return "".join(t.get("plain_text", "") for t in (v.get("title") or []))
    return "(untitled)"


def _page_url(page: dict) -> str:
    url = page.get("url") or ""
    if url.startswith("http"):
        return url
    return f"https://notion.so/{url.replace('-', '')}"


class NotionConnector(Connector):
    name = "notion"
    display_name = "Notion"
    kinds = ["page", "comment"]
    login_hint = (
        "Create a free internal integration at notion.so/profile/integrations (or in your "
        "workspace: Settings → Connections → New) and paste its token here. Then connect the "
        "integration to the pages you want covered: open the page → … menu → Connections → "
        "your integration. Pages it can't see won't be listed."
    )
    auth_fields = [("token", "Integration token (ntn_…)")]

    def _headers(self) -> dict:
        tok = self.config().get("token", "")
        if not tok:
            raise RuntimeError("No integration token set")
        return {**api_headers(), "Authorization": f"Bearer {tok}", "Notion-Version": VERSION}

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        if not self.config().get("token"):
            return {"authenticated": False, "who": "", "detail": "No token set"}
        try:
            r = httpx.get(f"{API}/users/me", headers=self._headers(), timeout=30)
            if r.status_code == 401:
                return {"authenticated": False, "who": "", "detail": "Token rejected (401) — check it's a valid integration token"}
            r.raise_for_status()
            me = r.json()
            name = (me.get("name") or "").strip() or "integration"
            return {"authenticated": True, "who": name, "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        wanted = f.types or set(self.kinds)
        emitted = 0
        collected: list[tuple[datetime, dict]] = []
        cursor, walked = None, 0
        with httpx.Client(timeout=30) as c:
            while walked < MAX_PAGES:  # collect the page list (needed for comments too)
                body = {"filter": {"property": "object", "value": "page"}, "page_size": 100}
                if cursor:
                    body["start_cursor"] = cursor
                r = c.post(f"{API}/search", json=body, headers=self._headers())
                r.raise_for_status()
                data = r.json()
                for p in data.get("results") or []:
                    ts = datetime.fromisoformat(p["created_time"].replace("Z", "+00:00"))
                    collected.append((ts, p))
                    walked += 1
                cursor = data.get("next_cursor")
                if not cursor:
                    break
                time.sleep(0.3)
        # emit newest-first so date bounds can stop the walk early
        for ts, p in sorted(collected, key=lambda x: x[0], reverse=True):
            if "page" in wanted:
                item = Item(
                    id=p["id"],
                    platform=self.name,
                    kind="page",
                    text=_page_title(p)[:1000],
                    created_at=ts,
                    url=_page_url(p),
                    extra={"parent": (p.get("parent") or {}).get("type", "")},
                )
                if f.matches(item):
                    emitted += 1
                    yield item
                    if progress:
                        progress(emitted)
                    if f.max_items and emitted >= f.max_items:
                        return
            if f.can_stop(ts) and "comment" not in wanted:
                break
        if "comment" in wanted:
            with httpx.Client(timeout=30) as c:
                for _ts, p in sorted(collected, key=lambda x: x[0], reverse=True):
                    if f.max_items and emitted >= f.max_items:
                        return
                    r = c.get(f"{API}/pages/{p['id']}/comments", params={"page_size": 100}, headers=self._headers())
                    if r.status_code == 404:  # page gone or never shared with the integration
                        continue
                    r.raise_for_status()
                    for cm in (r.json().get("results") or []):
                        ts = datetime.fromisoformat(cm["last_edited_time"].replace("Z", "+00:00"))
                        text = "".join(t.get("plain_text", "") for t in (cm.get("rich_text") or []))
                        item = Item(
                            id=cm["id"],
                            platform=self.name,
                            kind="comment",
                            text=text[:1000],
                            created_at=ts,
                            url=_page_url(p),
                            extra={"page_id": p["id"]},
                        )
                        if f.matches(item):
                            emitted += 1
                            yield item
                            if progress:
                                progress(emitted)
                            if f.max_items and emitted >= f.max_items:
                                return
                    time.sleep(0.3)

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        path = "comments" if item.kind == "comment" else "blocks"
        r = httpx.delete(f"{API}/{path}/{item.id}", headers=self._headers(), timeout=30)
        if r.status_code == 404:
            return  # already gone
        r.raise_for_status()
