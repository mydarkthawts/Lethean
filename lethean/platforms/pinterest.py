"""Pinterest connector — the Pins on your boards (created *and* saved).

Official API v5, no scraping. Setup (free, ~2 minutes):
  1. developers.pinterest.com → "Create an app" (any name/description; for
     personal use pick a website type with any URL).
  2. In the app, open the *Access Tokens* tab → "Generate user access token"
     and authorize with at least: pins:read, pins:write, boards:read.
  3. Paste the resulting token here.

Listing uses GET /v5/pins (bookmark-cursor pagination); deletion uses
DELETE /v5/pins/{id} — the same call the web app makes.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

from ..browser import api_headers  # shared browser identity for outbound requests
from ..filters import Filter
from .base import Connector, Item

API = "https://api.pinterest.com/v5"
PAGE_SIZE = 100


def _parse_ts(s: str) -> datetime:
    s = (s or "").strip()
    if not s:
        return datetime.now(timezone.utc)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class PinterestConnector(Connector):
    name = "pinterest"
    display_name = "Pinterest"
    kinds = ["pin"]
    delete_delay = 0.4
    login_hint = (
        "Create a free app at developers.pinterest.com, then in its Access Tokens tab "
        "generate a USER access token (scopes: pins:read, pins:write, boards:read) and paste it here."
    )
    auth_fields = [
        ("access_token", "Pinterest user access token"),
    ]

    # -- helpers ------------------------------------------------------------------
    def _token(self) -> str:
        return (self.config().get("access_token") or "").strip()

    def _client(self) -> httpx.Client:
        tok = self._token()
        return httpx.Client(
            headers={**api_headers(), "Authorization": f"Bearer {tok}"}, timeout=30)

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        if not self._token():
            return {"authenticated": False, "who": "", "detail": "No access token set"}
        try:
            with self._client() as c:
                r = c.get(f"{API}/user_account")
            if r.status_code == 401:
                return {"authenticated": False, "who": "",
                        "detail": "Token rejected (401) — regenerate it with pins:read scope"}
            if r.status_code != 200:
                return {"authenticated": False, "who": "",
                        "detail": f"Pinterest returned HTTP {r.status_code}: {r.text[:120]}"}
            d = r.json()
            who = d.get("username") or "?"
            pins = d.get("pin_count")
            detail = f"{pins} pins on file" if isinstance(pins, int) else "connected"
            return {"authenticated": True, "who": f"@{who}", "detail": detail}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        if "pin" not in (f.types or {"pin"}):
            return
        bookmark: str | None = None
        total = 0
        with self._client() as c:
            while True:
                params = {"page_size": PAGE_SIZE}
                if bookmark:
                    params["bookmark"] = bookmark
                r = c.get(f"{API}/pins", params=params)
                if r.status_code == 401:
                    raise RuntimeError("Pinterest token rejected (401) — check scopes")
                if r.status_code != 200:
                    raise RuntimeError(f"Pinterest list failed: HTTP {r.status_code} {r.text[:150]}")
                j = r.json()
                items = j.get("items") or []
                for p in items:
                    pid = str(p.get("id") or "")
                    if not pid:
                        continue
                    total += 1
                    title = (p.get("title") or "").strip()
                    desc = (p.get("description") or "").strip()
                    created = _parse_ts(p.get("created_at", ""))
                    item = Item(
                        id=pid,
                        platform=self.name,
                        kind="pin",
                        text=(f"{title} — {desc}" if title and desc else (title or desc))[:2000],
                        created_at=created,
                        url=p.get("link") or f"https://www.pinterest.com/pin/{pid}/",
                        extra={"board_id": str(p.get("board_id") or ""),
                               "is_owner": bool(p.get("is_owner", True)),
                               "title": title[:300]},
                    )
                    if f.can_stop(created):
                        return
                    if not f.matches(item):
                        continue
                    yield item
                    if progress:
                        progress(f"pinterest: +1 (total {total})")
                    if f.max_items and total >= f.max_items * 4:
                        return
                bookmark = j.get("bookmark")
                if not bookmark or not items:
                    return
                time.sleep(0.3)

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        with self._client() as c:
            r = c.delete(f"{API}/pins/{item.id}")
        if r.status_code in (200, 204):
            return
        if r.status_code == 404:  # already gone
            return
        raise RuntimeError(f"Pinterest delete failed ({item.id}): HTTP {r.status_code} {r.text[:150]}")
