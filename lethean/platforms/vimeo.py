"""Vimeo connector.

Uses a personal access token (vimeo.com → Settings → Apps & APIs → Personal
Access Tokens — tick at least private + delete). Lists your uploaded videos in
upload order and deletes them outright. Vimeo's API is one of the friendlier
documented ones, so this one is boring in the best way.
"""
from __future__ import annotations

import re
import time
from datetime import datetime

import httpx

from ..browser import api_headers
from ..filters import Filter
from .base import Connector, Item

API = "https://api.vimeo.com"
_LINK_RE = re.compile(r'<([^>]+)>; rel="(\w+)"')


class VimeoConnector(Connector):
    name = "vimeo"
    display_name = "Vimeo"
    kinds = ["video"]
    login_hint = (
        "Create a personal access token at vimeo.com → Settings → Apps & APIs → Personal "
        "Access Tokens (scopes: private, delete) and paste it here."
    )
    auth_fields = [("token", "Personal access token")]

    def _headers(self) -> dict:
        tok = self.config().get("token", "")
        if not tok:
            raise RuntimeError("No token set")
        return {**api_headers(), "Authorization": f"Bearer {tok}"}

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        if not self.config().get("token"):
            return {"authenticated": False, "who": "", "detail": "No token set"}
        try:
            r = httpx.get(f"{API}/me", headers=self._headers(), timeout=30)
            if r.status_code == 401:
                return {"authenticated": False, "who": "", "detail": "Token rejected (401) — needs the 'private' scope"}
            r.raise_for_status()
            me = r.json()
            return {"authenticated": True, "who": me.get("name", "?"), "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        url = f"{API}/me/videos"
        params = {"sort": "date_uploaded", "direction": "desc", "per_page": 100}
        with httpx.Client(timeout=30) as c:
            while url:
                r = c.get(url, params=params, headers=self._headers())
                if r.status_code == 401:
                    raise RuntimeError("Token rejected (401) — needs the 'private' scope")
                r.raise_for_status()
                data = r.json()
                for v in data.get("data") or []:
                    ts = datetime.fromisoformat(v["upload_date"].replace("Z", "+00:00"))
                    item = Item(
                        id=str(v["id"]),
                        platform=self.name,
                        kind="video",
                        text=f"{v.get('name') or ''}\n{(v.get('description') or '').strip()}".strip()[:1000],
                        created_at=ts,
                        url=v.get("link", ""),
                        extra={"duration": v.get("duration", 0)},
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
                # Vimeo paginates via Link headers, not next_cursor
                url, params = None, {"sort": "date_uploaded", "direction": "desc", "per_page": 100}
                for target, rel in _LINK_RE.findall(r.headers.get("link", "")):
                    if rel == "next":
                        url, params = target, {}
                time.sleep(0.3)

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        r = httpx.delete(f"{API}/videos/{item.id}", headers=self._headers(), timeout=30)
        if r.status_code == 404:
            return  # already gone
        r.raise_for_status()
