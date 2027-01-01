"""Mastodon connector.

Works with any Mastodon instance via the official REST v1/v2 API. Your access
token talks straight to your own instance — nothing routes through us.

Getting a token (one-time, ~2 minutes):
  1. On your instance: Settings → Developer mode (enable) → Tools → Applications
     (or https://YOUR.INSTANCE/apps). "New application" with
     scopes: read:statuses, write:statuses.
  2. Authorize it and paste the Access token here.
"""
from __future__ import annotations

import time
from datetime import datetime

import httpx

from ..filters import Filter
from .base import Connector, Item


class MastodonConnector(Connector):
    name = "mastodon"
    display_name = "Mastodon"
    kinds = ["post", "reblog", "favourite"]
    login_hint = (
        "Your instance URL (e.g. mastodon.social) and an access token created in the "
        "instance's developer tools with read:statuses + write:statuses scopes."
    )
    auth_fields = [
        ("instance", "Instance URL (e.g. https://mastodon.social)"),
        ("access_token", "Access token"),
    ]

    def _base(self) -> str:
        cfg = self.config()
        inst = (cfg.get("instance") or "").strip().rstrip("/")
        if not inst:
            raise RuntimeError("Instance URL not configured")
        return inst

    def _headers(self) -> dict:
        cfg = self.config()
        tok = (cfg.get("access_token") or "").strip()
        if not tok:
            raise RuntimeError("Access token not configured")
        from ..browser import api_headers
        return {**api_headers(), "Authorization": f"Bearer {tok}"}

    # -- status ---------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("instance") or not cfg.get("access_token"):
            return {"authenticated": False, "who": "", "detail": "No instance/token set"}
        try:
            with httpx.Client(timeout=30) as c:
                r = c.get(f"{self._base()}/api/v1/accounts/verify_credentials", headers=self._headers())
                r.raise_for_status()
                acc = r.json()
                return {
                    "authenticated": True,
                    "who": f"@{acc.get('username', '?')}@{(cfg.get('instance') or '').replace('https://','').split('/')[0]}",
                    "detail": (acc.get("display_name") or "")[:60],
                }
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration -----------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        wanted = f.types or {"post", "reblog", "favourite"}
        if not wanted.isdisjoint({"post", "reblog"}):
            yield from self._list_statuses(f, progress)
        if "favourite" in wanted:
            yield from self._list_favourites(f, progress)

    def _list_statuses(self, f: Filter, progress=None):
        base = self._base()
        emitted = 0
        max_id = None
        with httpx.Client(timeout=30) as c:
            while True:
                params: dict = {"limit": 40}
                if max_id:
                    params["max_id"] = max_id
                r = c.get(f"{base}/api/v1/accounts/verify_credentials", headers=self._headers())
                r.raise_for_status()
                r = c.get(
                    f"{base}/api/v2/statuses",
                    params={**params, "only_media": "false"},
                    headers=self._headers(),
                )
                r.raise_for_status()
                toots = r.json()
                if not isinstance(toots, list) or not toots:
                    break
                link = r.links.get("next")
                next_url = link["url"] if link else None
                for t in toots:
                    ts = datetime.fromisoformat(t["created_at"].replace("Z", "+00:00"))
                    kind = "reblog" if t.get("reblogged_status") else "post"
                    text = (t.get("content") or "").strip()
                    import re as _re
                    text = _re.sub(r"<[^>]+>", "", text)  # strip HTML
                    item = Item(
                        id=t["id"],
                        platform=self.name,
                        kind=kind,
                        text=text[:1000],
                        created_at=ts,
                        url=t.get("url", ""),
                        extra={"account_id": t.get("account", {}).get("id")},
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
                if not next_url:
                    break
                max_id = toots[-1]["id"]
                time.sleep(0.3)  # be polite to small instances

    def _list_favourites(self, f: Filter, progress=None):
        """Statuses you favourited — GET /api/v1/favourites (official API)."""
        base = self._base()
        emitted = 0
        max_id = None
        with httpx.Client(timeout=30) as c:
            while True:
                params: dict = {"limit": 40}
                if max_id:
                    params["max_id"] = max_id
                r = c.get(f"{base}/api/v1/favourites", params=params, headers=self._headers())
                r.raise_for_status()
                toots = r.json()
                if not isinstance(toots, list) or not toots:
                    break
                for t in toots:
                    ts = datetime.fromisoformat(t["created_at"].replace("Z", "+00:00"))
                    import re as _re
                    text = _re.sub(r"<[^>]+>", "", (t.get("content") or "")).strip()
                    item = Item(
                        id=str(t["id"]),
                        platform=self.name,
                        kind="favourite",
                        text=text[:1000],
                        created_at=ts,
                        url=t.get("url", ""),
                        extra={"status_id": str(t["id"])},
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
                max_id = str(toots[-1]["id"])
                time.sleep(0.3)

    # -- deletion ---------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        base = self._base()
        with httpx.Client(timeout=30) as c:
            if item.kind == "favourite":
                r = c.delete(f"{base}/api/v1/statuses/{item.extra.get('status_id', item.id)}/favourite",
                             headers=self._headers())
                if r.status_code in (200, 204, 404):
                    return
                raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
            r = c.delete(f"{base}/api/v1/statuses/{item.id}", headers=self._headers())
            if r.status_code in (200, 204):
                return
            if r.status_code == 404:
                return  # already gone
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")

    # -- edit (anonymize in place) -------------------------------------------------
    supports_edit = True
    edit_kinds = ["post"]  # reblogs/favourites have no body of their own

    def edit_item(self, item: Item, text: str) -> None:
        base = self._base()
        with httpx.Client(timeout=30) as c:
            r = c.patch(f"{base}/api/v1/statuses/{item.id}", json={"text": text},
                        headers=self._headers())
            if r.status_code in (200, 204):
                return
            if r.status_code == 404:
                return  # already gone
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
