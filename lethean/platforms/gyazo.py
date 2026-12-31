"""Gyazo connector — your screenshots and clips, via your logged-in gyazo.com session.

Setup (free, ~2 minutes):
  1. Log in to gyazo.com in your browser.
  2. DevTools (F12) → Network → refresh → any request to gyazo.com →
     Request Headers → copy the entire value of the `cookie` header here.

Gyazo's web app is an Angular SPA over a private JSON API on the same host:
  * GET  /api/internal/current_user   — who you are (status check)
  * GET  /api/internal/images         — your image list (page/per pagination)
  * POST /api/internal/images_deletions — batch delete {encoded_image_ids: [...]}
Mutations need an X-Csrf-Token header; the app reads it from a
<meta name="csrf-token"> tag, so this connector fetches the app shell once
with your cookies and mines it (cached until you re-login). Gyazo images are
ephemeral by design (free tier keeps them ~30 days) — a scan catches what's
still alive.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

import httpx

from ..browser import api_headers
from ..filters import Filter
from .base import Connector, Item

WEB = "https://gyazo.com"


def _parse_ts(v) -> datetime:
    if not v:
        return datetime.now(timezone.utc)
    try:
        if isinstance(v, (int, float)):
            # Gyazo timestamps are epoch seconds (or ms for some fields)
            n = float(v)
            if n > 1e12:
                n /= 1000.0
            return datetime.fromtimestamp(n, tz=timezone.utc)
        s = str(v).strip()
        if s.isdigit():
            n = int(s)
            if n > 1e12:
                n //= 1000
            return datetime.fromtimestamp(n, tz=timezone.utc)
        iso = re.sub(r"[Zz]$", "+00:00", s)
        dt = datetime.fromisoformat(iso)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:  # noqa: BLE001
        return datetime.now(timezone.utc)


class GyazoConnector(Connector):
    name = "gyazo"
    display_name = "Gyazo"
    kinds = ["image"]
    delete_delay = 0.6
    login_hint = (
        "Click Connect and log in as usual in the window that opens \u2014 the full cookie header is picked up from the session automatically. Free-tier images expire after ~30 days, so this covers what\u2019s alive."
    )
    auth_fields = [
        ("cookie_header", "Full cookie header value from a gyazo.com request"),
    ]
    door = {"url": "https://gyazo.com/", "mode": "cookies", "field": "cookie_header"}

    # -- helpers ------------------------------------------------------------------
    def _cookie(self) -> str:
        c = (self.config().get("cookie_header") or "").strip()
        return c.replace("cookie:", "").strip() if c else ""

    def _client(self) -> httpx.Client:
        headers = api_headers()
        headers["Referer"] = WEB + "/"
        headers["Accept"] = "application/json"
        headers["Content-Type"] = "application/json"
        c = httpx.Client(headers=headers, timeout=30, follow_redirects=True)
        cookie = self._cookie()
        if cookie:
            c.headers["Cookie"] = cookie
        return c

    def _csrf(self) -> str:
        """X-Csrf-Token for mutations: mined from the app shell's meta tag."""
        cached = self.config().get("_csrf")
        if cached:
            return cached
        try:
            with self._client() as c:
                r = c.get(WEB + "/", headers={"Accept": "text/html"})
            m = re.search(r'<meta[^>]+name="csrf-token"[^>]+content="([^"]+)"', r.text) or \
                re.search(r'<meta[^>]+content="([^"]+)"[^>]+name="csrf-token"', r.text)
            if m:
                cfg = self.config()
                cfg["_csrf"] = m.group(1)
                self.save_config(cfg)
                return m.group(1)
        except Exception:  # noqa: BLE001
            pass
        return ""

    @staticmethod
    def _api_error(r: httpx.Response, what: str) -> RuntimeError:
        try:
            data = r.json()
        except Exception:  # noqa: BLE001
            data = {}
        errors = data.get("errors") if isinstance(data, dict) else None
        if isinstance(errors, list) and errors and isinstance(errors[0], dict):
            name = errors[0].get("name", "")
            if name == "REQUIRED_LOGGED_IN":
                return RuntimeError(f"{what}: session not logged in — re-paste the cookie header")
            msg = errors[0].get("title") or errors[0].get("detail") or str(errors[0])[:150]
            return RuntimeError(f"{what}: {msg}")
        if isinstance(data, dict) and data.get("message"):
            return RuntimeError(f"{what}: {str(data['message'])[:150]}")
        return RuntimeError(f"{what}: HTTP {r.status_code} {r.text[:120]}")

    # -- status --------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not (cfg.get("cookie_header") or "").strip():
            return {"authenticated": False, "who": "", "detail": "No cookie header set"}
        try:
            with self._client() as c:
                r = c.get(WEB + "/api/internal/current_user")
            if r.status_code == 403:
                return {"authenticated": False, "who": "",
                        "detail": str(self._api_error(r, "current_user"))[:200]}
            if r.status_code != 200:
                return {"authenticated": False, "who": "", "detail": str(self._api_error(r, "current_user"))[:200]}
            user = r.json() or {}
            if not isinstance(user, dict) or not (user.get("username") or user.get("email")):
                return {"authenticated": False, "who": "", "detail": "API reachable but no user came back — re-paste the cookie"}
            who = user.get("username") or user.get("email", "")
            return {"authenticated": True, "who": who, "detail": f"Logged in as {who}"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        if "image" not in (f.types or {"image"}):
            return
        emitted = 0
        page = 1
        per = 50
        with self._client() as c:
            while True:
                r = c.get(WEB + "/api/internal/images", params={"page": page, "per": per})
                if r.status_code == 403:
                    raise self._api_error(r, "images list")
                if r.status_code != 200:
                    raise self._api_error(r, "images list")
                data = r.json()
                images = data.get("images") if isinstance(data, dict) else None
                if images is None and isinstance(data, list):
                    images = data
                if not images:
                    return
                for img in images:
                    if not isinstance(img, dict):
                        continue
                    iid = str(img.get("id") or img.get("encodedId") or "")
                    url = img.get("url") or (f"{WEB}/{iid}" if iid else "")
                    ts = _parse_ts(img.get("createdAt") or img.get("created_at") or img.get("timestamp"))
                    text_bits = []
                    if img.get("description"):
                        text_bits.append(str(img["description"]))
                    if img.get("altText") or img.get("alt_text"):
                        text_bits.append(str(img.get("altText") or img.get("alt_text")))
                    kind = (img.get("type") or ("video" if (img.get("videoDuration") or img.get("isVideo")) else "image"))
                    item = Item(
                        id=f"gyazo:image:{iid}" if iid else f"gyazo:image:{hash(url + str(ts))}",
                        platform=self.name,
                        kind="image",
                        text=(" ".join(text_bits) or url)[:1000],
                        created_at=ts,
                        url=url,
                        extra={"image_id": iid, "gyazo_type": str(kind)},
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
                if len(images) < per:
                    return
                page += 1
                time.sleep(0.3)

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        iid = item.extra.get("image_id") or ""
        if not iid:
            raise RuntimeError("No image id on this item — re-scan and try again (or delete manually at " + item.url + ")")
        headers = {"X-Csrf-Token": self._csrf()}
        with self._client() as c:
            r = c.post(WEB + "/api/internal/images_deletions",
                       json={"encoded_image_ids": [iid]}, headers=headers)
            if r.status_code in (200, 201, 204):
                return
            if r.status_code in (404, 410):
                return  # already expired/gone — free tier deletes after ~30 days
            if r.status_code in (405, 404) and not r.text.strip().startswith("{"):
                # some deployments answer DELETE instead of POST
                r2 = c.request("DELETE", WEB + "/api/internal/images_deletions",
                               json={"encoded_image_ids": [iid]}, headers=headers)
                if r2.status_code in (200, 201, 204):
                    return
            raise self._api_error(r, f"delete image {iid}")
