"""WordPress.com connector.

Uses your WordPress.com username + an application password (wpcom → Me → "Security"
tab… actually wp.com → Settings → Security → Application Passwords — create one and
copy the 12-character code). Lists blog posts you wrote on every site you manage,
plus comments you left (matched by the email you set in the identity form or here).
Talks to the official REST API v1.2.

TLS note: WordPress.com's certificate is a single-level wildcard, so the
documented `public.api.wordpress.com` host fails strict verification for most
clients; we use `api.wordpress.com`, which serves the same API with a valid cert.
"""
from __future__ import annotations

import time
from datetime import datetime

import httpx

from ..browser import api_headers
from ..filters import Filter
from .base import Connector, Item

API = "https://api.wordpress.com/rest/v1.2"
MAX_SITES = 50


class WordPressComConnector(Connector):
    name = "wordpresscom"
    display_name = "WordPress.com"
    kinds = ["post", "comment"]
    login_hint = (
        "Your WordPress.com username plus an application password: wp.com → Settings → "
        "Security → Application Passwords → Add New (name it 'Lethean', scope All). Paste the "
        "12-character code. Set your email to also pick up comments you left on other blogs."
    )
    auth_fields = [
        ("username", "WordPress.com username"),
        ("app_password", "Application password (12-char code)"),
        ("email", "Email for comment matching (optional)"),
    ]

    def _auth(self):
        cfg = self.config()
        user, pw = (cfg.get("username") or "").strip(), (cfg.get("app_password") or "").strip()
        if not user or not pw:
            raise RuntimeError("No username / application password set")
        return httpx.BasicAuth(user, pw)

    def _headers(self) -> dict:
        return api_headers()

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("username") or not cfg.get("app_password"):
            return {"authenticated": False, "who": "", "detail": "No credentials set"}
        try:
            r = httpx.get(f"{API}/users/me", auth=self._auth(), headers=self._headers(), timeout=30)
            if r.status_code == 401:
                return {"authenticated": False, "who": "", "detail": "Rejected (401) — check username + application password"}
            r.raise_for_status()
            me = r.json()
            return {"authenticated": True, "who": f"@{me.get('name') or cfg['username']}", "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    def _my_id(self, c: httpx.Client) -> int:
        r = c.get(f"{API}/users/me", headers=self._headers())
        r.raise_for_status()
        return int(r.json()["ID"])

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        wanted = f.types or set(self.kinds)
        email = (self.config().get("email") or "").strip().lower()
        emitted = 0
        with httpx.Client(timeout=30, auth=self._auth()) as c:
            me_id = self._my_id(c)
            r = c.get(f"{API}/users/{me_id}/sites", headers=self._headers())
            r.raise_for_status()
            sites = (r.json().get("sites") or [])[:MAX_SITES]
            for site in sites:
                slug = str(site["ID"])
                if "post" in wanted:
                    for item in self._posts(c, slug, me_id, f):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                if "comment" in wanted and email:
                    for item in self._comments(c, slug, email, f):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return

    def _posts(self, c: httpx.Client, slug: str, me_id: int, f: Filter):
        """Yield posts on one site that you wrote (newest first)."""
        offset = 0
        while True:
            r = c.get(
                f"{API}/sites/{slug}/posts",
                params={"type": "post", "number": 100, "offset": offset, "order": "desc", "author": me_id},
                headers=self._headers(),
            )
            r.raise_for_status()
            rows = r.json().get("posts") or []
            if not rows:
                break
            for p in rows:
                if int(p["author"]["ID"]) != me_id:  # API ignored the author param — filter locally
                    continue
                ts = datetime.fromisoformat(p["date"].replace("Z", "+00:00"))
                item = Item(
                    id=str(p["ID"]),
                    platform=self.name,
                    kind="post",
                    text=f"{p.get('title') or ''}\n{(p.get('content') or p.get('excerpt') or '').strip()}".strip()[:1000],
                    created_at=ts,
                    url=p.get("URL", ""),
                    extra={"site": slug, "status": p.get("status", "")},
                )
                if f.matches(item):
                    yield item
                if f.can_stop(ts):
                    return
            offset += len(rows)
            time.sleep(0.3)

    def _comments(self, c: httpx.Client, slug: str, email: str, f: Filter):
        """Yield comments on one site written from your email (newest first)."""
        offset = 0
        while True:
            r = c.get(
                f"{API}/sites/{slug}/comments",
                params={"number": 100, "offset": offset, "order": "desc"},
                headers=self._headers(),
            )
            r.raise_for_status()
            rows = r.json().get("comments") or []
            if not rows:
                break
            for cm in rows:
                if (cm.get("author_email") or "").lower() != email:
                    continue
                ts = datetime.fromisoformat(cm["date"].replace("Z", "+00:00"))
                item = Item(
                    id=str(cm["ID"]),
                    platform=self.name,
                    kind="comment",
                    text=(cm.get("content") or "").strip()[:1000],
                    created_at=ts,
                    url=cm.get("link", ""),
                    extra={"site": slug},
                )
                if f.matches(item):
                    yield item
                if f.can_stop(ts):
                    return
            offset += len(rows)
            time.sleep(0.3)

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        path = "posts" if item.kind == "post" else "comments"
        r = httpx.delete(
            f"{API}/sites/{item.extra['site']}/{path}/{item.id}",
            auth=self._auth(), headers=self._headers(), timeout=30,
        )
        if r.status_code == 404:
            return  # already gone
        r.raise_for_status()
