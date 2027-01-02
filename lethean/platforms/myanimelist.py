"""MyAnimeList connector.

Official API v2 with your free client credentials (myanimelist.net → Account →
API: 'Create a new Client ID/Secret'). Uses the client-credentials grant, so no
browser dance is needed — paste both and Connect.

Enumerates your anime list, manga list and blogs; removes entries outright.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

from ..browser import user_agent
from ..filters import Filter
from .base import Connector, Item

TOKEN_URL = "https://myanimelist.net/apiconfig/requ_type/json2"
API = "https://api.myanimelist.net/v2"
UA = user_agent()


class MyAnimeListConnector(Connector):
    name = "myanimelist"
    display_name = "MyAnimeList"
    kinds = ["anime_entry", "manga_entry", "blog"]
    delete_delay = 0.4
    login_hint = (
        "At myanimelist.net go to Account → API and create a new Client ID/Secret (any name, no redirect needed). "
        "Paste both here and Connect — no browser step required."
    )
    auth_fields = [
        ("client_id", "Client ID"),
        ("client_secret", "Client Secret"),
    ]

    # -- config helpers -----------------------------------------------------------
    def _headers(self) -> dict:
        cfg = self.config()
        tok = (cfg.get("access_token") or "").strip()
        if not tok:
            raise RuntimeError("no token yet — Connect first")
        return {"X-MAL-CLIENT-ID": cfg["client_id"], "Authorization": f"Bearer {tok}", "User-Agent": UA}

    def _get_token(self, c: httpx.Client) -> str:
        tok = (self.config().get("access_token") or "").strip()
        if tok and int(self.config().get("token_expires") or 0) > time.time() + 60:
            return tok
        r = c.post(TOKEN_URL, data={"client_id": self.config()["client_id"],
                                    "client_secret": self.config()["client_secret"],
                                    "grant_type": "client_credentials"},
                   headers={"User-Agent": UA}, timeout=30)
        if r.status_code != 200:
            raise RuntimeError(f"MAL token exchange failed ({r.status_code}): {r.text[:150]}")
        tok = r.json()["access_token"]
        self.save_config({**self.config(), "access_token": tok,
                          "token_expires": int(time.time()) + 3600})
        return tok

    def _call(self, c: httpx.Client, path: str, params: dict | None = None):
        r = c.get(f"{API}{path}", params=params or {}, headers=self._headers())
        if r.status_code == 401:
            raise RuntimeError("MAL token rejected — re-Connect")
        r.raise_for_status()
        return r

    @staticmethod
    def _parse_date(s: str | None) -> datetime | None:
        if not s:
            return None
        for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d"):
            try:
                return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        return None

    # -- status ---------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("client_id") or not cfg.get("client_secret"):
            return {"authenticated": False, "who": "", "detail": "No client id/secret set"}
        try:
            with httpx.Client(timeout=30) as c:
                self._get_token(c)
                self._call(c, "/anime/user?limit=1")  # credentials probe; raises if invalid
                # the user's own MAL id isn't in the list response; use a blog-free probe
                who = cfg.get("username") or ""
                if not who:
                    try:
                        rb = c.get(f"{API}/blogs/user?limit=1", headers=self._headers())
                        if rb.status_code == 200 and (rb.json().get("data") or []):
                            who = (rb.json()["data"][0].get("user") or {}).get("username", "")
                    except Exception:  # noqa: BLE001
                        pass
                if who:
                    cfg["username"] = who
                    self.save_config(cfg)
                return {"authenticated": True, "who": who or "(credentials ok)", "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        c = httpx.Client(timeout=30)
        try:
            self._get_token(c)

            def walk(path: str, kind: str, text_fn) -> None:
                nonlocal emitted
                url, params = f"{API}{path}", {"limit": 100}
                while url:
                    r = c.get(url, params=params, headers=self._headers())
                    if r.status_code == 401:
                        raise RuntimeError("MAL token rejected — re-Connect")
                    r.raise_for_status()
                    d = r.json()
                    for entry in d.get("data") or []:
                        ts = self._parse_date((entry.get("list_status") or {}).get("updated_at")) \
                            if kind != "blog" else self._parse_date(entry.get("published_on"))
                        item = Item(
                            id=f"{kind}:{entry.get('node', entry).get('mal_id') or entry.get('id')}",
                            platform=self.name,
                            kind=kind,
                            text=text_fn(entry)[:1000],
                            created_at=ts or datetime.now(timezone.utc),
                            url=(entry.get("node") or {}).get("url", ""),
                            extra={"mal_id": (entry.get("node") or {}).get("mal_id") or entry.get("id"),
                                   **({"blog_id": entry["id"]} if kind == "blog" else {})},
                        )
                        if f.matches(item):
                            emitted += 1
                            yield item
                            if progress:
                                progress(emitted)
                            if f.max_items and emitted >= f.max_items:
                                return
                        if ts and f.can_stop(ts):
                            return
                    url, params = None, {}
                    nxt = r.headers.get("X-Pagination-Next")
                    if nxt:
                        url, params = nxt, {}
                    time.sleep(0.2)

            # anime list (status=all: watching + completed + on-hold + dropped + plan-to-watch)
            def anime_text(e: dict) -> str:
                node = e.get("node") or {}
                ls = e.get("list_status") or {}
                return (f"Anime list: {node.get('title', '?')} — {ls.get('status', '?')}, "
                        f"score {ls.get('score', 0)}, {ls.get('num_episodes_watched', 0)} eps"
                        f"\n{(ls.get('summary') or '').strip()}").strip()

            yield from walk("/anime/user?status=all", "anime_entry", anime_text)
            if f.max_items and emitted >= f.max_items:
                return

            def manga_text(e: dict) -> str:
                node = e.get("node") or {}
                ls = e.get("list_status") or {}
                return (f"Manga list: {node.get('title', '?')} — {ls.get('status', '?')}, "
                        f"score {ls.get('score', 0)}, vol. {ls.get('num_volumes_read', 0)}/{ls.get('num_volumes_total', 0)}"
                        f"\n{(ls.get('summary') or '').strip()}").strip()

            yield from walk("/manga/user?status=all", "manga_entry", manga_text)
            if f.max_items and emitted >= f.max_items:
                return

            def blog_text(e: dict) -> str:
                return (f"Blog: {e.get('title', '?')}"
                        f"\n{(e.get('description') or '').strip()}").strip()

            yield from walk("/blogs/user", "blog", blog_text)
        finally:
            c.close()

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        rid = str(item.extra.get("mal_id") or item.id.split(":", 1)[1])
        path = {"anime_entry": f"/anime/user/{rid}",
                "manga_entry": f"/manga/user/{rid}",
                "blog": f"/blogs/{item.extra.get('blog_id', rid)}"}[item.kind]
        r = httpx.delete(f"{API}{path}", headers=self._headers(), timeout=30)
        if r.status_code in (200, 204):
            return
        if r.status_code == 404:
            return  # already gone
        raise RuntimeError(f"MAL delete failed ({r.status_code}): {r.text[:150]}")
