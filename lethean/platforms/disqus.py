"""Disqus connector — comments you left on sites that run Disqus.

No developer app: Disqus forums each expose a public read API key (embedded in
the forum page source). Paste any one of those keys plus the forum slugs you
have commented on. Deletion uses the same v3 endpoint the web app uses and is
authenticated with your disqus.com session cookie.

Where to get the values:
  * username — disqus.com → profile (the handle after disq.us/).
  * api_key  — open any forum you commented on, View Source, search for
    "apiKey" (or "api_key") in the page source; it looks like a 20-char string.
  * forums   — comma-separated forum slugs (the part of the URL before
    .disqus.com), e.g. `lwn,wordpress`. Leave empty to scan only your profile.
  * cookie   — disqus.com → DevTools → Application → Cookies → value of the
    `disqus` cookie (needed for deletion; reading works without it).
"""
from __future__ import annotations

from datetime import datetime, timezone

import httpx

from ..browser import api_headers  # shared browser identity for outbound requests
from ..filters import Filter
from .base import Connector, Item

API = "https://disqus.com/api/3.0"


def _parse_ts(s: str) -> datetime:
    # '2021-03-04T12:34:56.000000Z'
    s = (s or "").strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.fromisoformat(s).astimezone(timezone.utc)


class DisqusConnector(Connector):
    name = "disqus"
    display_name = "Disqus"
    handoff_url = "https://disqus.com/"  # round 25: login wall the owner passes in the handoff window
    kinds = ["comment"]
    delete_delay = 0.4
    login_hint = (
        "Paste your Disqus username, a public API key from any forum you commented on "
        "(page source → search 'apiKey'), and the comma-separated forum slugs to scan. "
        "Add your disqus.com session cookie for deletion."
    )
    auth_fields = [
        ("username", "Disqus username"),
        ("api_key", "Public API key (from a forum page source)"),
        ("forums", "Forum slugs to scan (comma-separated)"),
        ("cookie", "disqus.com session cookie (for deletion)"),
    ]

    # -- helpers ------------------------------------------------------------------
    def _cfg(self) -> dict:
        return self.config()

    def _client(self) -> httpx.Client:
        cfg = self._cfg()
        headers = {**api_headers(), "Referer": "https://disqus.com/"}
        if cfg.get("cookie"):
            headers["Cookie"] = f'disqus="{cfg["cookie"].strip()}"'
        return httpx.Client(headers=headers, timeout=30)

    def _params(self, **extra) -> dict:
        cfg = self._cfg()
        p = {"api_key": (cfg.get("api_key") or "").strip()}
        p.update(extra)
        return p

    def _forums(self) -> list[str]:
        raw = (self._cfg().get("forums") or "").replace(";", ",")
        out = []
        for part in raw.split(","):
            slug = part.strip().lower()
            slug = slug.replace("https://", "").replace("http://", "")
            if ".disqus.com" in slug:
                slug = slug.split(".disqus.com")[0].split("/")[-1]
            if slug and slug not in out:
                out.append(slug)
        return out

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self._cfg()
        user = (cfg.get("username") or "").strip()
        key = (cfg.get("api_key") or "").strip()
        if not user or not key:
            return {"authenticated": False, "who": "", "detail": "Username and API key required"}
        forums = self._forums()
        try:
            with self._client() as c:
                r = c.get(f"{API}/users/details.json",
                          params={"api_key": key, "usernames": user,
                                  "forums": forums[0] if forums else "disqus"})
                j = r.json()
                resp = j.get("response") or {}
                users = resp if isinstance(resp, list) else []
                if users and users[0].get("is_valid"):
                    who = user
                    detail = f"{users[0].get('posts', '?')} comments on file"
                    if not cfg.get("cookie"):
                        detail += " — add session cookie to enable deletion"
                    return {"authenticated": True, "who": who, "detail": detail}
                return {"authenticated": False, "who": "",
                        "detail": f"User '{user}' not found (check username + api_key)"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        if "comment" not in (f.types or {"comment"}):
            return
        cfg = self._cfg()
        user = (cfg.get("username") or "").strip()
        forums = self._forums() or ["disqus"]
        authorid: str | None = None
        with self._client() as c:
            # resolve the author UUID once (needed for reliable cross-forum matching)
            try:
                r = c.get(f"{API}/users/details.json",
                          params={"api_key": cfg["api_key"], "usernames": user,
                                  "forums": forums[0]})
                resp = r.json().get("response") or []
                if resp:
                    authorid = resp[0].get("id")
            except Exception:  # noqa: BLE001 — fall back to username matching
                pass
            for forum in forums:
                yield from self._list_forum(c, f, forum, user, authorid, progress)

    def _list_forum(self, c, f: Filter, forum: str, user: str, authorid: str | None, progress=None):
        params = {"api_key": (self._cfg().get("api_key") or "").strip(), "forum": forum,
                  "limit": 100}
        if authorid:
            params["authorid"] = authorid
        else:
            params["author"] = user
        seen: set[str] = set()
        while True:
            try:
                r = c.get(f"{API}/posts/list.json", params=params)
                j = r.json()
            except Exception as e:  # noqa: BLE001 — bad forum slug etc.
                if progress:
                    progress(f"disqus/{forum}: {str(e)[:80]}")
                return
            if j.get("code") != 200:
                if progress:
                    msg = (j.get("response") or "error")[:100]
                    progress(f"disqus/{forum}: {msg}")
                return
            posts = (j.get("response") or {}).get("posts") or []
            for p in posts:
                author = (p.get("author") or {})
                if authorid and str(author.get("id")) != str(authorid):
                    continue
                if not authorid and author.get("username", "").lower() != user.lower():
                    continue
                pid = str(p.get("id"))
                if not pid or pid in seen:
                    continue
                seen.add(pid)
                item = Item(
                    id=pid,
                    platform=self.name,
                    kind="comment",
                    text=(p.get("message") or "")[:2000],
                    created_at=_parse_ts(p.get("created_at", "")),
                    url=p.get("url") or f"https://{forum}.disqus.com/",
                    extra={"forum": forum, "thread": p.get("thread", ""),
                           "authorid": str(author.get("id", ""))},
                )
                if not f.matches(item):
                    continue
                yield item
                if progress:
                    progress(f"disqus/{forum}: +1 (total {len(seen)})")
            cursor = (j.get("response") or {}).get("cursor", "")
            if cursor and cursor != ".":
                params["cursor"] = cursor
            else:
                return

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        cfg = self._cfg()
        forum = item.extra.get("forum", "")
        if not cfg.get("cookie"):
            raise RuntimeError("No disqus.com session cookie set — add it in the login form to enable deletion")
        with self._client() as c:
            r = c.post(f"{API}/posts/remove.json",
                       params={"api_key": (cfg.get("api_key") or "").strip(),
                               "forum": forum, "post": item.id})
            j = {}
            try:
                j = r.json()
            except Exception:  # noqa: BLE001
                pass
            if j.get("code") != 200:
                msg = (j.get("response") or r.text[:120])
                raise RuntimeError(f"Disqus remove failed ({item.id}): {msg}")
