"""Reddit connector — two auth routes, one frictionless default.

Session route (default, round 48): click Connect, log in to reddit.com as
usual in the window that opens, and the door picks up `reddit_session` plus
the `csrf_token`/`csv` cookies from the logged-in session. Reads then run
through the web app's own .json endpoints and writes through its write API
(/api/del, /api/editusertext) with the csrf token the session carries — no
app registration, no pasting. If Reddit's bot wall answers 403 the connector
says so verbatim instead of pretending the delete worked.

OAuth route (precise alternative, unchanged): your own free Reddit app
(old.reddit.com → User settings → Apps → "create another app", web app,
redirect <base>/auth/reddit — base derives from LTHEAN_PUBLIC_BASE or PORT,
default port 4040). The login button stores the client id/secret; "Authorize"
opens the consent page and this server catches the callback. Scopes cover
reading and deleting your posts and comments.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

from ..filters import Filter
from .base import Connector, Item, redirect_base, redirect_uri

API = "https://www.reddit.com/api"
AUTH = "https://www.reddit.com/api/v1/authorize"
TOKEN = "https://www.reddit.com/api/v1/access_token"
from ..browser import user_agent  # shared browser identity for outbound requests
USER_AGENT = user_agent()

SCOPES = ["identity", "read_account", "create", "edit", "delete"]
WEB = "https://www.reddit.com"


class RedditConnector(Connector):
    name = "reddit"
    display_name = "Reddit"
    kinds = ["post", "comment"]
    # Round 48: the frictionless default. cookies_named, not cookies: the write
    # API needs the csrf token as a named value, and harvesting it alongside the
    # session keeps a paste-only user working too (the fields exist for both).
    door = {"url": "https://www.reddit.com/login", "mode": "cookies_named",
            "pairs": [["reddit_session", "cookie"], ["csrf_token", "csrf"],
                      ["csv", "csv"]]}
    login_hint = (
        "Click Connect and log in as usual in the window that opens — "
        "reddit_session and the csrf cookies are picked up from the session "
        "automatically. Prefer the precise OAuth route instead? Create a free "
        f"app (old.reddit.com → User settings → Apps, redirect "
        f"{redirect_base()}/auth/reddit) and paste the client id/secret here."
    )
    auth_fields = [
        ("cookie", "reddit_session cookie value (the door fills this)"),
        ("csrf", "csrf_token cookie value (the door fills this)"),
        ("csv", "csv cookie value (fallback csrf, the door fills this)"),
        ("client_id", "Client id (OAuth route only)"),
        ("client_secret", "Client secret (OAuth route only)"),
    ]

    # -- session route (round 48) ------------------------------------------------
    def _session(self) -> bool:
        return bool((self.config().get("cookie") or "").strip())

    def _csrf_token(self) -> str:
        cfg = self.config()
        return (cfg.get("csrf") or cfg.get("csv") or "").strip()

    def _session_headers(self) -> dict:
        h = {"User-Agent": USER_AGENT, "Referer": WEB + "/",
             "Cookie": f"reddit_session={(self.config().get('cookie') or '').strip()}"}
        csrf = self._csrf_token()
        if csrf:
            h["X-Modhash"] = csrf
        return h

    def _session_client(self) -> httpx.Client:
        return httpx.Client(headers=self._session_headers(), timeout=30)

    def _bot_wall(self, r) -> None:
        """Reddit answers blocked traffic with 403 + an HTML interstitial.
        Say exactly that — never let a blocked write read as a success."""
        if r.status_code == 403:
            raise RuntimeError(
                "Reddit returned 403 — bot check or expired session; click "
                "Connect and log in again in the window that opens.")

    @staticmethod
    def _me_name(data) -> str:
        """me.json shape varies by front door; accept the known ones."""
        if not isinstance(data, dict):
            return ""
        u = data.get("user")
        if isinstance(u, str):
            return u
        if isinstance(u, dict):
            return u.get("name") or ""
        return data.get("name") or (data.get("data") or {}).get("name") or ""

    def _session_list(self, c: httpx.Client, f: Filter, progress=None):
        """The web app's own listing endpoints, cookie-authenticated.
        Same independent-cursor walk as the OAuth route (round 12's lesson:
        posts and comments paginate separately or posts get dropped)."""
        who = ""
        r = c.get(f"{WEB}/api/me.json")
        self._bot_wall(r)
        r.raise_for_status()
        who = self._me_name(r.json())
        if not who:
            raise RuntimeError("Reddit me.json carried no username — session "
                               "looks logged-out; re-open the door after login.")
        after_c, after_p = None, None
        more_c, more_p = True, True
        emitted = 0
        while more_c or more_p:
            page: list[Item] = []
            if more_c:
                cp = {"limit": 100}
                if after_c:
                    cp["after"] = after_c
                rc = self._get(c, f"{WEB}/user/{who}/comments.json", params=cp)
                dc = rc.json().get("data") or {}
                for ch in dc.get("children") or []:
                    d = ch.get("data", {})
                    page.append(Item(
                        id=d.get("id", ""), platform=self.name, kind="comment",
                        text=(d.get("body") or "").strip()[:1000],
                        created_at=datetime.fromtimestamp(float(d.get("created_utc", 0)), tz=timezone.utc),
                        url=f"{WEB}{d.get('permalink', '')}",
                        extra={"link_id": d.get("link_id", ""), "subreddit": d.get("subreddit", "")},
                    ))
                after_c = dc.get("after")
                more_c = bool(after_c)
            if more_p:
                pp = {"limit": 100}
                if after_p:
                    pp["after"] = after_p
                rp = self._get(c, f"{WEB}/user/{who}/submitted.json", params=pp)
                dp = rp.json().get("data") or {}
                for ch in dp.get("children") or []:
                    d = ch.get("data", {})
                    page.append(Item(
                        id=d.get("id", ""), platform=self.name, kind="post",
                        text=(d.get("selftext") or d.get("title") or "").strip()[:1000],
                        created_at=datetime.fromtimestamp(float(d.get("created_utc", 0)), tz=timezone.utc),
                        url=f"{WEB}{d.get('permalink', '')}",
                        extra={"subreddit": d.get("subreddit", "")},
                    ))
                after_p = dp.get("after")
                more_p = bool(after_p)
            page.sort(key=lambda i: i.created_at, reverse=True)
            for item in page:
                if f.matches(item):
                    emitted += 1
                    yield item
                    if progress:
                        progress(emitted)
                    if f.max_items and emitted >= f.max_items:
                        return
                if f.can_stop(item.created_at):
                    return
            time.sleep(0.4)

    # -- oauth -------------------------------------------------------------------
    def auth_url(self, state: str) -> str:
        cfg = self.config()
        from urllib.parse import urlencode

        params = {
            "response_type": "code",
            "client_id": cfg["client_id"],
            "redirect_uri": redirect_uri("/auth/reddit"),
            "state": state,
            "duration": "permanent",
            "scope": " ".join(SCOPES),
        }
        return f"{AUTH}?{urlencode(params)}"

    def handle_callback(self, params: dict) -> dict:
        """Generic OAuth callback entrypoint (server /auth/{name})."""
        cfg = self.config()
        if params.get("error"):
            raise RuntimeError(params["error"])
        code = (params.get("code") or "").strip()
        state = (params.get("state") or "").strip()
        if not code:
            raise RuntimeError("no authorization code in callback")
        if cfg.get("oauth_state") and state and cfg["oauth_state"] != state:
            raise RuntimeError("state mismatch — try again")
        return self.exchange_code(code)

    def exchange_code(self, code: str) -> dict:
        cfg = self.config()
        r = httpx.post(
            TOKEN,
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri("/auth/reddit"),
            },
            auth=(cfg["client_id"], cfg.get("client_secret", "")),
            headers={"User-Agent": USER_AGENT},
            timeout=30,
        )
        r.raise_for_status()
        data = r.json()
        cfg.update(
            {
                "access_token": data["access_token"],
                "expires_at": time.time() + int(data.get("expires_in", 3600)),
                "refresh_token": data.get("refresh_token", ""),
            }
        )
        self.save_config(cfg)
        return self.status()

    def _access_token(self) -> str:
        cfg = self.config()
        tok = cfg.get("access_token")
        if not tok:
            raise RuntimeError("Not authorized yet — click Authorize")
        if time.time() > float(cfg.get("expires_at", 0)) and cfg.get("refresh_token"):
            r = httpx.post(
                TOKEN,
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": cfg["refresh_token"],
                },
                auth=(cfg["client_id"], cfg.get("client_secret", "")),
                headers={"User-Agent": USER_AGENT},
                timeout=30,
            )
            r.raise_for_status()
            data = r.json()
            cfg.update(
                {
                    "access_token": data["access_token"],
                    "expires_at": time.time() + int(data.get("expires_in", 3600)),
                    "refresh_token": data.get("refresh_token", cfg["refresh_token"]),
                }
            )
            self.save_config(cfg)
            return data["access_token"]
        return tok

    def _headers(self) -> dict:
        return {"Authorization": f"bearer {self._access_token()}", "User-Agent": USER_AGENT}

    @staticmethod
    def _wait_after(r) -> float:
        try:
            return min(float(r.headers.get("Retry-After", "5")), 60.0)
        except ValueError:
            return 5.0

    def _get(self, c, url: str, **kw):
        """GET with one retry on 429 (Reddit's rate limit), honoring Retry-After."""
        r = c.get(url, **kw)
        if r.status_code == 429:
            time.sleep(self._wait_after(r))
            r = c.get(url, **kw)
        r.raise_for_status()
        return r

    # -- status ---------------------------------------------------------------------
    def status(self) -> dict:
        if self._session():
            try:
                with self._session_client() as c:
                    r = c.get(f"{WEB}/api/me.json")
                    self._bot_wall(r)
                    r.raise_for_status()
                    who = self._me_name(r.json())
                    if not who:
                        return {"authenticated": False, "who": "",
                                "detail": "Session carries no username — log in again via Connect"}
                    return {"authenticated": True, "who": f"u/{who}", "detail": ""}
            except Exception as e:  # noqa: BLE001
                return {"authenticated": False, "who": "", "detail": str(e)[:200]}
        if not self.config().get("client_id"):
            return {"authenticated": False, "who": "", "detail": "No client id set"}
        try:
            with httpx.Client(timeout=30) as c:
                r = c.get(f"{API}/v1/me", headers=self._headers())
                r.raise_for_status()
                me = r.json()
                return {"authenticated": True, "who": f"u/{me['name']}", "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration --------------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        if self._session():
            with self._session_client() as c:
                yield from self._session_list(c, f, progress)
            return
        emitted = 0
        # Comments and submissions paginate with INDEPENDENT cursors — sharing
        # one (the comment cursor) stopped the walk as soon as comments ran out,
        # silently dropping posts for accounts that rarely comment.
        after_comments = None
        after_posts = None
        more_comments = True
        more_posts = True
        with httpx.Client(timeout=30) as c:
            while more_comments or more_posts:
                page: list[Item] = []

                if more_comments:
                    cparams = {"limit": 100}
                    if after_comments:
                        cparams["after"] = after_comments
                    r = self._get(c, f"{API}/v1/me/comments", params=cparams, headers=self._headers())
                    data_c = r.json().get("data") or {}
                    for ch in data_c.get("children") or []:
                        d = ch.get("data", {})
                        ts = datetime.fromtimestamp(float(d.get("created_utc", 0)), tz=timezone.utc)
                        page.append(Item(
                            id=d.get("id", ""),
                            platform=self.name,
                            kind="comment",
                            text=(d.get("body") or "").strip()[:1000],
                            created_at=ts,
                            url=f"https://www.reddit.com{d.get('permalink', '')}",
                            extra={"link_id": d.get("link_id", ""), "subreddit": d.get("subreddit", "")},
                        ))
                    after_comments = data_c.get("after")
                    more_comments = bool(after_comments)

                # submissions (posts) for the same window come from a second call
                if more_posts:
                    pparams = {"limit": 100}
                    if after_posts:
                        pparams["after"] = after_posts
                    r2 = c.get(f"{API}/v1/me/submissions", params=pparams, headers=self._headers())
                    if r2.status_code == 429:  # rate limited — retry once after Retry-After
                        time.sleep(self._wait_after(r2))
                        r2 = c.get(f"{API}/v1/me/submissions", params=pparams, headers=self._headers())
                    if r2.status_code == 200:
                        data_p = r2.json().get("data") or {}
                        for ch in data_p.get("children") or []:
                            d = ch.get("data", {})
                            ts = datetime.fromtimestamp(float(d.get("created_utc", 0)), tz=timezone.utc)
                            page.append(Item(
                                id=d.get("id", ""),
                                platform=self.name,
                                kind="post",
                                text=(d.get("selftext") or d.get("title") or "").strip()[:1000],
                                created_at=ts,
                                url=f"https://www.reddit.com{d.get('permalink', '')}",
                                extra={"subreddit": d.get("subreddit", "")},
                            ))
                        after_posts = data_p.get("after")
                        more_posts = bool(after_posts)

                page.sort(key=lambda i: i.created_at, reverse=True)
                for item in page:
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                    if f.can_stop(item.created_at):
                        return

                time.sleep(0.4)

    # -- deletion --------------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        if self._session():
            fullname = f"t1_{item.id}" if item.kind == "comment" else f"t3_{item.id}"
            with self._session_client() as c:
                data = {"id": fullname, "csrf_token": self._csrf_token()}
                r = c.post(f"{WEB}/api/del", data=data)
                if r.status_code == 429:  # rate limited — honor Retry-After, retry once
                    time.sleep(self._wait_after(r))
                    r = c.post(f"{WEB}/api/del", data=data)
                self._bot_wall(r)
                if r.status_code in (200, 204, 302):
                    return  # the web flow 302s to the removed page on success
                if r.status_code == 404:
                    return
                raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
        with httpx.Client(timeout=30) as c:
            if item.kind == "comment":
                url = f"https://oauth.reddit.com/api/comment/{item.extra.get('link_id', '')}_{item.id}"
            else:
                url = f"https://oauth.reddit.com/api/{item.id}"
            r = c.delete(url, headers=self._headers(), data={"api_type": "json"})
            if r.status_code == 429:  # rate limited — honor Retry-After, retry once
                time.sleep(self._wait_after(r))
                r = c.delete(url, headers=self._headers(), data={"api_type": "json"})
            if r.status_code in (200, 204):
                return
            if r.status_code == 404:
                return
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")

    def delete_batch(self, items: list[Item]) -> list[bool]:
        # Reddit's API has no bulk endpoint; pace one at a time.
        out: list[bool] = []
        for it in items:
            try:
                self.delete_item(it)
                out.append(True)
            except Exception:  # noqa: BLE001
                out.append(False)
            time.sleep(self.delete_delay)
        return out

    # -- edit (anonymize in place) -------------------------------------------------
    supports_edit = True  # text posts + comments; the OAuth scopes already include 'edit'

    def edit_item(self, item: Item, text: str) -> None:
        rid = f"t1_{item.id}" if item.kind == "comment" else f"t3_{item.id}"
        if self._session():
            with self._session_client() as c:
                data = {"api_type": "json", "id": rid, "text": text,
                        "csrf_token": self._csrf_token()}
                r = c.post(f"{WEB}/api/editusertext", data=data)
                if r.status_code == 429:
                    time.sleep(self._wait_after(r))
                    r = c.post(f"{WEB}/api/editusertext", data=data)
                self._bot_wall(r)
                if r.status_code in (200, 204):
                    return
                if r.status_code == 404:
                    return
                raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
        with httpx.Client(timeout=30) as c:
            data = {"api_type": "json", "id": rid, "text": text}
            r = c.patch("https://oauth.reddit.com/api/editusertext",
                        headers=self._headers(), data=data)
            if r.status_code == 429:  # rate limited — honor Retry-After, retry once
                time.sleep(self._wait_after(r))
                r = c.patch("https://oauth.reddit.com/api/editusertext",
                            headers=self._headers(), data=data)
            if r.status_code in (200, 204):
                return
            if r.status_code == 404:
                return
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
