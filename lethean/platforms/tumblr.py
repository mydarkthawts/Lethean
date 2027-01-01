"""Tumblr connector — published posts on your blogs.

Official API v2. Setup (free, ~2 minutes):
  1. tumblr.com/oauth/apps → "Register a new application" (any name/URL).
  2. Copy the **consumer key** and **consumer secret**.
  3. On the same page, generate the user authorization for your account —
     it gives an **oauth token** + **token secret** (needed only for deletion;
     reading works with just the consumer key).
  4. Paste all four values plus your blog name(s) here.

Reading uses GET /v2/blog/{blog}/posts (api-key auth, offset pagination);
deletion uses POST /v2/blog/{blog}/post/delete signed with OAuth 1.0a HMAC-SHA1
(the same scheme the web app's API client uses).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html as htmllib
import re
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from ..browser import api_headers  # shared browser identity for outbound requests
from ..filters import Filter
from .base import Connector, Item

API = "https://api.tumblr.com/v2"
PAGE_SIZE = 20  # Tumblr's hard max per request

_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")


def _strip_html(s: str) -> str:
    s = htmllib.unescape(_TAG_RE.sub(" ", s or ""))
    return _WS_RE.sub(" ", s).strip()


def _pct(s) -> str:
    """RFC 3986 percent-encoding (OAuth's 'application/x-www-form-urlencoded' strict variant)."""
    return quote(str(s), safe="-_.~")


def oauth1_header(method: str, url: str, params: dict, consumer_key: str,
                  consumer_secret: str, token: str, token_secret: str) -> str:
    """Build the `Authorization: OAuth ...` header per RFC 5849 (HMAC-SHA1).

    `url` must be absolute and WITHOUT a query string; every parameter that
    rides in the request (query or body) belongs in `params` so it gets signed.
    """
    all_params = {
        "oauth_consumer_key": consumer_key,
        "oauth_nonce": uuid.uuid4().hex,
        "oauth_signature_method": "HMAC-SHA1",
        "oauth_timestamp": str(int(time.time())),
        "oauth_token": token,
        "oauth_version": "1.0",
    }
    all_params.update({k: str(v) for k, v in params.items()})
    canonical = "&".join(f"{_pct(k)}={_pct(v)}" for k, v in sorted(all_params.items()))
    base_string = f"{method.upper()}&{_pct(url)}&{_pct(canonical)}"
    digest = hmac.new(f"{consumer_secret}&{token_secret}".encode(),
                      base_string.encode(), hashlib.sha1).digest()
    all_params["oauth_signature"] = base64.b64encode(digest).decode()
    return "OAuth " + ", ".join(f'{_pct(k)}="{_pct(v)}"' for k, v in sorted(all_params.items()))


class TumblrConnector(Connector):
    name = "tumblr"
    display_name = "Tumblr"
    kinds = ["post"]
    delete_delay = 0.5
    login_hint = (
        "Register an app at tumblr.com/oauth/apps, then paste its consumer key + secret and the "
        "user token + token secret it generates for your account, plus your blog name(s)."
    )
    auth_fields = [
        ("consumer_key", "Consumer key (app)"),
        ("consumer_secret", "Consumer secret (app)"),
        ("oauth_token", "OAuth token (user authorization)"),
        ("oauth_token_secret", "OAuth token secret (user authorization)"),
        ("blogs", "Blog name(s) (comma-separated, without .tumblr.com)"),
    ]

    # -- helpers ------------------------------------------------------------------
    def _cfg(self) -> dict:
        return self.config()

    def _blogs(self) -> list[str]:
        raw = (self._cfg().get("blogs") or "").replace(";", ",")
        out = []
        for part in raw.split(","):
            b = part.strip().lower()
            if not b:
                continue
            b = b.replace("https://", "").replace("http://", "")
            for suffix in (".tumblr.com", "/"):
                if b.endswith(suffix):
                    b = b[: -len(suffix)]
            if b and b not in out:
                out.append(b)
        return out

    def _has_oauth(self) -> bool:
        cfg = self._cfg()
        return all(cfg.get(k) for k in ("consumer_key", "consumer_secret",
                                        "oauth_token", "oauth_token_secret"))

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self._cfg()
        ck = (cfg.get("consumer_key") or "").strip()
        blogs = self._blogs()
        if not ck:
            return {"authenticated": False, "who": "", "detail": "No consumer key set"}
        if not blogs:
            return {"authenticated": False, "who": "",
                    "detail": "Consumer key set — add at least one blog name"}
        try:
            r = httpx.get(f"{API}/blog/{blogs[0]}/posts",
                          params={"api_key": ck, "limit": 1}, headers=api_headers(), timeout=30)
            if r.status_code == 404:
                return {"authenticated": False, "who": "",
                        "detail": f"Blog '{blogs[0]}' not found (check the name)"}
            if r.status_code != 200:
                return {"authenticated": False, "who": "",
                        "detail": f"Tumblr returned HTTP {r.status_code}: {r.text[:120]}"}
            total = (r.json().get("response") or {}).get("total_posts", "?")
            who = ", ".join(blogs)
            detail = f"{total} published post(s) on {blogs[0]}"
            if len(blogs) > 1:
                detail += f" (+{len(blogs) - 1} more blog(s))"
            if not self._has_oauth():
                detail += " — add the OAuth token pair to enable deletion"
            return {"authenticated": True, "who": who, "detail": detail}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        if "post" not in (f.types or {"post"}):
            return
        cfg = self._cfg()
        ck = (cfg.get("consumer_key") or "").strip()
        for blog in self._blogs():
            yield from self._list_blog(blog, ck, f, progress)

    def _list_blog(self, blog: str, ck: str, f: Filter, progress=None):
        offset = 0
        total: int | None = None
        while True:
            r = httpx.get(f"{API}/blog/{blog}/posts",
                          params={"api_key": ck, "limit": PAGE_SIZE, "offset": offset},
                          headers=api_headers(), timeout=30)
            if r.status_code == 404:
                if progress:
                    progress(f"tumblr/{blog}: blog not found")
                return
            if r.status_code != 200:
                raise RuntimeError(f"Tumblr list failed ({blog}): HTTP {r.status_code} {r.text[:150]}")
            resp = r.json().get("response") or {}
            posts = resp.get("posts") or []
            if total is None:
                total = int(resp.get("total_posts") or 0)
            for p in posts:
                if p.get("state", "published") != "published":
                    continue
                pid = str(p.get("id_string") or p.get("id") or "")
                if not pid:
                    continue
                ts = datetime.fromtimestamp(int(p.get("timestamp") or 0), tz=timezone.utc)
                if f.can_stop(ts):
                    return
                title = (p.get("title") or "").strip()
                body = _strip_html(p.get("body") or "")[:2000]
                item = Item(
                    id=pid,
                    platform=self.name,
                    kind="post",
                    text=(f"{title} — {body}" if title and body else (title or body))[:2000],
                    created_at=ts,
                    url=f"https://{blog}.tumblr.com/post/{pid}",
                    extra={"blog": blog, "type": p.get("type", "")},
                )
                if f.matches(item):
                    yield item
                    if progress:
                        progress(f"tumblr/{blog}: +1 (offset {offset})")
            offset += PAGE_SIZE
            if not posts or (total is not None and offset >= total):
                return
            time.sleep(0.3)

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        cfg = self._cfg()
        if not self._has_oauth():
            raise RuntimeError("No OAuth token pair set — add the user authorization to enable deletion")
        blog = item.extra.get("blog") or (self._blogs() or ["?"])[0]
        url = f"{API}/blog/{blog}/post/delete"
        params = {"id": int(item.id)}
        header = oauth1_header("POST", url, params, cfg["consumer_key"].strip(),
                               cfg["consumer_secret"].strip(), cfg["oauth_token"].strip(),
                               cfg["oauth_token_secret"].strip())
        r = httpx.post(url, params=params,
                       headers={**api_headers(), "Authorization": header}, timeout=30)
        if r.status_code == 200:
            return
        if r.status_code in (404, 409):  # already gone / already deleted
            return
        raise RuntimeError(f"Tumblr delete failed ({item.id}): HTTP {r.status_code} {r.text[:150]}")
