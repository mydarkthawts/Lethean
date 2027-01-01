"""Flickr connector.

Official API with your own free app (flickr.com/services/api/misc.api_keys/ —
create an app, note the key + secret; set its callback URL to
<base>/auth/flickr). Uses OAuth 1.0a (request token → you
approve → access token), signed in-house with HMAC-SHA1.

Enumerates your recent photos (up to Flickr's 500-photo API window), your
albums and the photos you've favourited; deletes each outright.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time
from datetime import datetime, timezone
from urllib.parse import parse_qsl, quote

import httpx

from ..browser import user_agent
from ..filters import Filter
from .base import Connector, Item, redirect_base, redirect_uri

API = "https://www.flickr.com/services/api/"
AUTH_PAGE = "https://www.flickr.com/services/auth/"
UA = user_agent()


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii").rstrip("=")


class FlickrConnector(Connector):
    name = "flickr"
    display_name = "Flickr"
    kinds = ["photo", "album", "favorite"]
    delete_delay = 0.4
    login_hint = (
        "Create a free app at flickr.com → Settings → Apps & APIs (or flickr.com/services/api/misc.api_keys/) and "
        f"paste its API key + secret here; set the app's callback URL to {redirect_base()}/auth/flickr. "
        "After saving, click Authorize and approve with 'Delete' permission."
    )
    auth_fields = [
        ("api_key", "Flickr API key"),
        ("api_secret", "Flickr API secret"),
    ]

    # -- oauth 1.0a -----------------------------------------------------------------
    def _sign(self, method: str, url: str, params: dict, token_secret: str = "") -> dict:
        cfg = self.config()
        p = dict(params)
        p.update({"oauth_consumer_key": cfg["api_key"],
                  "oauth_nonce": secrets.token_hex(16),
                  "oauth_signature_method": "HMAC-SHA1",
                  "oauth_timestamp": str(int(time.time())),
                  "oauth_version": "1.0"})
        if token_secret:
            p["oauth_token"] = token_secret
        base = "&".join(f"{quote(str(k), safe='')}{quote('=', safe='')}{quote(str(v), safe='')}"
                        for k, v in sorted(p.items()))
        string_to_sign = f"{method.upper()}&{quote(url, safe='')}&{quote(base, safe='')}"
        key = f"{quote(cfg['api_secret'], safe='')}&{quote(token_secret, safe='')}"
        sig = _b64(hmac.new(key.encode("ascii"), string_to_sign.encode("ascii"), hashlib.sha1).digest())
        p["oauth_signature"] = sig
        return p

    def auth_url(self, state: str) -> str:
        cfg = self.config()
        if not cfg.get("api_key") or not cfg.get("api_secret"):
            raise RuntimeError("paste the API key and secret first")
        r = httpx.get(API, params={"method": "flickr.oauth.getRequestToken",
                                   "oauth_callback": redirect_uri("/auth/flickr")},
                      headers={"User-Agent": UA}, timeout=30)
        r.raise_for_status()
        tok = dict(parse_qsl(r.text))
        if "oauth_token" not in tok:
            raise RuntimeError(f"Flickr request-token failed: {r.text[:150]}")
        cfg.update({"oauth_state": state, "request_token": tok["oauth_token"],
                    "request_token_secret": tok.get("oauth_token_secret", "")})
        self.save_config(cfg)
        return (f"{AUTH_PAGE}?api_key={cfg['api_key']}&perms=delete"
                f"&oauth_token={tok['oauth_token']}")

    def handle_callback(self, params: dict) -> dict:
        cfg = self.config()
        if params.get("err") or params.get("error"):
            raise RuntimeError(params.get("msg") or params.get("error_description") or "Flickr auth error")
        req_tok = (params.get("oauth_token") or "").strip()
        verifier = (params.get("oauth_verifier") or "").strip()
        if not req_tok or not verifier:
            raise RuntimeError(f"callback missing oauth_token/verifier (got: {sorted(params)})")
        signed = self._sign("POST", API, {
            "method": "flickr.oauth.getAccessToken",
            "oauth_token": req_tok,
            "oauth_verifier": verifier,
        }, cfg.get("request_token_secret", ""))
        r = httpx.post(API, data=signed, headers={"User-Agent": UA}, timeout=30)
        r.raise_for_status()
        acc = dict(parse_qsl(r.text))
        if "oauth_token" not in acc:
            raise RuntimeError(f"Flickr access-token exchange failed: {r.text[:150]}")
        cfg.update({"access_token": acc["oauth_token"], "auth_token_secret": acc.get("oauth_token_secret", "")})
        self.save_config(cfg)
        return self.status()

    # -- config helpers -----------------------------------------------------------
    def _params(self, extra: dict | None = None) -> dict:
        cfg = self.config()
        p = {"api_key": cfg.get("api_key", "")}
        if cfg.get("access_token"):
            p["auth_token"] = cfg["access_token"]
        p.update(extra or {})
        return {k: v for k, v in p.items() if v}

    def _call(self, c: httpx.Client, method: str, extra: dict | None = None) -> list:
        r = c.get(API, params=self._params({"method": method, "format": "json", "nojsoncallback": 1}),
                  headers={"User-Agent": UA})
        if r.status_code == 401 or '"stat":"fail"' in r.text[:200]:
            m = re.search(r'"message":"([^"]+)"', r.text)
            msg = m.group(1) if m else r.text[:150]
            raise RuntimeError(f"Flickr {method} failed: {msg}")
        d = r.json()
        if d.get("stat") != "ok":
            raise RuntimeError(f"Flickr {method} failed: {d.get('message', r.text[:120])}")
        return d

    # -- status ---------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("api_key"):
            return {"authenticated": False, "who": "", "detail": "no API key set"}
        if not cfg.get("access_token"):
            return {"authenticated": False, "who": "", "detail": "key saved — click Authorize to sign in"}
        try:
            d = self._call(httpx.Client(timeout=30), "flickr.people.getInfo",
                           {"user_id": cfg.get("flickr_user_id") or "me"})
            p = d.get("person", {})
            who = (p.get("username") or {}).get("_content", "?") if isinstance(p.get("username"), dict) else str(p.get("username", "?"))
            cfg["flickr_user_id"] = (p.get("nsid") or {}).get("_content", "") if isinstance(p.get("nsid"), dict) else p.get("nsid", "")
            self.save_config(cfg)
            return {"authenticated": True, "who": who, "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    @staticmethod
    def _content(v) -> str:
        return v.get("_content", "") if isinstance(v, dict) else (v or "")

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        c = httpx.Client(timeout=30)
        try:
            # recent photos — Flickr's API window is the last ~500 uploads
            for page in (1, 2, 3, 4, 5):
                d = self._call(c, "flickr.photos.getRecent", {"per_page": 100, "page": page})
                photos = (d.get("photos") or {}).get("photo") or []
                if not photos:
                    break
                for ph in photos:
                    ts = datetime.fromtimestamp(int(ph["dateposted"]), tz=timezone.utc) \
                        if ph.get("dateposted", "").isdigit() else None
                    item = Item(
                        id=f"photo:{ph['id']}:{ph.get('secret', '')}",
                        platform=self.name,
                        kind="photo",
                        text=f"Photo: {self._content(ph.get('title'))} {self._content(ph.get('description'))}".strip()[:1000],
                        created_at=ts or datetime.now(timezone.utc),
                        url=f"https://www.flickr.com/photos/{ph.get('owner', '?')}/{ph['id']}",
                        extra={"photo_id": ph["id"], "secret": ph.get("secret", "")},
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
                time.sleep(0.3)

            # albums
            d = self._call(c, "flickr.photosets.getList", {"per_page": 100})
            for ps in (d.get("photoset") or {}).get("photoset") or []:
                ts = datetime.fromtimestamp(int(ps["datepostadded"]), tz=timezone.utc) \
                    if ps.get("datepostadded", "").isdigit() else None
                item = Item(
                    id=f"album:{ps['id']}",
                    platform=self.name,
                    kind="album",
                    text=f"Album: {self._content(ps.get('primary_title'))} ({(ps.get('photos') or {}).get('_content', '?')} photos)"[:1000],
                    created_at=ts or datetime.now(timezone.utc),
                    url=f"https://www.flickr.com/photos/{self._content(ps.get('owner_nsid'))}/{ps['id']}/album/",
                    extra={"photoset_id": ps["id"]},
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

            # favourited photos (newest first; API caps at a few hundred)
            d = self._call(c, "flickr.favorites.getList", {"per_page": 100})
            for ph in (d.get("photos") or {}).get("photo") or []:
                ts = datetime.fromtimestamp(int(ph["datedate"]), tz=timezone.utc) \
                    if ph.get("datedate", "").isdigit() else None
                item = Item(
                    id=f"favorite:{ph['id']}",
                    platform=self.name,
                    kind="favorite",
                    text=f"Favourited: {self._content(ph.get('title'))} (by {self._content(ph.get('owner_nickname'))})"[:1000],
                    created_at=ts or datetime.now(timezone.utc),
                    url=f"https://www.flickr.com/photos/{ph.get('owner', '?')}/{ph['id']}",
                    extra={"photo_id": ph["id"], "owner_id": ph.get("owner", "")},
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
        finally:
            c.close()

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        kind, rest = item.id.split(":", 1)
        if kind == "photo":
            photo_id, _, secret = rest.partition(":")
            extra = {"photo_id": photo_id}
            if secret:
                extra["secret"] = secret
            self._call(httpx.Client(timeout=30), "flickr.photos.delete", extra)
        elif kind == "album":
            self._call(httpx.Client(timeout=30), "flickr.photosets.delete", {"photoset_id": rest})
        elif kind == "favorite":
            ex = {"photo_id": rest}
            if item.extra.get("owner_id"):
                ex["owner_id"] = item.extra["owner_id"]
            self._call(httpx.Client(timeout=30), "flickr.favorites.remove", ex)
        else:
            raise RuntimeError(f"unknown flickr kind {kind}")
