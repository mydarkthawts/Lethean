"""Steam connector — profile PII, store reviews and forum posts, via your Steam Community session.

Setup (free, ~2 minutes):
  1. Log in to steamcommunity.com in your browser.
  2. DevTools (F12) → Application → Cookies → https://steamcommunity.com → copy the
     values of the `sessionid` and `steamLoginSecure` cookies here. The SteamID is
     recovered from steamLoginSecure automatically (it encodes STEAMID||token).

What it touches:
  * **profile** — About me, real name, location, custom URL: read from the profile
    edit page's embedded JSON (`data-account-info` / `data-profile-edit-state`),
    cleared/edited through the same `/edit/settings` save call the web form posts.
  * **review** — your store reviews, listed from store.steampowered.com/myreviews
    (paginated). Deletion uses the review page's own delete form (fetched per
    review, so it always carries a fresh token).
  * **forum_post** — threads you've posted in, from your profile's forumtopics tab.
    Steam gives no self-delete for forum posts (mods only), so these are listed for
    awareness; deleting one reports that clearly.

Note: Valve retired api.steamcommunity.com in mid-2025 (NXDOMAIN today); everything
here runs on steamcommunity.com / store.steampowered.com with plain cookie auth.
"""
from __future__ import annotations

import html as htmllib
import re
import time
from datetime import datetime, timezone
from urllib.parse import unquote

import httpx

from ..browser import api_headers
from ..filters import Filter
from .base import Connector, Item

COMMUNITY = "https://steamcommunity.com"
STORE = "https://store.steampowered.com"

_DATE_RE = re.compile(r"(\d{4}-\d{2}-\d{2})")


def _strip_html(s: str) -> str:
    s = htmllib.unescape(re.sub(r"<[^>]+>", " ", s or ""))
    return re.sub(r"\s+", " ", s).strip()


class SteamConnector(Connector):
    name = "steam"
    display_name = "Steam"
    kinds = ["profile", "review", "forum_post"]
    delete_delay = 0.6
    login_hint = (
        "Click Connect and log in as usual in the window that opens \u2014 sessionid and steamLoginSecure are picked up from the session automatically. Your SteamID is read from steamLoginSecure."
    )
    auth_fields = [
        ("sessionid", "sessionid cookie value (steamcommunity.com)"),
        ("steam_login_secure", "steamLoginSecure cookie value (encodes your SteamID)"),
    ]
    door = {"url": "https://store.steampowered.com/login/", "mode": "cookies_named", "pairs": [["sessionid", "sessionid"], ["steamLoginSecure", "steam_login_secure"]]}

    # -- helpers ------------------------------------------------------------------
    def _steamid(self) -> str:
        raw = unquote((self.config().get("steam_login_secure") or "").strip())
        m = re.match(r"^(\d{17})\|\|", raw)
        return m.group(1) if m else ""

    def _client(self) -> httpx.Client:
        cfg = self.config()
        headers = api_headers()
        cookies = {}
        if cfg.get("sessionid"):
            cookies["sessionid"] = cfg["sessionid"].strip()
        if cfg.get("steam_login_secure"):
            cookies["steamLoginSecure"] = cfg["steam_login_secure"].strip()
        c = httpx.Client(headers=headers, cookies=cookies, timeout=30, follow_redirects=False)
        return c

    def _edit_page(self, c: httpx.Client) -> str:
        sid = self._steamid()
        r = c.get(f"{COMMUNITY}/profiles/{sid}/edit/")
        if r.status_code in (301, 302, 303, 307, 308):
            loc = r.headers.get("location", "")
            if "login" in loc:
                raise PermissionError("Steam says you're not logged in — re-paste the two cookies")
        if r.status_code != 200:
            raise RuntimeError(f"Steam edit page failed: HTTP {r.status_code}")
        return r.text

    @staticmethod
    def _json_attr(page: str, attr: str) -> dict:
        m = re.search(attr + r'="([^"]+)"', page)
        if not m:
            return {}
        import json
        try:
            return json.loads(htmllib.unescape(m.group(1)))
        except ValueError:
            return {}

    # -- status --------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not (cfg.get("sessionid") or "").strip() or not (cfg.get("steam_login_secure") or "").strip():
            return {"authenticated": False, "who": "", "detail": "Paste both Steam cookies"}
        sid = self._steamid()
        if not sid:
            return {"authenticated": False, "who": "",
                    "detail": "Could not read your SteamID from steamLoginSecure (expected STEAMID||token)"}
        try:
            with self._client() as c:
                page = self._edit_page(c)
            info = self._json_attr(page, 'data-account-info')
            name = info.get("personaName") or ""
            if not name and "login" in page.lower()[:4000]:
                raise PermissionError("Steam redirected to the login page — cookies expired?")
            detail = f"SteamID {sid}"
            if info:
                detail += f" — profile edit page loaded ({len(info)} account fields)"
            return {"authenticated": True, "who": name or f"steam:{sid[-6:]}", "detail": detail}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        want = f.types or set(self.kinds)
        with self._client() as c:
            page = None
            if {"profile"} & want:
                page = self._edit_page(c)
                yield from self._profile_items(page, f)
            if "review" in want:
                yield from self._list_reviews(c, f, progress)
            if "forum_post" in want:
                yield from self._list_forum(c, f, progress)

    def _profile_items(self, page: str, f: Filter):
        info = self._json_attr(page, 'data-account-info')
        sid = self._steamid()
        url = f"{COMMUNITY}/profiles/{sid}/"
        fields = [
            ("summary", info.get("summary") or ""),
            ("realName", info.get("realName") or ""),
            ("location", " ".join(x for x in [info.get("country"), info.get("state"), info.get("city")] if x)),
            ("customUrl", info.get("customUrl") or ""),
        ]
        for key, val in fields:
            val = (val or "").strip()
            if not val:
                continue
            item = Item(
                id=f"steam:profile:{key}",
                platform=self.name,
                kind="profile",
                text=f"{key}: {val}"[:2000],
                created_at=datetime.now(timezone.utc),
                url=url,
                extra={"field": key, "value": val},
            )
            if f.matches(item):
                yield item

    def _list_reviews(self, c: httpx.Client, f: Filter, progress=None):
        seen: set[str] = set()
        for page_no in range(60):  # hard cap: 60 pages × 30 reviews
            r = c.get(f"{STORE}/myreviews/", params={"json": 1, "num_per_page": 30, "page_number": page_no})
            if r.status_code != 200:
                if progress:
                    progress(f"steam/myreviews: HTTP {r.status_code} on page {page_no}")
                return
            body = r.text
            # JSON variant when Steam serves it, HTML otherwise
            reviews = []
            if body.lstrip().startswith("{"):
                try:
                    import json
                    d = json.loads(body)
                    for rv in d.get("reviews", {}).get("list", []) or []:
                        reviews.append(rv)
                except ValueError:
                    pass
            if reviews:
                for rv in reviews:
                    rid = str(rv.get("review_id") or "")
                    if not rid or rid in seen:
                        continue
                    seen.add(rid)
                    ts = _parse_steam_date(str(rv.get("date_display") or ""))
                    item = self._review_item(rid, str(rv.get("appid") or ""),
                                             str(rv.get("recommend") or ""),
                                             str(rv.get("review_text") or ""), ts, f)
                    if item is not None:
                        yield item
                if not d.get("reviews", {}).get("has_next"):
                    return
            else:
                # HTML fallback: review anchors carry the id in a fragment
                links = re.findall(r'href="([^"]*?/app/(\d+)/[^"]*?)#review_(\d+)"', body)
                if not links and page_no > 0:
                    return
                for url, appid, rid in links:
                    if rid in seen:
                        continue
                    seen.add(rid)
                    item = self._review_item(rid, appid, "", "", None, f)
                    if item is not None:
                        yield item
            time.sleep(0.4)

    def _review_item(self, rid: str, appid: str, recommend: str, text: str,
                     ts: datetime | None, f: Filter) -> Item | None:
        ts = ts or datetime.now(timezone.utc)
        url = f"{STORE}/app/{appid}/#review_{rid}" if appid else f"{STORE}/myreviews/"
        item = Item(
            id=f"steam:review:{rid}",
            platform=self.name,
            kind="review",
            text=(text or recommend or "[store review]")[:2000],
            created_at=ts,
            url=url,
            extra={"review_id": rid, "appid": appid},
        )
        return item if f.matches(item) else None

    def _list_forum(self, c: httpx.Client, f: Filter, progress=None):
        sid = self._steamid()
        seen: set[str] = set()
        for page_no in range(30):
            r = c.get(f"{COMMUNITY}/profiles/{sid}/forumtopics", params={"p": page_no + 1})
            if r.status_code != 200:
                return
            body = r.text
            rows = re.findall(
                r'<a[^>]+href="(https://steamcommunity\.com/discussions/[^"]+)"[^>]*>([^<]{3,150})</a>',
                body)
            new_rows = [(u, t) for u, t in rows if u not in seen]
            for u, t in new_rows:
                seen.add(u)
            if not new_rows and page_no > 0:
                return
            for url, title in new_rows:
                title = _strip_html(title)
                item = Item(
                    id=f"steam:forum:{url.rstrip('/').split('/')[-1]}",
                    platform=self.name,
                    kind="forum_post",
                    text=title[:2000],
                    created_at=datetime.now(timezone.utc),  # page lists without per-row dates
                    url=url,
                    extra={"thread_url": url},
                )
                if f.matches(item):
                    yield item
            time.sleep(0.4)

    # -- deletion / edit -----------------------------------------------------------
    supports_edit = True
    edit_kinds = ["profile", "review"]

    def _save_profile_field(self, field: str, value: str) -> None:
        sid = self._steamid()
        cfg = self.config()
        data = {"sessionID": cfg["sessionid"].strip(), "type": "profileSave", "json": 1}
        keymap = {"summary": "summary", "realName": "realName",
                  "location": None, "customUrl": "customUrl"}
        if field == "location":
            if value:
                parts = value.split(None, 1)
                data["country"] = parts[0]
                data["state"] = parts[1] if len(parts) > 1 else ""
            else:  # clearing: wipe all three
                data.update({"country": "", "state": "", "city": ""})
        elif keymap.get(field):
            data[keymap[field]] = value
        with self._client() as c:
            r = c.post(f"{COMMUNITY}/profiles/{sid}/edit/settings", data=data)
        d = {}
        try:
            d = r.json()
        except ValueError:
            pass
        if r.status_code == 200 and d.get("success") in (1, True):
            return
        if r.status_code == 404 or d.get("success") in (0, False) and "not found" in str(d.get("errmsg", "")).lower():
            return
        raise RuntimeError(f"Steam profile save failed ({field}): HTTP {r.status_code} {str(d)[:120]}")

    def delete_item(self, item: Item) -> None:
        kind = item.kind
        if kind == "profile":
            self._save_profile_field(item.extra.get("field", ""), "")
        elif kind == "review":
            self._delete_review(item)
        else:
            raise RuntimeError(
                "Steam forum posts have no self-delete (a mod must remove them) — "
                f"open {item.url} and use the thread menu"
            )

    def _delete_review(self, item: Item) -> None:
        rid = item.extra.get("review_id") or ""
        with self._client() as c:
            r = c.get(item.url.split("#")[0])
            if r.status_code == 404:
                return
            body = r.text
            m = re.search(r'userreview/delete/' + re.escape(rid) + r'"[^>]*>(?:(?!</form>).)*?<input[^>]+name="token"[^>]+value="([^"]+)"',
                          body, re.S)
            if not m:
                m = re.search(r'name="token"[^>]+value="([^"]{8,})"', body)
            token = m.group(1) if m else ""
            rd = c.post(f"{STORE}/userreview/delete/{rid}",
                        data={"sessionID": self.config()["sessionid"].strip(), "token": token},
                        headers={"Referer": item.url.split("#")[0]})
        if rd.status_code in (200, 302, 303):
            return
        raise RuntimeError(f"Steam review delete failed ({rid}): HTTP {rd.status_code} {rd.text[:120]}")

    def edit_item(self, item: Item, text: str) -> None:
        if item.kind == "profile":
            self._save_profile_field(item.extra.get("field", ""), text)
        elif item.kind == "review":
            # review edit form lives on the review page; reuse its token
            with self._client() as c:
                r = c.get(item.url.split("#")[0])
                m = re.search(r'name="token"[^>]+value="([^"]{8,})"', r.text)
                rd = c.post(f"{STORE}/userreview/edit/{item.extra.get('review_id', '')}",
                            data={"sessionID": self.config()["sessionid"].strip(),
                                  "token": m.group(1) if m else "", "reviewText": text},
                            headers={"Referer": item.url.split("#")[0]})
            if rd.status_code not in (200, 302, 303):
                raise RuntimeError(f"Steam review edit failed: HTTP {rd.status_code} {rd.text[:120]}")


def _parse_steam_date(s: str) -> datetime | None:
    m = _DATE_RE.search(s or "")
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1), "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
