"""Yelp connector — your business reviews, via your logged-in www.yelp.com session.

Setup (free, ~2 minutes):
  1. Log in to yelp.com in your browser.
  2. Open your profile (click your avatar → Profile) — the URL is
     `yelp.com/userdetails?userid=XXXXXXXX` ; copy that userid here.
  3. DevTools (F12) → Network → refresh → any request to www.yelp.com → Request
     Headers → copy the entire value of the `cookie` header here.

Yelp is the most bot-protected of our connectors (DataDome): if you're on a VPN or
datacenter IP it may show a captcha even with valid cookies — the status line tells
you when that's happening. Enumeration parses your userdetails page (server-rendered
review cards); deletion posts to the same ajax endpoint the profile page's Delete
button calls, with the CSRF token from your session cookie.
"""
from __future__ import annotations

import hashlib
import html as htmllib
import re
from datetime import datetime, timedelta, timezone

import httpx

from ..browser import api_headers
from ..filters import Filter
from .base import Connector, Item

WEB = "https://www.yelp.com"

_REL_DATE = re.compile(r"(\d+)\s+(second|minute|hour|day|week|month|year)s?\s+ago", re.I)
_UNIT_S = {"second": 1, "minute": 60, "hour": 3600, "day": 86400,
           "week": 604800, "month": 2592000, "year": 31536000}


def _strip_html(s: str) -> str:
    s = htmllib.unescape(re.sub(r"<[^>]+>", " ", s or ""))
    return re.sub(r"\s+", " ", s).strip()


class YelpConnector(Connector):
    name = "yelp"
    display_name = "Yelp"
    kinds = ["review"]
    delete_delay = 0.8
    login_hint = (
        "Click Connect and log in as usual in the window that opens \u2014 the cookie header is picked up from the session automatically; paste your userid (from userdetails?userid=...) if asked. If Yelp shows a bot check (VPN/datacenter IP), status will say so."
    )
    auth_fields = [
        ("userid", "Your userid (from your profile URL)"),
        ("cookie_header", "Full cookie header value from www.yelp.com requests"),
    ]
    door = {"url": "https://www.yelp.com/login", "mode": "cookies", "field": "cookie_header"}

    # -- helpers ------------------------------------------------------------------
    def _cookie(self) -> str:
        c = (self.config().get("cookie_header") or "").strip()
        return c.replace("cookie:", "").strip() if c else ""

    def _csrf(self) -> str:
        m = re.search(r"(?:^|;\s*)csrf_token=([^;]+)", self._cookie())
        return m.group(1) if m else ""

    def _client(self) -> httpx.Client:
        headers = api_headers()
        headers["Referer"] = WEB + "/"
        c = httpx.Client(headers=headers, timeout=30, follow_redirects=True)
        cookie = self._cookie()
        if cookie:
            c.headers["Cookie"] = cookie
        return c

    def _profile_page(self, c: httpx.Client) -> str:
        uid = (self.config().get("userid") or "").strip()
        r = c.get(f"{WEB}/userdetails", params={"userid": uid})
        if r.status_code == 404:
            raise RuntimeError(f"Yelp profile not found for userid {uid!r} — check the userid")
        if r.status_code != 200:
            raise RuntimeError(f"Yelp userdetails failed: HTTP {r.status_code}")
        return r.text

    @staticmethod
    def _looks_like_botcheck(page: str) -> bool:
        low = page.lower()
        markers = ("captcha-delivery", "datadome", "ddg-test", "challenge-platform",
                   "cf-challenge", "are you a robot")
        return any(m in low for m in markers) or (len(page) < 30000 and "review" not in low)

    # -- status --------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not (cfg.get("userid") or "").strip():
            return {"authenticated": False, "who": "", "detail": "No userid set"}
        if not (cfg.get("cookie_header") or "").strip():
            return {"authenticated": False, "who": "",
                    "detail": "Userid set — paste the cookie header too"}
        try:
            with self._client() as c:
                page = self._profile_page(c)
            if self._looks_like_botcheck(page):
                return {"authenticated": False, "who": "",
                        "detail": "Yelp is showing a bot check (DataDome) — cookies look fine; "
                                  "try without a VPN or re-paste after solving it in the browser"}
            name_m = re.search(r'<meta[^>]+property="og:title"[^>]+content="([^"]+)"', page)
            n_reviews = len(re.findall(r'/biz/[A-Za-z0-9._%-]+', page))
            who = htmllib.unescape(name_m.group(1)).split(" on Yelp")[0] if name_m else f"yelp:{cfg['userid'][:6]}"
            return {"authenticated": True, "who": who,
                    "detail": f"Profile loaded — {n_reviews} business link(s) visible on page 1"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        if "review" not in (f.types or {"review"}):
            return
        with self._client() as c:
            page = self._profile_page(c)
        if self._looks_like_botcheck(page):
            raise RuntimeError("Yelp bot check (DataDome) — solve it once in your browser, then re-run")
        for rv in _parse_reviews(page, self.config().get("userid", "")):
            item = Item(
                id=rv["id"],
                platform=self.name,
                kind="review",
                text=(rv["business"] + ": " if rv["business"] else "") + rv["text"][:2000],
                created_at=rv["ts"],
                url=rv["url"],
                extra={"biz_slug": rv["biz_slug"], "review_id": rv["review_id"],
                       "rating": rv.get("rating", "")},
            )
            if f.matches(item):
                yield item

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        rid = item.extra.get("review_id") or ""
        if not rid:
            raise RuntimeError(
                "No review id found on the page (Yelp layout may have changed) — delete manually at " + item.url
            )
        headers = {"X-CSRFToken": self._csrf(), "Referer": f"{WEB}/userdetails?userid={self.config().get('userid', '')}"}
        with self._client() as c:
            r = c.post(f"{WEB}/ajax/reviews/{rid}/delete", headers=headers)
        if r.status_code in (200, 201, 204):
            return
        if r.status_code in (404, 410):
            return
        raise RuntimeError(f"Yelp delete failed ({rid}): HTTP {r.status_code} {r.text[:150]} — "
                           "if it's a 403/405 the ajax path may have changed; delete manually at " + item.url)


def _parse_reviews(page: str, userid: str) -> list[dict]:
    """Pull review cards out of a userdetails page.

    Yelp's DOM shifts without notice, so this tries several shapes:
      1. explicit data attributes (data-review-id / data-biz-id)
      2. per-card blocks around /biz/ links with a nearby date + text
    Each result: {id, review_id, biz_slug, business, url, ts, text, rating}
    """
    out: list[dict] = []
    seen: set[str] = set()

    # --- strategy 1: explicit data attributes ------------------------------------
    cards = re.findall(r'data-review-id="(\d+)"', page)
    if cards:
        for m in re.finditer(r'data-review-id="(\d+)"', page):
            rid = m.group(1)
            if rid in seen:
                continue
            window = page[max(0, m.start() - 3000): m.end() + 6000]
            biz_m = re.search(r'href="(?:https?://[^/]*yelp\.com)?(/biz/[A-Za-z0-9._%-]+)"', window)
            name_m = re.search(r'data-biz-name="([^"]+)"', window)
            date_m = re.search(r'<time[^>]+datetime="([^"]+)"', window)
            text_m = re.search(r'data-review-text="([^"]*)"', window)
            body_m = re.search(r'<p[^>]*class="[^"]*review[^"]*text[^"]*"[^>]*>(.*?)</p>', window, re.S)
            ts = _ts_from(date_m.group(1) if date_m else None,
                          window[m.start() - 3000:m.end()])
            text = htmllib.unescape(text_m.group(1)) if text_m else (
                _strip_html(body_m.group(1)) if body_m else "")
            slug = biz_m.group(1).split("/")[-1] if biz_m else ""
            if name_m:
                business = htmllib.unescape(name_m.group(1))
            elif biz_m:
                am = re.search(re.escape(biz_m.group(0)) + r">([^<]{2,120})</a>", window)
                business = _strip_html(am.group(1)) if am else slug
            else:
                business = slug
            seen.add(rid)
            out.append({"id": f"yelp:review:{rid}", "review_id": rid, "biz_slug": slug,
                        "business": business,
                        "url": f"{WEB}/biz/{slug}" if slug else f"{WEB}/userdetails?userid={userid}",
                        "ts": ts, "text": text[:2000]})
        if out:
            return out

    # --- strategy 2: /biz/ link cards ---------------------------------------------
    for m in re.finditer(r'<a[^>]+href="(?:https?://[^/]*yelp\.com)?(/biz/[A-Za-z0-9._%-]+)"[^>]*>([^<]{2,120})</a>', page):
        slug = m.group(1).split("/")[-1]
        name = _strip_html(m.group(2))
        if not name or slug in {x["biz_slug"] for x in out}:
            continue
        window = page[m.end(): m.end() + 5000]
        frag = re.search(r'#review_(\d+)', window[:2000])
        rid = frag.group(1) if frag else ""
        date_m = re.search(r'<time[^>]+datetime="([^"]+)"', window)
        rel_m = _REL_DATE.search(window[:3000])
        text_m = re.search(r'(?:data-review-text="([^"]*)")', window)
        body_m = re.search(r'<p[^>]*>([^<]{40,2500})</p>', window)
        ts = _ts_from(date_m.group(1) if date_m else None,
                      window[:3000], rel=rel_m)
        text = htmllib.unescape(text_m.group(1)) if text_m else (
            _strip_html(body_m.group(1)) if body_m else "")
        key = rid or (slug, ts.isoformat() if ts else "", text[:80])
        if key in seen:
            continue
        seen.add(key)
        out.append({"id": f"yelp:review:{rid}" if rid else
                    f"yelp:review:{hashlib.sha1((slug + str(ts) + text).encode()).hexdigest()[:16]}",
                   "review_id": rid, "biz_slug": slug, "business": name,
                   "url": f"{WEB}/biz/{slug}" + (f"#review_{rid}" if rid else ""),
                   "ts": ts or datetime.now(timezone.utc), "text": text[:2000]})
    return out


def _ts_from(iso: str | None, window: str, rel=None) -> datetime:
    if iso:
        m = re.search(r"(\d{4}-\d{2}-\d{2})", iso)
        if m:
            try:
                return datetime.strptime(m.group(1), "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                pass
    if rel:
        n, unit = int(rel.group(1)), rel.group(2).lower()
        return datetime.now(timezone.utc) - timedelta(seconds=n * _UNIT_S[unit])
    return datetime.now(timezone.utc)
