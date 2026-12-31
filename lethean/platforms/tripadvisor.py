"""TripAdvisor connector — your reviews, via your logged-in tripadvisor.com session.

Setup (free, ~2 minutes):
  1. Log in to tripadvisor.com in your browser.
  2. Open your profile (top-right avatar → Profile). Your username is the
     word after `/Profile/` in the URL — paste it here.
  3. DevTools (F12) → Network → refresh → any request to tripadvisor.com →
     Request Headers → copy the entire value of the `cookie` header here.

How it works: TripAdvisor's web app talks to one GraphQL endpoint
(`POST /data/graphql/batched`) using *pre-registered query ids* — no query
text on the wire. The ids below were lifted from the site's own JS bundles:
  * FEED_QUERY_ID  — Mixer_getActivityFeed (paged, cursor-based)
  * DELETE_QUERY_ID — the generic activity delete mutation
  * DELETE_REVIEW_QUERY_ID — the dedicated DeleteReview mutation (fallback)
The profile page is server-rendered and embeds a per-session JSON blob with
`isMember` / `loggedInUserId`, which is what status() checks. If TripAdvisor
rotates the pre-registered ids, enumeration falls back to parsing the
profile page's review cards directly (first page only) and the delete falls
back to the dedicated mutation — each failure names exactly what broke.
"""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

import httpx

from ..browser import api_headers
from ..filters import Filter
from .base import Connector, Item

WEB = "https://www.tripadvisor.com"
GQL_PATH = "/data/graphql/batched"

FEED_QUERY_ID = "5fb87454c9be883f"      # Mixer_getActivityFeed (userId, includeViewerState, first, after)
DELETE_QUERY_ID = "c664e3ee656b9563"    # activity delete: {contentType, id}
DELETE_REVIEW_QUERY_ID = "63d9e0776febbdd0"  # DeleteReview: {id, reason, comment}

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


def _parse_date(s: str | None) -> datetime:
    """TripAdvisor dates come as 'Sep 2025' or ISO-ish strings."""
    if not s:
        return datetime.now(timezone.utc)
    s = str(s).strip()
    m = re.match(r"([A-Za-z]{3,9})\s+(\d{4})(?:-|\s+)(\d{1,2})?", s)
    if m:
        mon = _MONTHS.get(m.group(1)[:3].title()) or _MONTHS.get(m.group(1)[:3])
        if mon:
            day = int(m.group(3)) if m.group(3) else 1
            try:
                return datetime(int(m.group(2)), mon, min(day, 28), tzinfo=timezone.utc)
            except ValueError:
                pass
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        try:
            return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


class TripAdvisorConnector(Connector):
    name = "tripadvisor"
    display_name = "TripAdvisor"
    kinds = ["review"]
    delete_delay = 1.0
    login_hint = (
        "Click Connect and log in as usual in the window that opens \u2014 the cookie header is picked up from the session automatically; paste your profile username (from /Profile/<username>) if asked. TripAdvisor runs DataDome: on VPN/datacenter IPs it may show a captcha."
    )
    auth_fields = [
        ("username", "Your Tripadvisor username (from your profile URL)"),
        ("cookie_header", "Full cookie header value from tripadvisor.com requests"),
    ]
    door = {"url": "https://www.tripadvisor.com/", "mode": "cookies", "field": "cookie_header"}

    # -- helpers ------------------------------------------------------------------
    def _cookie(self) -> str:
        c = (self.config().get("cookie_header") or "").strip()
        return c.replace("cookie:", "").strip() if c else ""

    def _client(self) -> httpx.Client:
        headers = api_headers()
        headers["Referer"] = WEB + "/"
        c = httpx.Client(headers=headers, timeout=30, follow_redirects=True)
        cookie = self._cookie()
        if cookie:
            c.headers["Cookie"] = cookie
        return c

    def _profile_page(self, c: httpx.Client) -> str:
        user = (self.config().get("username") or "").strip()
        r = c.get(f"{WEB}/Profile/{user}")
        if r.status_code == 404:
            raise RuntimeError(f"TripAdvisor profile not found for {user!r} — check the username")
        if r.status_code != 200:
            raise RuntimeError(f"TripAdvisor profile page failed: HTTP {r.status_code}")
        return r.text

    @staticmethod
    def _auth_blob(page: str) -> dict:
        """The server embeds {isMember, csrfToken, altSessId, loggedInUserId} in every page."""
        m = re.search(r'\{\s*"isMember":(true|false)\s*,\s*"csrfToken":"([^"]*)"\s*,'
                      r'\s*"altSessId":"([^"]*)"\s*,\s*"loggedInUserId":(null|\d+)\s*\}', page)
        if not m:
            return {}
        return {"isMember": m.group(1) == "true", "csrfToken": m.group(2),
                "altSessId": m.group(3), "loggedInUserId": None if m.group(4) == "null" else int(m.group(4))}

    @staticmethod
    def _looks_like_challenge(page: str) -> bool:
        return len(page) < 60000 and "contributions" not in page and "Activity Feed" not in page

    def _gql(self, c: httpx.Client, query_id: str, variables: dict) -> dict:
        body = {"extensions": {"preRegisteredQueryId": query_id}, "variables": variables}
        r = c.post(WEB + GQL_PATH, json=body, headers={"Content-Type": "application/json",
                                                       "Accept": "application/json"})
        if r.status_code not in (200, 400):
            raise RuntimeError(f"TripAdvisor GraphQL HTTP {r.status_code}: {r.text[:150]}")
        try:
            data = r.json()
        except Exception:  # noqa: BLE001
            raise RuntimeError("TripAdvisor returned non-JSON — DataDome bot check? Solve it once in your browser")
        if isinstance(data, list):
            data = data[0] if data else {}
        return data

    # -- status --------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        user = (cfg.get("username") or "").strip()
        if not user:
            return {"authenticated": False, "who": "", "detail": "No username set"}
        if not (cfg.get("cookie_header") or "").strip():
            return {"authenticated": False, "who": "", "detail": "Username set — paste the cookie header too"}
        try:
            with self._client() as c:
                page = self._profile_page(c)
                if self._looks_like_challenge(page):
                    time.sleep(4)  # JS challenge usually resolves on its own
                    page = self._profile_page(c)
            blob = self._auth_blob(page)
            if not blob:
                return {"authenticated": False, "who": "",
                        "detail": "Profile loaded but the session blob wasn't found — re-paste the cookie header"}
            if not blob.get("isMember"):
                return {"authenticated": False, "who": "",
                        "detail": "Cookie is valid but not logged in as this profile — log in in your browser, then re-paste"}
            title_m = re.search(r'<title>([^<]+)\s*\(@' + re.escape(user) + r'\)', page)
            who = title_m.group(1).strip() if title_m else user
            contrib = re.search(r'(\d+)\s+contributions?', page, re.I)
            detail = f"Logged in as @{user}"
            if contrib:
                detail += f" — {contrib.group(1)} contributions on profile"
            return {"authenticated": True, "who": who, "detail": detail}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def _feed_items(self, c: httpx.Client):
        """Yield raw review dicts from the activity feed (cursor-paged)."""
        user = self.config().get("username", "")
        cursor = None
        for _ in range(200):  # hard cap: 200 pages x 15 items
            variables = {"userId": user, "includeViewerState": False, "first": 15}
            if cursor:
                variables["after"] = cursor
            data = self._gql(c, FEED_QUERY_ID, variables)
            feed = (data.get("data") or {}).get("Mixer_getActivityFeed")
            if feed is None:
                raise RuntimeError(
                    "TripAdvisor's activity-feed query id may have rotated (response had no "
                    f"Mixer_getActivityFeed: {json.dumps(data)[:150]}) — delete manually from your profile"
                )
            for it in feed.get("items") or []:
                yield it
            if not feed.get("hasMore") or not feed.get("nextCursor"):
                return
            cursor = feed["nextCursor"]
            time.sleep(0.4)

    def _parse_feed_item(self, it: dict) -> dict | None:
        """Normalize one activity-feed item; only REVIEWs are deletable here."""
        if not isinstance(it, dict):
            return None
        typ = (it.get("type") or "").upper()
        review = it.get("review") or it  # some shapes nest under 'review'
        if not isinstance(review, dict):
            review = it
        rid = (review.get("id") or it.get("reviewId") or it.get("id") or "")
        if not rid:
            return None
        title = review.get("title") or it.get("title") or ""
        text = review.get("text") or it.get("text") or ""
        loc = review.get("location") or it.get("location") or {}
        name = (loc.get("name") if isinstance(loc, dict) else "") or it.get("locationName") or ""
        url = it.get("url") or (loc.get("url") if isinstance(loc, dict) else "") or it.get("shareUrl") or ""
        ts_raw = (it.get("postedAt") or it.get("dateString") or review.get("createdAt")
                  or review.get("postedAt") or "")
        return {"type": typ, "id": str(rid), "title": title, "text": text,
                "name": name, "url": url, "ts": _parse_date(ts_raw)}

    def list_items(self, f: Filter, progress=None):
        if "review" not in (f.types or {"review"}):
            return
        emitted = 0
        with self._client() as c:
            try:
                for it in self._feed_items(c):
                    parsed = self._parse_feed_item(it)
                    if not parsed or parsed["type"] != "REVIEW":
                        continue
                    text = (parsed["name"] + ": " if parsed["name"] else "") + \
                           (parsed["title"] + " — " if parsed["title"] else "") + parsed["text"]
                    item = Item(
                        id=f"tripadvisor:review:{parsed['id']}",
                        platform=self.name,
                        kind="review",
                        text=text[:1000],
                        created_at=parsed["ts"],
                        url=(WEB + parsed["url"]) if str(parsed["url"]).startswith("/") else str(parsed["url"] or ""),
                        extra={"review_id": parsed["id"]},
                    )
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                    if f.can_stop(parsed["ts"]):
                        return
            except RuntimeError as e:
                # fallback: parse the server-rendered profile page (first ~15 cards)
                if "query id may have rotated" not in str(e) and "activity-feed" not in str(e):
                    raise
                for rv in _parse_profile_cards(self._profile_page(c), self.config().get("username", "")):
                    text = (rv["name"] + ": " if rv["name"] else "") + rv["title"] + " — " + rv["text"]
                    item = Item(
                        id=f"tripadvisor:review:{rv['id']}",
                        platform=self.name,
                        kind="review",
                        text=text[:1000],
                        created_at=rv["ts"],
                        url=WEB + rv["url"],
                        extra={"review_id": rv["id"]},
                    )
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                    if f.can_stop(rv["ts"]):
                        return

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        rid = item.extra.get("review_id") or ""
        if not rid:
            raise RuntimeError("No review id on this item — re-scan and try again (or delete manually at " + item.url + ")")
        with self._client() as c:
            # 1) the generic activity-delete mutation
            data = self._gql(c, DELETE_QUERY_ID, {"contentType": "REVIEW", "id": rid})
            ok, err = _gql_outcome(data)
            if ok:
                return
            # 2) the dedicated DeleteReview mutation (reason must be a known enum;
            #    'OTHER' requires a comment, so use RESOLVED)
            data = self._gql(c, DELETE_REVIEW_QUERY_ID, {"id": int(rid) if rid.isdigit() else rid,
                                                          "reason": "RESOLVED", "comment": ""})
            ok2, err2 = _gql_outcome(data)
            if ok2:
                return
            raise RuntimeError(
                f"TripAdvisor delete failed for review {rid}: {err[:120]} / {err2[:120]} — "
                "delete manually at " + item.url
            )


def _gql_outcome(data) -> tuple[bool, str]:
    """(success?, error-text) for a TripAdvisor batched-GraphQL response."""
    if isinstance(data, list):
        data = data[0] if data else {}
    if not isinstance(data, dict):
        return False, f"unexpected response {str(data)[:120]}"
    errors = data.get("errors") or []
    d = data.get("data") or {}
    # success markers: deletedReviewIds present, or no errors at all
    if d.get("deletedReviewIds"):
        return True, ""
    if not errors and d:
        return True, ""
    if not errors and not d:
        return False, "empty response (query id may have rotated)"
    msg = errors[0].get("message", "") if isinstance(errors[0], dict) else str(errors[0])
    # 'already deleted' style messages count as success
    if re.search(r"(not found|already|deleted)", msg, re.I):
        return True, ""
    return False, msg[:200]


def _parse_profile_cards(page: str, username: str) -> list[dict]:
    """Fallback enumeration: review cards on the server-rendered profile page.

    Each card is a <details> block containing the venue name, rating,
    'Mon YYYY' date, the review title linked to /ShowUserReviews-...-r{id}-...
    and the review body. Returns at most what the first page shows (~15).
    """
    out: list[dict] = []
    seen: set[str] = set()
    # each card: a ShowUserReviews link with r{id}, then title, then body
    for m in re.finditer(r'href="(/ShowUserReviews-[^"]*-r(\d+)-[^"]*)"[^>]*>(?:(?!</a>).)*?<div class="j W">([^<]*)</div>', page, re.S):
        url, rid, title = m.group(1), m.group(2), m.group(3).strip()
        if rid in seen:
            continue
        window = page[m.end(): m.end() + 4000]
        before = page[max(0, m.start() - 3000): m.end()]
        body_m = re.search(r'<div class="biGQs AWdfh">(.*?)</div>', window, re.S)
        date_m = re.search(r'>([A-Z][a-z]{2} \d{4})</div>', before + window)
        name_m = re.search(r'class="biGQs alXOW[^>]*>([^<]{3,120})</div>', before)
        text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body_m.group(1) if body_m else "")).strip()
        seen.add(rid)
        out.append({"id": rid, "title": title, "text": text[:2000],
                    "name": name_m.group(1).strip() if name_m else "",
                    "url": url, "ts": _parse_date(date_m.group(1) if date_m else None)})
    return out
