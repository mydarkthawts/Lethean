"""TikTok (tiktok.com) connector — your logged-in web session, no API key, no OAuth.

This talks to TikTok's own web endpoints with the cookie from your logged-in
browser — no developer app, no quota, no subscription. Paste the full
`cookie` header from a tiktok.com tab (DevTools → Network → any request to
www.tiktok.com → Request Headers → copy the whole `cookie` value).

Endpoints (TikTok Studio's own; both accept plain cookie auth — no msToken,
X-Bogus or X-Gnarly signature is required, even though the page's own requests
carry them):
  * POST /tiktok/creator/manage/item_list/v1/   — your posts, cursor-paginated
  * POST /tiktok/post/edit/v1/                  — delete one post
    (the tidier-looking /tiktok/creator/item/delete/v1/ is dead: it sits in
    their bundle and does nothing)

What gets deleted:
  * **Posts you published** — public AND private. We crawl the list in both sort
    directions because sorting by post_time descending silently omits private
    posts (measured: one account returned 158 of its 190 posts that way).
    Deleted posts land in Activity centre → Recently deleted and are restorable
    for 30 days.

Not covered yet: comments you left on other people's videos — TikTok's web app
has per-video comment lists but no account-wide "my comments" index.

Rate limits (measured, not theoretical): ~24 deletes/sec trips TikTok's Akamai
edge block, which locks the whole of tiktok.com for 15–60 minutes. We pace
deletes at one every 2 s, treat HTTP 403/429 as throttling with backoff retries,
and abort immediately on an Akamai "Access Denied" body — because further
requests extend the ban.
"""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlencode

import httpx

from ..browser import page_headers, user_agent  # shared browser identity for outbound requests
from ..filters import Filter
from .ai_chat_base import parse_ts
from .base import Connector, Item

ORIGIN = "https://www.tiktok.com"
LIST_PATH = "/tiktok/creator/manage/item_list/v1/"
EDIT_PATH = "/tiktok/post/edit/v1/"
QUERY = {"aid": "1988", "app_name": "tiktok_creator_center",
         "device_platform": "web_pc", "channel": "tiktok_web", "locale": "en-GB"}
PAGE_SIZE = 30
MAX_PAGES = 300  # per direction (9k posts) — plenty for a personal account
EDGE_MARKERS = re.compile(r"Access Denied|edgesuite|Reference #", re.I)
UA = user_agent()


def _to_int(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


class TikTokConnector(Connector):
    name = "tiktok"
    display_name = "TikTok"
    handoff_url = "https://www.tiktok.com/"  # round 25: login wall the owner passes in the handoff window
    kinds = ["post"]
    delete_delay = 2.0  # measured safe pace; ~24/sec trips the Akamai edge block
    login_hint = (
        "Paste the full cookie header from a logged-in tiktok.com tab (DevTools → Network → any "
        "request to www.tiktok.com → Request Headers → copy the entire `cookie` value). No API key, "
        "no OAuth — this drives TikTok's own web endpoints. Cookies expire after a while; re-paste when scans start failing."
    )
    auth_fields = [("cookie", "Full cookie header (logged-in tiktok.com session)")]

    # -- client -----------------------------------------------------------------
    def _headers(self) -> dict:
        cookie = (self.config().get("cookie") or "").strip()
        if not cookie:
            raise RuntimeError(
                "No cookie set — paste the full cookie header from a logged-in tiktok.com tab")
        return {"cookie": cookie, "content-type": "application/json",
                "user-agent": UA, "referer": f"{ORIGIN}/"}

    def _post(self, c: httpx.Client, path: str, body: dict, retries: int = 1) -> dict:
        """POST one Studio endpoint; retry through throttling, abort on an edge block."""
        last: RuntimeError | None = None
        for attempt in range(retries + 1):
            r = c.post(f"{path}?{urlencode(QUERY)}", json=body, headers=self._headers(), timeout=30)
            if r.status_code in (403, 429):
                text = r.text[:400]
                edge = bool(EDGE_MARKERS.search(text))
                last = RuntimeError(
                    ("blocked at TikTok's edge (Akamai) — too many requests too fast; "
                     "wait 15–60 min until tiktok.com loads normally, then retry") if edge
                    else f"throttled by TikTok (HTTP {r.status_code})")
                last.edge_blocked = edge  # type: ignore[attr-defined]
                if edge or attempt >= retries:
                    raise last
                time.sleep(5 * (attempt + 1))
                continue
            ctype = r.headers.get("content-type", "")
            if "json" not in ctype:
                raise RuntimeError(
                    f"unexpected non-JSON reply (HTTP {r.status_code}) — session may have expired")
            return r.json()
        raise last  # pragma: no cover

    @staticmethod
    def _username_from_html(html: str) -> str:
        """Best-effort: pull the logged-in handle out of the page's rehydration JSON."""
        # TikTok ships it as <script id="__UNIVERSAL_DATA_FOR_REHYDRATION__">{...}</script>
        m = re.search(r'id="__UNIVERSAL_DATA_FOR_REHYDRATION__"[^>]*>(\{.*?\})\s*</script>', html, re.S)
        if not m:
            m = re.search(r'"__UNIVERSAL_DATA_FOR_REHYDRATION__"\s*:\s*(\{.*?\})', html, re.S)
        if m:
            try:
                data = json.loads(m.group(1))
            except Exception:  # noqa: BLE001
                return ""
        else:
            return ""
        found: list[tuple[str, str]] = []

        def walk(node, path=""):
            if isinstance(node, dict):
                uid = node.get("uniqueId")
                if isinstance(uid, str) and uid:
                    found.append((path, uid))
                for k, v in node.items():
                    walk(v, f"{path}.{k}")
            elif isinstance(node, list):
                for i, v in enumerate(node[:50]):  # bound the feed items
                    walk(v, f"{path}[{i}]")

        walk(data)
        for p, uid in found:  # prefer an explicit self/user-detail node
            if "user-detail" in p or p.endswith(".self"):
                return uid
        return found[0][1] if found else ""

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        cookie = (self.config().get("cookie") or "").strip()
        if not cookie:
            return {"authenticated": False, "who": "", "detail": "No cookie set"}
        try:
            with httpx.Client(follow_redirects=True) as c:
                data = self._post(c, LIST_PATH, {
                    "cursor": 0, "size": 1,
                    "query": {"conditions": [], "sort_orders": [{"field_name": "post_time", "order": 2}]},
                })
                if data.get("status_code") != 0:
                    msg = data.get("status_msg") or f"status_code {data.get('status_code')}"
                    return {"authenticated": False, "who": "", "detail": str(msg)[:200]}
                who = ""
                try:
                    r = c.get(f"{ORIGIN}/", headers=page_headers())
                    if r.status_code == 200:
                        who = self._username_from_html(r.text)
                except Exception:  # noqa: BLE001 — username is cosmetic
                    pass
                return {"authenticated": True, "who": f"@{who}" if who else "",
                        "detail": "web session valid" + (f" ({len(data.get('item_list') or [])} recent post visible)" if data.get("item_list") else "")}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def _crawl(self, c: httpx.Client, order: int) -> dict:
        """One full crawl in one sort direction → {item_id: raw item}."""
        out: dict = {}
        cursor = 0
        for _ in range(MAX_PAGES):
            data = self._post(c, LIST_PATH, {
                "cursor": cursor, "size": PAGE_SIZE,
                "query": {"conditions": [], "sort_orders": [{"field_name": "post_time", "order": order}]},
            })
            if data.get("status_code") != 0:
                raise RuntimeError(data.get("status_msg") or f"list failed (status_code {data.get('status_code')})")
            for raw in data.get("item_list") or []:
                iid = str(raw.get("item_id") or "")
                if iid:
                    out[iid] = raw
            if not data.get("has_more"):
                break
            cursor = data.get("cursor", 0)
            time.sleep(0.25)
        return out

    def list_items(self, f: Filter, progress=None):
        with httpx.Client(follow_redirects=True) as c:
            merged = self._crawl(c, order=2)      # newest first (what the UI expects)
            merged.update(self._crawl(c, order=1))  # ascending catches private posts the descending crawl omits
        items = []
        for iid, raw in merged.items():
            ts = parse_ts(raw.get("post_time") or raw.get("create_time"))
            if ts is None:
                continue
            items.append(Item(
                id=iid,
                platform=self.name,
                kind="post",
                text=(raw.get("desc") or "")[:1000],
                created_at=ts,
                url=f"{ORIGIN}/video/{iid}",
                extra={"visibility": raw.get("visibility"),
                       "is_pinned": bool(raw.get("is_pinned")),
                       "like_count": _to_int(raw.get("like_count")),
                       "play_count": _to_int(raw.get("play_count"))},
            ))
        items.sort(key=lambda it: it.created_at, reverse=True)
        emitted = 0
        for item in items:
            if f.matches(item):
                emitted += 1
                yield item
                if progress:
                    progress(emitted)
                if f.max_items and emitted >= f.max_items:
                    return
            if f.can_stop(item.created_at):
                return

    # -- deletion -------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        with httpx.Client(follow_redirects=True) as c:
            data = self._post(c, EDIT_PATH,
                              {"aweme_id": item.id, "scene": 1, "delete": {"delete_type": 1}},
                              retries=2)
        code = data.get("status_code")
        if code == 0:
            return
        if code == 2053:
            return  # post not found — already deleted
        raise RuntimeError(
            f"delete refused: status_code {code}" + (f" — {data['status_msg']}" if data.get("status_msg") else ""))
