"""Quora connector.

Quora's web app is a React/Relay frontend over a private GraphQL endpoint, fronted
by Cloudflare. We drive it exactly like the logged-in browser does:

  1. GET /profile/{username} with your pasted cookie header — the page HTML carries
     the per-session tokens (formkey, revision, broadcast id, window id) and your uid.
  2. POST /graphql/gql_para_POST with those headers + a query name & hash taken from
     Quora's own JS bundles (they rotate when Quora ships a new frontend — if scans
     start failing with HTTP 400, that's why; the job log says so).

Covers your public answers (the main PII surface). Deletion is Quora's own
delete/restore toggle, same as the UI's trash button.
"""
from __future__ import annotations

import base64
import json
import re
import time
from datetime import datetime, timezone

import httpx

from ..browser import user_agent
from ..filters import Filter
from .base import Connector, Item

SITE = "https://www.quora.com"
GQL_PATH = "/graphql/gql_para_POST"
UA = user_agent()

# Operation names + hashes extracted from Quora's shipped JS (build 27, Dec 2026).
ANSWERS_QUERY = (
    "UserProfileAnswersMostRecent_RecentAnswers_Query",
    "3f2f0c513359ea2060477d467d63957a3fdd3dc1215ffd873080f12a0aff24c4",
)
DELETE_MUTATION = (
    "AnswerDelete_answerDeleteAdd_Mutation",
    "12936d0fb5d2ed75acdbdb71df713e7ade95c2ad586b022b1327d18976138647",
)


def _qtext(value) -> str:
    """Quora stores rich text as QText JSON: {sections:[{spans:[{text}]}]}. Flatten it."""
    if not value:
        return ""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            return value.strip()
    out: list[str] = []

    def walk(node):
        if isinstance(node, dict):
            if "text" in node and isinstance(node["text"], str):
                out.append(node["text"])
            for v in node.values():
                if isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(value)
    return " ".join(out).strip()


def _when(value) -> datetime | None:
    if not value:
        return None
    try:
        n = int(value)
        if n > 10**12:  # milliseconds
            n //= 1000
        return datetime.fromtimestamp(n, tz=timezone.utc)
    except (ValueError, TypeError):
        pass
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


class QuoraConnector(Connector):
    name = "quora"
    display_name = "Quora"
    handoff_url = "https://www.quora.com/"  # round 25: login wall the owner passes in the handoff window
    kinds = ["answer"]
    login_hint = (
        "Enter your Quora username (the one in your profile URL). Then paste your full "
        "www.quora.com Cookie header: log into quora.com, DevTools (F12) → Network → any "
        "request to quora.com → Request Headers → copy the entire `cookie` value. It must "
        "include Cloudflare's cf_clearance cookie — if you were asked to 'verify you're not "
        "a robot' in that browser, do it once first."
    )
    auth_fields = [
        ("username", "Quora username"),
        ("cookie", "www.quora.com cookie header"),
    ]

    # -- page tokens -------------------------------------------------------------
    def _page(self, c: httpx.Client | None = None) -> dict:
        """Load the profile page and pull out session tokens + uid. Raises on failure."""
        cfg = self.config()
        user = (cfg.get("username") or "").strip()
        cookie = (cfg.get("cookie") or "").strip()
        if not user:
            raise RuntimeError("No username set")
        headers = {"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"}
        if cookie:
            headers["Cookie"] = cookie
        client = c if c is not None else httpx.Client(timeout=45)
        try:
            r = client.get(f"{SITE}/profile/{user}", headers=headers, follow_redirects=True)
        finally:
            if c is None:
                client.close()
        html = r.text
        if r.status_code == 404 and "uid" not in html:
            raise RuntimeError(f"Profile /profile/{user} not found (404) — check the username")
        if "Just a moment" in html or "challenge-platform" in html[:3000]:
            raise RuntimeError(
                "Cloudflare challenge page — open quora.com in your browser, pass the "
                "'verify you're human' step, then re-copy the cookie header")
        def grab(pat: str) -> str | None:
            m = re.search(pat, html)
            return m.group(1) if m else None

        tokens = {
            "formkey": grab(r'["\']?formkey["\']?\s*[:=]\s*["\']([a-f0-9]{20,40})'),
            "revision": grab(r'["\']?revision["\']?\s*[:=]\s*["\']([a-f0-9]{20,64})'),
            "broadcast_id": grab(r'["\']?broadcastId["\']?\s*[:=]\s*["\']([^"\']+)'),
            "window_id": grab(r'["\']?windowId["\']?\s*[:=]\s*["\']([^"\']+)'),
            "page_creation_time": grab(r'pageCreationTime["\']?\s*[:=]\s*["\']?(\d+)'),
        }
        if not tokens["formkey"] or not tokens["revision"]:
            raise RuntimeError(
                "Couldn't find session tokens on the profile page — Quora may be showing a "
                "sign-in wall; make sure the cookie is from a logged-in browser")
        # uid: prefer the base64 'User@0:<uid>' id, fall back to the first plain uid
        uid = None
        for b64 in re.findall(r"VXNlckAwOj[A-Za-z0-9+/=]+", html)[:10]:
            try:
                raw = base64.b64decode(b64).decode("utf-8", "ignore")
                m = re.match(r"User@\d+:(\d+)", raw)
                if m:
                    uid = int(m.group(1))
                    break
            except Exception:  # noqa: BLE001 - not base64, keep looking
                continue
        if uid is None:
            m = re.search(r'"uid":\s*(\d+)', html)
            if m:
                uid = int(m.group(1))
        if not uid:
            raise RuntimeError("Couldn't find your numeric Quora uid on the profile page")
        tokens["uid"] = uid
        return tokens

    def _headers(self, t: dict) -> dict:
        return {
            "User-Agent": UA,
            "Content-Type": "application/json",
            "Accept-Language": "en-US,en;q=0.9",
            "Quora-Formkey": t["formkey"],
            "Quora-Revision": t["revision"],
            "Quora-Broadcast-Id": t.get("broadcast_id") or "",
            "Quora-Window-Id": t.get("window_id") or "",
            "Quora-Canary-Revision": "false",
            "Quora-Page-Creation-Time": t.get("page_creation_time") or "0",
            **({"Cookie": self.config().get("cookie", "").strip()} if self.config().get("cookie") else {}),
        }

    def _gql(self, c: httpx.Client, t: dict, op: tuple[str, str], variables: dict) -> dict:
        name, hash_ = op
        r = c.post(
            f"{SITE}{GQL_PATH}?q={name}",
            json={"queryName": name, "variables": variables, "extensions": {"hash": hash_}},
            headers=self._headers(t),
            timeout=45,
        )
        if r.status_code == 400:
            raise RuntimeError(
                "Quora rejected the query (HTTP 400) — their frontend likely shipped a new "
                "build and rotated the operation hashes; re-extract from research notes")
        r.raise_for_status()
        return r.json()

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("username"):
            return {"authenticated": False, "who": "", "detail": "No username set"}
        try:
            with httpx.Client(timeout=45) as c:
                t = self._page(c)
            who = f"@{cfg['username']} (uid {t['uid']})"
            detail = "" if cfg.get("cookie") else "no cookie set — scanning may hit the sign-in wall"
            return {"authenticated": True, "who": who, "detail": detail}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        with httpx.Client(timeout=45) as c:
            t = self._page(c)
            after = None
            while True:
                data = self._gql(
                    c, t, ANSWERS_QUERY,
                    {"uid": t["uid"], "first": 3, "after": after, "answerFilterTid": None},
                )
                conn = (((data.get("data") or {}).get("user") or {}) or {}).get(
                    "recentPublicAndPinnedAnswersConnection") or {}
                edges = conn.get("edges") or []
                if not edges:
                    break
                for e in edges:
                    node = e.get("node") or {}
                    q = node.get("question") or {}
                    created = _when(node.get("creationTime")) or datetime.now(timezone.utc)
                    text = _qtext(q.get("title")) + "\n" + _qtext(node.get("content"))
                    url = node.get("permaUrlOnOriginalQuestion") or ""
                    if not url.startswith("http"):
                        url = SITE + url if url.startswith("/") else url
                    item = Item(
                        id=str(node.get("aid") or node.get("id") or e.get("cursor")),
                        platform=self.name,
                        kind="answer",
                        text=text[:1000],
                        created_at=created,
                        url=url,
                        extra={"views": node.get("numViews", 0), "is_pinned": bool(node.get("isPinned"))},
                    )
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                after = (conn.get("pageInfo") or {}).get("endCursor")
                if not after or not (conn.get("pageInfo") or {}).get("hasNextPage"):
                    break
                time.sleep(0.5)

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        with httpx.Client(timeout=45) as c:
            t = self._page(c)
            data = self._gql(c, t, DELETE_MUTATION, {"aid": item.id})
            ans = ((data.get("data") or {}).get("answerDeleteAdd") or {}).get("answer") or {}
            if not ans.get("isDeleted"):
                raise RuntimeError(f"Quora delete didn't confirm (response: {str(data)[:160]})")
