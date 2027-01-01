"""WhatsApp connector — messages in the chats you name, via WhatsApp Web's own session.

Setup (free, ~2 minutes):
  1. Log in to web.whatsapp.com in your browser and stay logged in.
  2. DevTools (F12) → Application → Cookies → https://web.whatsapp.com → copy the
     value of the `WASID` cookie here.
  3. In the *Chats* field, list the chats to scan as JIDs:
       - a contact: their phone number with country code, no symbols (e.g. 14155551234)
       - a group: its group ID from the group info → tap the group name → "Group ID"
         (looks like 120363...@g.us; paste it with the @g.us part)
     Comma-separated. WhatsApp Web has no public chat-list REST call, so you name
     the chats explicitly — the same way the Tumblr connector names blogs.

Reading uses GET /ws/chat/{jid}/msg_list (the history endpoint the web app itself
calls when you scroll up in a chat); deletion posts to /ws/msg/{id}/delete — the
"delete for me" action, which removes the message from your account's copy.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

import httpx

from ..browser import api_headers
from ..filters import Filter
from .base import Connector, Item

WEB = "https://web.whatsapp.com"
PAGE_SIZE = 50  # WhatsApp's own history fetch size


def _parse_ts(v) -> datetime:
    try:
        return datetime.fromtimestamp(int(float(v)) / 1000.0, tz=timezone.utc)
    except (TypeError, ValueError):
        return datetime.now(timezone.utc)


class WhatsAppConnector(Connector):
    name = "whatsapp"
    display_name = "WhatsApp"
    kinds = ["message"]
    delete_delay = 0.5
    login_hint = (
        "Click Connect and log in as usual in the window that opens \u2014 the WASID cookie is picked up from the session automatically. In Chats, list each chat you want scanned: a contact\u2019s phone number with country code (14155551234) or a group ID from the group info screen (120363...@g.us), comma-separated."
    )
    auth_fields = [
        ("wasid", "WASID cookie value (web.whatsapp.com)"),
        ("cookie_header", "Full Cookie header (optional — wins over WASID if pasted)"),
        ("chats", "Chats to scan (phone numbers / group IDs, comma-separated)"),
    ]
    door = {"url": "https://web.whatsapp.com/", "mode": "cookies", "field": "cookie_header"}

    # -- helpers ------------------------------------------------------------------
    def _cookie(self) -> str:
        cfg = self.config()
        full = (cfg.get("cookie_header") or "").strip()
        if full:
            return full.replace("cookie:", "").strip()
        wasid = (cfg.get("wasid") or "").strip()
        return f"WASID={wasid}" if wasid else ""

    def _chats(self) -> list[str]:
        raw = self.config().get("chats") or ""
        out = []
        for part in re.split(r"[,;\s]+", raw.replace(" ", "")):
            jid = part.strip().lower()
            if not jid:
                continue
            if jid.endswith(("@g.us", "@c.us", "@newsletter", "@l.me")):
                pass  # explicit JID
            elif re.fullmatch(r"\d{5,15}", jid):
                jid += "@c.us"
            if jid not in out:
                out.append(jid)
        return out

    def _client(self) -> httpx.Client:
        headers = api_headers()
        cookie = self._cookie()
        if cookie:
            headers["Cookie"] = cookie
        headers.update({
            "Origin": WEB,
            "Referer": WEB + "/",
            "Accept": "application/json, text/plain, */*",
        })
        return httpx.Client(headers=headers, timeout=30, follow_redirects=False)

    def _msg_list(self, c: httpx.Client, jid: str, before: int | None) -> dict:
        params = {"max": PAGE_SIZE}
        if before:
            params["before"] = before
        r = c.get(f"{WEB}/ws/chat/{jid}/msg_list", params=params)
        if r.status_code in (301, 302, 303, 307, 308) or r.status_code == 401:
            raise PermissionError(
                "WhatsApp Web says you're not logged in (or the WASID cookie expired) — re-paste it"
            )
        if r.status_code != 200:
            raise RuntimeError(f"WhatsApp msg_list failed ({jid}): HTTP {r.status_code} {r.text[:150]}")
        try:
            return r.json()
        except ValueError:
            raise PermissionError(
                "WhatsApp returned HTML instead of JSON — the session cookie is probably expired; re-paste WASID"
            )

    # -- status --------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not (cfg.get("wasid") or cfg.get("cookie_header")):
            return {"authenticated": False, "who": "", "detail": "No WASID cookie set"}
        chats = self._chats()
        if not chats:
            return {"authenticated": False, "who": "",
                    "detail": "Cookie set — add at least one chat (phone number or group ID)"}
        try:
            with self._client() as c:
                d = self._msg_list(c, chats[0], None)
            n = len(d.get("data") or [])
            return {"authenticated": True, "who": "WhatsApp Web session",
                    "detail": f"Session valid — {len(chats)} chat(s) configured, latest page has {n} message(s)"}
        except PermissionError as e:
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        if "message" not in (f.types or {"message"}):
            return
        with self._client() as c:
            for jid in self._chats():
                yield from self._list_chat(c, jid, f, progress)

    def _list_chat(self, c: httpx.Client, jid: str, f: Filter, progress=None):
        before = None
        seen: set[str] = set()
        while True:
            d = self._msg_list(c, jid, before)
            msgs = d.get("data") or []
            oldest = None
            new_on_page = 0
            for m in msgs:
                mid = str(m.get("id") or "")
                if not mid or mid in seen:
                    continue
                seen.add(mid)
                new_on_page += 1
                ts = _parse_ts(m.get("timestamp"))
                if f.can_stop(ts):
                    return
                text = (m.get("conversation") or m.get("body") or "").strip()
                if not text and m.get("mediaType"):
                    text = f"[{m.get('mediaType')} message]"
                item = Item(
                    id=mid,
                    platform=self.name,
                    kind="message",
                    text=text[:2000],
                    created_at=ts,
                    url=f"{WEB}/",  # WhatsApp Web has no per-message deep link
                    extra={"chat": jid, "from_me": bool(m.get("fromMe") or m.get("from_me"))},
                )
                if f.matches(item):
                    yield item
                    if progress:
                        progress(f"whatsapp/{jid}: +1 (before {before})")
                t = int(float(m.get("timestamp") or 0))
                oldest = t if oldest is None else min(oldest, t)
            if not msgs or new_on_page == 0 or oldest is None or oldest <= 0:
                return
            before = oldest - 1
            time.sleep(0.4)

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        jid = item.extra.get("chat") or ""
        with self._client() as c:
            r = c.post(f"{WEB}/ws/msg/{item.id}/delete", json={"chat_id": jid})
        if r.status_code in (200, 201, 204):
            return
        if r.status_code in (404, 410):  # already gone
            return
        raise RuntimeError(f"WhatsApp delete failed ({item.id}): HTTP {r.status_code} {r.text[:150]}")
