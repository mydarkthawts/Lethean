"""ChatGPT (chatgpt.com) connector — the private *backend-api*, driven by your browser session.

How it works:
  1. `GET /api/auth/session` with your cookie returns a short-lived Bearer token.
  2. The conversation list lives at `/backend-api/conversations` (Bearer auth).
  3. "Delete" in the web UI is a `PATCH /backend-api/conversation/{id}` with
     `{is_visible: false}` — we do exactly that, so chats vanish from your sidebar.

Caveats:
  * The cookie must come from a logged-in chatgpt.com session; it (and the derived
    token) expires when you sign out or after a while idle — re-paste if status turns red.
  * We match on conversation *titles* (the list API doesn't return message bodies).
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

from ..filters import Filter
from .ai_chat_base import CookieConnector, parse_ts
from .base import Item


class ChatGPTConnector(CookieConnector):
    name = "chatgpt"
    display_name = "ChatGPT"
    handoff_url = "https://chatgpt.com/"  # round 25: login wall the owner passes in the handoff window
    base_url = "https://chatgpt.com"
    delete_delay = 1.0
    login_hint = (
        "Log in to chatgpt.com normally, then DevTools (F12) → Network → refresh → click the first "
        "`backend-api/...` or `api/auth/session` request → Request Headers → copy the full value of `cookie`."
    )

    # -- session ---------------------------------------------------------------
    def _session(self, c: httpx.Client) -> dict:
        data = self._get_json(c, "/api/auth/session")
        if not isinstance(data, dict) or not data.get("accessToken"):
            raise RuntimeError("session ok but no access token — is the cookie from a logged-in session?")
        return data

    def _check_session(self, c: httpx.Client) -> tuple[str, str]:
        data = self._session(c)
        user = data.get("user") or {}
        who = user.get("email") or user.get("name") or "ChatGPT account"
        return who, f"token valid; expires {data.get('expiresAt', '?')}"

    def _bearer(self, c: httpx.Client) -> str:
        return self._session(c)["accessToken"]

    # -- enumeration -------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        with self._client() as c:
            token = self._bearer(c)
            headers = {"Authorization": f"Bearer {token}"}
            offset = 0
            while True:
                r = c.get("/backend-api/conversations",
                          params={"offset": offset, "limit": 50, "order": "updated"},
                          headers=headers)
                data = self._ensure_json(r, "/backend-api/conversations")
                items = data.get("items") or []
                if not items:
                    break
                for conv in items:
                    cid = conv.get("id")
                    ts = parse_ts(conv.get("create_time")) or datetime.now(timezone.utc)
                    # The list is ordered by *update* time; use that monotonic
                    # timeline for early-stop so we never skip a page.
                    stop_ts = parse_ts(conv.get("update_time")) or ts
                    title = (conv.get("title") or "").strip()
                    item = Item(
                        id=cid,
                        platform=self.name,
                        kind="chat",
                        text=title[:1000],
                        created_at=ts,
                        url=f"https://chatgpt.com/c/{cid}",
                        extra={"title": title},
                    )
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                    if f.can_stop(stop_ts):
                        return
                offset += len(items)
                total = data.get("total")
                has_more = data.get("has_more", True)
                if not has_more or (isinstance(total, int) and offset >= total):
                    break
                time.sleep(self.delete_delay)

    # -- deletion -----------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        with self._client() as c:
            token = self._bearer(c)
            r = c.patch(
                f"/backend-api/conversation/{item.id}",
                headers={"Authorization": f"Bearer {token}"},
                json={"is_visible": False},
            )
            if r.status_code in (200, 204):
                return
            if r.status_code == 404:
                return  # already gone
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
