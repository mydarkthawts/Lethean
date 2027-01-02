"""Grok (grok.com) connector — xAI's private web API, driven by your browser session.

How it works (endpoints reverse-engineered from the grok.com app bundle):
  * `GET /api/auth/session` verifies the cookie.
  * `GET /rest/app-chat/conversations?pageSize=100&pageToken=…` pages through every
    conversation: {conversationId, title, createTime, modifyTime, …}.
  * Deletion is `DELETE /rest/app-chat/conversations/{id}` — the same call the web app
    makes for a hard delete. (A soft delete into the 30-day trash exists at
    `/conversations/soft/{id}`; we use the hard one.)

Caveats:
  * Grok ties history to your X account — deleting the X account deletes the chats too.
  * We match on conversation titles (the list API doesn't return message bodies).
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

from ..filters import Filter
from .ai_chat_base import CookieConnector, parse_ts
from .base import Item


class GrokConnector(CookieConnector):
    name = "grok"
    display_name = "Grok"
    handoff_url = "https://grok.com/"  # round 25: login wall the owner passes in the handoff window
    base_url = "https://grok.com"
    delete_delay = 1.0
    login_hint = (
        "Log in to grok.com normally, then DevTools (F12) → Network → refresh → click any request to "
        "`grok.com/rest/...` or `api/auth/...` → Request Headers → copy the full value of `cookie`."
    )

    # -- session ---------------------------------------------------------------
    @staticmethod
    def _who_from_session(data: dict) -> str:
        sess = data.get("session") or {}
        user = sess.get("user") if isinstance(sess, dict) else None
        if isinstance(user, dict):
            for k in ("email", "username", "screenName", "handle", "name"):
                if user.get(k):
                    return str(user[k])
        if isinstance(sess, dict):
            for k in ("email", "username"):
                if sess.get(k):
                    return str(sess[k])
        return "Grok account"

    def _check_session(self, c) -> tuple[str, str]:
        data = self._get_json(c, "/api/auth/session")
        status = data.get("status") if isinstance(data, dict) else None
        # Some builds answer 200 with a plain object instead of {status: …}.
        if status is not None and status != "authenticated":
            raise RuntimeError(f"session says {status!r} — re-paste the cookie header")
        who = self._who_from_session(data) if isinstance(data, dict) else "Grok account"
        return who, "grok.com session ok"

    # -- enumeration -------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        page_token = None
        with self._client() as c:
            while True:
                params = {"pageSize": 100}
                if page_token:
                    params["pageToken"] = page_token
                data = self._get_json(c, "/rest/app-chat/conversations", params=params)
                convs = (data or {}).get("conversations") or []
                for cv in convs:
                    cid = str(cv.get("conversationId") or "").strip()
                    if not cid:
                        continue
                    ts = parse_ts(cv.get("createTime")) or parse_ts(cv.get("modifyTime")) or datetime.now(timezone.utc)
                    title = (cv.get("title") or "").strip()
                    item = Item(
                        id=cid,
                        platform=self.name,
                        kind="chat",
                        text=title[:1000],
                        created_at=ts,
                        url=f"https://grok.com/c/{cid}",
                        extra={"title": title},
                    )
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                    # modifyTime is the list's ordering axis — use it for early-stop.
                    stop_ts = parse_ts(cv.get("modifyTime")) or ts
                    if f.can_stop(stop_ts):
                        return
                page_token = (data or {}).get("nextPageToken")
                if not page_token:
                    break
                time.sleep(self.delete_delay)

    # -- deletion -----------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        with self._client() as c:
            r = c.delete(f"/rest/app-chat/conversations/{item.id}")
            if r.status_code in (200, 204):
                return
            if r.status_code == 404:
                return  # already gone
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
