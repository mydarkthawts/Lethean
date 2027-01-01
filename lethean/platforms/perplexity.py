"""Perplexity (perplexity.ai) connector — the private *rest* API, driven by your browser session.

How it works (endpoints verified against maintained open-source clients):
  * `GET /api/auth/session` verifies the cookie and gives us your account email.
  * `POST /rest/thread/list_ask_threads` pages through every thread:
    {uuid, context_uuid, title, last_query_datetime, …}.
  * Deletion is two steps (this is how the web app does it too):
      1. `GET /rest/thread/{uuid}` → read the thread's `read_write_token`
         (first non-empty one in `entries[]`).
      2. `DELETE /rest/thread/delete_thread_by_entry_uuid` with
         `{entry_uuid, read_write_token}` → {"status": "success"}.
    Deletion is idempotent; a vanished thread answers 404 THREAD_NOT_FOUND.

Caveats:
  * Perplexity purges artifacts older than ~3 months (ENTRY_EXPIRED) — the list
    still shows them, but their content may be gone. Deletion itself still works.
  * We match on thread titles (the list API doesn't return answer bodies).
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

from ..filters import Filter
from .ai_chat_base import CookieConnector, parse_ts
from .base import Item

API_VER = "2.18"


class PerplexityConnector(CookieConnector):
    name = "perplexity"
    display_name = "Perplexity"
    handoff_url = "https://www.perplexity.ai/"  # round 25: login wall the owner passes in the handoff window
    base_url = "https://www.perplexity.ai"
    delete_delay = 1.5
    login_hint = (
        "Log in to perplexity.ai normally, then DevTools (F12) → Network → refresh → click any request to "
        "`perplexity.ai/rest/...` or `api/auth/...` → Request Headers → copy the full value of `cookie`."
    )

    # -- session ---------------------------------------------------------------
    def _check_session(self, c: httpx.Client) -> tuple[str, str]:
        data = self._get_json(c, "/api/auth/session")
        user = (data or {}).get("user") or {}
        email = user.get("email") if isinstance(user, dict) else None
        if not email:
            # A logged-out session answers 200 with an empty body.
            raise RuntimeError("session has no user — re-paste the cookie header")
        return str(email), "perplexity.ai session ok"

    # -- enumeration -------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        offset = 0
        with self._client() as c:
            while True:
                r = c.post(
                    "/rest/thread/list_ask_threads",
                    params={"version": API_VER, "source": "default"},
                    json={"limit": 100, "offset": offset,
                          "ascending": False, "search_term": "", "exclude_asi": False},
                )
                data = self._ensure_json(r, "/rest/thread/list_ask_threads")
                threads = data if isinstance(data, list) else (data.get("threads") or [])
                if not threads:
                    break
                for t in threads:
                    uuid = str(t.get("uuid") or t.get("url_slug") or "").strip()
                    if not uuid:
                        continue
                    ts = (parse_ts(t.get("last_query_datetime"))
                          or parse_ts(t.get("created_at"))
                          or datetime.now(timezone.utc))
                    title = (t.get("title") or t.get("query") or "").strip()
                    slug = t.get("slug") or t.get("url_slug") or uuid
                    item = Item(
                        id=uuid,
                        platform=self.name,
                        kind="chat",
                        text=title[:1000],
                        created_at=ts,
                        url=f"https://www.perplexity.ai/search/{slug}",
                        extra={"title": title, "context_uuid": t.get("context_uuid") or ""},
                    )
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                    # The list is ordered by recency (ascending=false); stop once we
                    # pass the since-boundary on that same axis.
                    if f.can_stop(ts):
                        return
                offset += len(threads)
                if len(threads) < 100:
                    break
                time.sleep(self.delete_delay)

    # -- deletion -----------------------------------------------------------------
    def _read_write_token(self, c: httpx.Client, uuid: str) -> str | None:
        r = c.get(f"/rest/thread/{uuid}", params={"version": API_VER, "source": "default"})
        if r.status_code == 404:
            return None
        data = self._ensure_json(r, f"/rest/thread/{uuid}")
        for entry in (data or {}).get("entries") or []:
            tok = entry.get("read_write_token")
            if isinstance(tok, str) and tok.strip():
                return tok.strip()
        return None

    def delete_item(self, item: Item) -> None:
        with self._client() as c:
            token = self._read_write_token(c, item.id)
            if not token:
                # No token usually means the thread already vanished (404/EXPIRED).
                return
            # DELETE with a JSON body — httpx's .delete() convenience method
            # doesn't accept bodies, so go through .request().
            r = c.request(
                "DELETE",
                "/rest/thread/delete_thread_by_entry_uuid",
                params={"version": API_VER, "source": "default"},
                json={"entry_uuid": item.id, "read_write_token": token},
            )
            if r.status_code in (200, 204):
                return
            if r.status_code == 404:
                return  # THREAD_NOT_FOUND — already gone
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
